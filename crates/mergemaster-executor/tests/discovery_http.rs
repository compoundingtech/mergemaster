use std::collections::VecDeque;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;

use mergemaster_executor::discovery_http::{
    Client, CurlTransport, HttpError, MAX_BODY_BYTES, Response, Transport,
};

// A concurrent fork can retain another test's write-open script until exec,
// despite CLOEXEC. Own fixture publication and process creation together.
#[cfg(unix)]
static FIXTURE_PROCESSES: std::sync::Mutex<()> = std::sync::Mutex::new(());

struct Recorded {
    responses: VecDeque<Response>,
    calls: Vec<(String, Option<String>, u64)>,
}
impl Transport for Recorded {
    fn get(&mut self, path: &str, etag: Option<&str>, timeout: u64) -> Result<Response, HttpError> {
        self.calls
            .push((path.into(), etag.map(str::to_owned), timeout));
        Ok(self.responses.pop_front().expect("unexpected request"))
    }
}
fn response(status: u16, headers: &[(&str, &str)], body: &[u8]) -> Response {
    Response {
        status,
        headers: headers
            .iter()
            .map(|(key, value)| ((*key).into(), (*value).into()))
            .collect(),
        body: body.into(),
    }
}
fn client(responses: Vec<Response>, budget: usize) -> Client<Recorded> {
    Client::new(
        Recorded {
            responses: responses.into(),
            calls: Vec::new(),
        },
        budget,
        1000,
    )
}
fn retry_at(error: &HttpError) -> Option<u64> {
    let HttpError::NotRun { retry_at, .. } = error;
    *retry_at
}

#[test]
fn recorded_repository_and_conditional_response_preserve_etag() {
    // GitHub REST repository response shape; fixture contains no real credentials.
    let body = br#"{"id":1296269,"name":"Hello-World","full_name":"octocat/Hello-World","private":false,"default_branch":"master","owner":{"login":"octocat"}}"#;
    let mut client = client(
        vec![
            response(
                200,
                &[("ETag", "W/\"repo-v1\""), ("X-RateLimit-Remaining", "59")],
                body,
            ),
            response(
                304,
                &[("ETag", "W/\"repo-v1\""), ("X-RateLimit-Remaining", "58")],
                b"",
            ),
        ],
        2,
    );
    let first = client.get("/repos/octocat/Hello-World", None, 900).unwrap();
    assert_eq!(first.headers["etag"], "W/\"repo-v1\"");
    assert_eq!(first.body, body);
    let second = client
        .get(
            "/repos/octocat/Hello-World",
            Some(&first.headers["etag"]),
            901,
        )
        .unwrap();
    assert_eq!(second.status, 304);
    assert!(second.body.is_empty());
    assert_eq!(client.requests(), 2);
    let transport = client.into_transport();
    assert_eq!(transport.calls[0].2, 60);
    assert_eq!(transport.calls[1].1.as_deref(), Some("W/\"repo-v1\""));
}

#[test]
fn budgets_deadlines_and_path_rejections_do_not_dispatch() {
    let mut client = client(vec![response(404, &[], b"{}")], 1);
    for path in [
        "https://evil.example/",
        "//evil.example/",
        "/repos/a/b\r\nX: injected",
        "/\\evil",
    ] {
        assert!(client.get(path, None, 900).is_err());
    }
    assert!(client.get("/repos/a/b", Some("evil\r\n"), 900).is_err());
    assert!(client.get("/repos/a/b", None, 1000).is_err());
    assert_eq!(client.requests(), 0);
    assert_eq!(client.get("/repos/a/b", None, 999).unwrap().status, 404);
    assert!(client.get("/repos/a/b", None, 999).is_err());
    assert_eq!(client.into_transport().calls[0].2, 1);
}

#[test]
fn limits_refuse_redirects_errors_and_oversized_bodies() {
    for status in [201, 301, 302, 307, 401, 500, 503] {
        let mut client = client(
            vec![response(
                status,
                &[("Location", "https://evil.example/")],
                b"secret server text",
            )],
            2,
        );
        let error = client.get("/repos/a/b", None, 900).unwrap_err();
        assert!(!error.to_string().contains("secret"));
        assert_eq!(client.requests(), 1);
    }
    let mut oversized = client(vec![response(200, &[], &vec![0; MAX_BODY_BYTES + 1])], 1);
    assert!(oversized.get("/repos/a/b", None, 900).is_err());
    let mut duplicate = client(vec![response(200, &[("ETag", "a"), ("etag", "b")], b"")], 1);
    assert!(duplicate.get("/repos/a/b", None, 900).is_err());
}

#[test]
fn rate_limits_record_backoff_without_retrying() {
    for status in [403, 429] {
        let mut client = client(vec![response(status, &[
            ("Retry-After", "30"), ("X-RateLimit-Reset", "950"),
        ], br#"{"message":"API rate limit exceeded","documentation_url":"https://docs.github.com/rest/overview/resources-in-the-rest-api#rate-limiting"}"#)], 5);
        assert_eq!(
            retry_at(&client.get("/repos/a/b", None, 900).unwrap_err()),
            Some(950)
        );
        assert_eq!(
            retry_at(&client.get("/repos/a/b", None, 949).unwrap_err()),
            Some(950)
        );
        assert_eq!(client.into_transport().calls.len(), 1);
    }
}

#[test]
fn date_retry_after_accounts_for_server_clock_and_bad_headers_are_conservative() {
    let mut dated = client(
        vec![response(
            429,
            &[
                ("Date", "Wed, 21 Oct 2015 07:28:00 GMT"),
                ("Retry-After", "Wed, 21 Oct 2015 07:30:00 GMT"),
            ],
            b"{}",
        )],
        3,
    );
    assert_eq!(
        retry_at(&dated.get("/repos/a/b", None, 800).unwrap_err()),
        Some(920)
    );
    let mut malformed = client(
        vec![response(
            403,
            &[("retry-after", "invalid"), ("x-ratelimit-reset", "invalid")],
            b"{}",
        )],
        3,
    );
    assert_eq!(
        retry_at(&malformed.get("/repos/a/b", None, 800).unwrap_err()),
        Some(860)
    );
}

#[test]
fn successful_responses_also_exhaust_server_budget() {
    for status in [200, 304] {
        let mut client = client(
            vec![
                response(
                    status,
                    &[("X-RateLimit-Remaining", "0"), ("X-RateLimit-Reset", "950")],
                    b"",
                ),
                response(200, &[], b"{}"),
            ],
            5,
        );
        assert_eq!(client.get("/repos/a/b", None, 900).unwrap().status, status);
        assert_eq!(
            retry_at(&client.get("/repos/a/b", None, 949).unwrap_err()),
            Some(950)
        );
        assert_eq!(client.get("/repos/a/b", None, 950).unwrap().status, 200);
        assert_eq!(client.requests(), 2);
    }
}

fn mint() -> serde_json::Value {
    serde_json::json!({
        "token": "ghs_fixture_token_not_real", "expires_at": "2026-11-30T01:00:00Z",
        "permissions": {"contents":"read", "pull_requests":"read", "metadata":"read"},
        "repositories":[{"id":42,"name":"example","private":true}],
        "repository_selection":"selected"
    })
}
fn mint_now() -> u64 {
    u64::try_from(
        chrono::DateTime::parse_from_rfc3339("2026-11-30T00:00:00Z")
            .unwrap()
            .timestamp(),
    )
    .unwrap()
}
fn app(curl: PathBuf, value: &serde_json::Value) -> Result<CurlTransport, HttpError> {
    CurlTransport::from_app_mint_response(curl, &serde_json::to_vec(value).unwrap(), 42, mint_now())
}

#[test]
fn mint_response_rejects_publisher_tokens_and_wider_authority() {
    let curl = PathBuf::from("/operator/curl");
    let transport = app(curl.clone(), &mint()).unwrap();
    assert_eq!(transport.repository_scope(), Some(42));
    assert_eq!(
        CurlTransport::anonymous(curl.clone())
            .unwrap()
            .repository_scope(),
        None
    );
    let mut variants = Vec::new();
    let mut value = mint();
    value["permissions"]["contents"] = "write".into();
    variants.push(value);
    let mut value = mint();
    value["permissions"]["issues"] = "read".into();
    variants.push(value);
    let mut value = mint();
    value["permissions"]
        .as_object_mut()
        .unwrap()
        .remove("pull_requests");
    variants.push(value);
    let mut value = mint();
    value["repositories"][0]["id"] = 43.into();
    variants.push(value);
    let mut value = mint();
    value["repositories"]
        .as_array_mut()
        .unwrap()
        .push(serde_json::json!({"id":43}));
    variants.push(value);
    let mut value = mint();
    value["repository_selection"] = "all".into();
    variants.push(value);
    let mut value = mint();
    value["token"] = "ghp_publisher_token".into();
    variants.push(value);
    let mut value = mint();
    value["token"] = "ghs_injected\nheader".into();
    variants.push(value);
    let mut value = mint();
    value["expires_at"] = "2026-11-30T00:00:00Z".into();
    variants.push(value);
    let mut value = mint();
    value["expires_at"] = "2026-12-01T00:00:00Z".into();
    variants.push(value);
    for value in variants {
        let error = app(curl.clone(), &value)
            .err()
            .expect("must refuse broad or invalid mint");
        assert!(!error.to_string().contains("ghs_"));
        assert!(!error.to_string().contains("ghp_"));
    }
    assert!(CurlTransport::anonymous(PathBuf::from("curl")).is_err());
}

#[cfg(unix)]
#[test]
fn inherited_authentication_and_curl_environment_are_scrubbed() {
    let _fixture_processes = FIXTURE_PROCESSES.lock().unwrap();
    const MARKER: &str = "MERGEMASTER_HTTP_ENV_CHILD";
    if std::env::var_os(MARKER).is_none() {
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "inherited_authentication_and_curl_environment_are_scrubbed",
            ])
            .env(MARKER, "1")
            .env("GH_TOKEN", "publisher-token-must-not-reach-curl")
            .env("GITHUB_TOKEN", "publisher-token-must-not-reach-curl")
            .env("CURL_HOME", "/untrusted/curl-config")
            .env("HTTPS_PROXY", "https://untrusted-proxy.invalid")
            .status()
            .unwrap();
        assert!(status.success());
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("curl");
    let shell = fixture_tool("sh");
    std::fs::write(&path, format!("#!{}\n[ \"${{GH_TOKEN-unset}}\" = unset ] || exit 1\n[ \"${{GITHUB_TOKEN-unset}}\" = unset ] || exit 2\n[ \"${{CURL_HOME-unset}}\" = unset ] || exit 3\n[ \"${{HTTPS_PROXY-unset}}\" = unset ] || exit 4\nprintf 'HTTP/2 200\\r\\n\\r\\n{{}}'\n", shell.display())).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
    let mut transport = CurlTransport::anonymous(path).unwrap();
    assert_eq!(transport.get("/repos/a/b", None, 2).unwrap().status, 200);
}

fn fixture_tool(name: &str) -> std::path::PathBuf {
    std::env::split_paths(&std::env::var_os("PATH").unwrap_or_default())
        .filter(|p| p.is_absolute())
        .map(|p| p.join(name))
        .find_map(|p| {
            let resolved = p.canonicalize().ok()?;
            let path = resolved.to_str()?;
            let package = if name == "sh" {
                "-bash-"
            } else {
                "-coreutils-"
            };
            if !path.starts_with("/nix/store/") || !path.contains(package) {
                return None;
            }
            // Preserve multicall applet names without retaining mutable profile paths.
            let named = resolved.parent()?.join(name);
            named.is_file().then_some(named)
        })
        .unwrap_or_else(|| {
            panic!("missing pinned Nix test dependency {name}; use the declared tool environment")
        })
}

#[cfg(unix)]
mod subprocess {
    use super::{CurlTransport, MAX_BODY_BYTES, Transport, app, fixture_tool, mint};
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use std::path::PathBuf;
    use std::time::{Duration, Instant};

    fn script(body: &str) -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("curl");
        let mut body = body.to_owned();
        for name in ["cat", "head", "tr", "sleep"] {
            body = body.replace(
                &format!("/bin/{name}"),
                &fixture_tool(name).to_string_lossy(),
            );
        }
        fs::write(
            &path,
            format!("#!{}\nset -e\n{body}\n", fixture_tool("sh").display()),
        )
        .unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
        (dir, path)
    }

    #[test]
    fn real_subprocess_checks_fixed_get_origin_env_config_and_secret_not_argv() {
        let _fixture_processes = super::FIXTURE_PROCESSES.lock().unwrap();
        let (dir, path) = script(
            r#"
[ "${GH_TOKEN-unset}" = unset ] || exit 21
[ "${GITHUB_TOKEN-unset}" = unset ] || exit 22
[ "${CURL_HOME-unset}" = unset ] || exit 23
[ "${HTTPS_PROXY-unset}" = unset ] || exit 24
[ "$1" = --disable ] || exit 25
for arg do
  case "$arg" in *ghs_fixture*) exit 26;; esac
done
printf '%s\n' "$@" > "${0%/*}/argv"
IFS= read -r config || :
printf '%s' "$config" > "${0%/*}/config"
printf 'HTTP/2 200\r\nETag: "fixture"\r\nX-RateLimit-Remaining: 59\r\n\r\n{"id":42,"default_branch":"main"}'
"#,
        );
        let mut transport = app(path, &mint()).unwrap();
        let response = transport
            .get("/repos/example/project", Some("W/\"previous\""), 7)
            .unwrap();
        assert_eq!(response.status, 200);
        assert_eq!(response.headers["etag"], "\"fixture\"");
        let argv = fs::read_to_string(dir.path().join("argv")).unwrap();
        assert!(argv.contains("--request\nGET\n"));
        assert!(argv.contains("--max-time\n7\n"));
        assert!(argv.contains("--connect-timeout\n7\n"));
        assert!(argv.contains(&format!("--max-filesize\n{MAX_BODY_BYTES}\n")));
        assert!(argv.contains("--max-redirs\n0\n"));
        assert!(argv.contains("--proto\n=https\n"));
        assert!(argv.contains("--config\n-\n"));
        assert!(argv.contains("If-None-Match: W/\"previous\""));
        assert!(argv.ends_with("https://api.github.com/repos/example/project\n"));
        assert!(!argv.contains("--location"));
        assert_eq!(
            fs::read_to_string(dir.path().join("config")).unwrap(),
            "header = \"Authorization: Bearer ghs_fixture_token_not_real\""
        );
    }

    #[test]
    fn anonymous_subprocess_has_empty_auth_config_and_parses_interim_response() {
        let _fixture_processes = super::FIXTURE_PROCESSES.lock().unwrap();
        let (_dir, path) = script(
            r#"
config=$(/bin/cat)
[ -z "$config" ] || exit 9
printf 'HTTP/1.1 100 Continue\r\n\r\nHTTP/2 304\r\nETag: "cached"\r\n\r\n'
"#,
        );
        let mut transport = CurlTransport::anonymous(path).unwrap();
        let response = transport.get("/repos/a/b", None, 2).unwrap();
        assert_eq!(response.status, 304);
        assert!(response.body.is_empty());
    }

    #[test]
    fn subprocess_output_and_header_limits_are_enforced() {
        let _fixture_processes = super::FIXTURE_PROCESSES.lock().unwrap();
        for (body, expected) in [
            (
                "printf 'HTTP/2 200\\r\\n\\r\\n'; /bin/head -c 4300000 /dev/zero",
                "exceeds limit",
            ),
            (
                "printf 'HTTP/2 200\\r\\nX-Large: '; /bin/head -c 70000 /dev/zero | /bin/tr '\\000' a; printf '\\r\\n\\r\\n'",
                "headers exceed discovery limit",
            ),
            (
                "printf 'not HTTP\\r\\n\\r\\n'",
                "invalid GitHub HTTP version",
            ),
            (
                "printf 'HTTP/2 200\\r\\nETag: a\\r\\netag: b\\r\\n\\r\\n'",
                "duplicate GitHub response header",
            ),
            ("exit 7", "discovery curl failed"),
        ] {
            let (_dir, path) = script(body);
            let mut transport = CurlTransport::anonymous(path).unwrap();
            let error = transport.get("/repos/a/b", None, 2).unwrap_err();
            assert!(
                error.to_string().contains(expected),
                "wrong refusal for {body}: {error}"
            );
        }
    }

    #[test]
    fn subprocess_deadline_is_enforced_even_when_executable_ignores_curl_flags() {
        let _fixture_processes = super::FIXTURE_PROCESSES.lock().unwrap();
        let (_dir, path) = script("exec /bin/sleep 10");
        let mut transport = CurlTransport::anonymous(path).unwrap();
        let start = Instant::now();
        assert!(transport.get("/repos/a/b", None, 1).is_err());
        assert!(start.elapsed() >= Duration::from_secs(1));
        assert!(start.elapsed() < Duration::from_secs(5));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn write_open_fixture_refuses_until_its_writer_is_closed() {
        let _fixture_processes = super::FIXTURE_PROCESSES.lock().unwrap();
        let (_dir, path) = script("printf 'HTTP/2 200\\r\\n\\r\\n{}'");
        let writer = fs::OpenOptions::new().write(true).open(&path).unwrap();
        let mut transport = CurlTransport::anonymous(path).unwrap();
        let error = transport.get("/repos/a/b", None, 2).unwrap_err();
        assert!(error.to_string().contains("os error 26"), "{error}");
        drop(writer);
        assert_eq!(transport.get("/repos/a/b", None, 2).unwrap().status, 200);
    }

    #[test]
    fn deadline_covers_executable_that_closes_stdout_before_exiting() {
        let _fixture_processes = super::FIXTURE_PROCESSES.lock().unwrap();
        let (_dir, path) = script("printf 'HTTP/2 200\\r\\n\\r\\n'; exec 1>&-; exec /bin/sleep 10");
        let mut transport = CurlTransport::anonymous(path).unwrap();
        let start = Instant::now();
        assert!(transport.get("/repos/a/b", None, 1).is_err());
        assert!(start.elapsed() >= Duration::from_secs(1));
        assert!(start.elapsed() < Duration::from_secs(5));
    }
}
