use base64::{Engine, engine::general_purpose::STANDARD};
use mergemaster_executor::discovery::{self, Enrollment, Repository, Status};
use mergemaster_executor::discovery_http::{Client, HttpError, Response, Transport};
use mergemaster_executor::model::{AttemptHandle, Command, EventStream, WorkKey};
use mergemaster_executor::storage::{DiscoveryKey, Ledger};
use serde_json::{Value, json};
use std::collections::BTreeMap;

const ID: u64 = 1_435_836_700;
const NOW: u64 = 1_800_000_000;
const NAME: &str = "compoundingtech/mergemaster";
fn head() -> String {
    "b".repeat(40)
}
fn enrollment() -> Enrollment {
    Enrollment {
        version: 1,
        repositories: vec![Repository {
            repository_id: ID,
            repository: NAME.into(),
            default_branch: "main".into(),
            protected_branches: vec![],
            allowed_launchers: vec!["isolated-v1".into()],
            private: false,
        }],
        interval_seconds: 60,
        max_requests: 64,
        max_pages: 4,
    }
}
fn key(number: u64) -> WorkKey {
    WorkKey {
        repository_id: ID,
        lane: "quick".into(),
        stream: EventStream::PullRequest { number },
    }
}
fn page(n: usize) -> String {
    format!("/repos/{NAME}/pulls?state=open&sort=created&direction=asc&per_page=100&page={n}")
}
fn response(value: &Value) -> Response {
    Response {
        status: 200,
        headers: BTreeMap::from([("etag".into(), "\"v1\"".into())]),
        body: serde_json::to_vec(value).unwrap(),
    }
}
fn contents(name: &str, value: &Value) -> Response {
    response(
        &json!({"type":"file","path":format!(".mergemaster/{name}"),"encoding":"base64","content":STANDARD.encode(serde_json::to_vec(value).unwrap())}),
    )
}
fn profiles() -> Value {
    json!({"version":1,"launcher_identity":"isolated-v1","lanes":{"quick":{"max_hold_seconds":600,"schedule":{"name":"weekly","weekday":0,"hour":3,"minute":0,"timezone":"UTC"}}}})
}
#[derive(Default)]
struct Recorded {
    responses: BTreeMap<String, Response>,
    calls: Vec<(String, Option<String>)>,
    conditional: bool,
}
impl Transport for Recorded {
    fn get(
        &mut self,
        path: &str,
        etag: Option<&str>,
        _timeout: u64,
    ) -> Result<Response, HttpError> {
        self.calls.push((path.into(), etag.map(str::to_owned)));
        let source = self
            .responses
            .get(path)
            .unwrap_or_else(|| panic!("unexpected request {path}"));
        if self.conditional
            && etag.is_some_and(|e| source.headers.get("etag").is_some_and(|s| s == e))
        {
            return Ok(Response {
                status: 304,
                headers: BTreeMap::new(),
                body: vec![],
            });
        }
        Ok(Response {
            status: source.status,
            headers: source.headers.clone(),
            body: source.body.clone(),
        })
    }
}
impl Recorded {
    fn new() -> Self {
        let recorded: Value =
            serde_json::from_str(include_str!("fixtures/discovery-github.json")).unwrap();
        let base = recorded["branch"]["commit"]["sha"].as_str().unwrap();
        let mut responses = BTreeMap::new();
        responses.insert(format!("/repos/{NAME}"), response(&recorded["repository"]));
        responses.insert(
            format!("/repos/{NAME}/branches/main"),
            response(&recorded["branch"]),
        );
        responses.insert(format!("/repos/{NAME}/contents/.mergemaster/lanes.json?ref={base}"),contents("lanes.json", &json!({"version":1,"lanes":{"quick":{"events":["pull_request","push","schedule"],"argv":["check","--full"],"definition_paths":["check.rs"]}}})));
        responses.insert(
            format!("/repos/{NAME}/contents/.mergemaster/executor.json?ref={base}"),
            contents("executor.json", &profiles()),
        );
        responses.insert(page(1), response(&json!([Self::pull(7), Self::pull(8)])));
        responses.insert(
            format!("/repos/{NAME}/git/ref/heads/topic"),
            response(&json!({"ref":"refs/heads/topic","object":{"type":"commit","sha":head()}})),
        );
        responses.insert(
            format!("/repos/{NAME}/git/commits/{}", head()),
            response(&json!({"sha":head(),"tree":{"sha":"c".repeat(40)}})),
        );
        Self {
            responses,
            calls: vec![],
            conditional: false,
        }
    }
    fn pull(id: u64) -> Value {
        json!({"number":id,"state":"open","base":{"ref":"main","repo":{"id":ID}},"head":{"ref":"topic","sha":head(),"repo":{"id":ID,"full_name":NAME}}})
    }
    fn closed(&mut self, merged: bool) {
        self.responses.insert(page(1), response(&json!([])));
        for id in [7, 8] {
            self.responses.insert(
                format!("/repos/{NAME}/pulls/{id}"),
                response(&json!({"number":id,"state":"closed","merged":merged})),
            );
        }
    }
}
fn scan(
    ledger: &mut Ledger,
    config: &Enrollment,
    transport: Recorded,
    now: u64,
) -> (discovery::Report, Recorded) {
    let mut client = Client::new(transport, config.max_requests, now + 120);
    let report = discovery::poll(ledger, config, &mut client, now).unwrap();
    (report, client.into_transport())
}
#[test]
fn recorded_repository_base_and_prs_create_independent_work() {
    let temp = tempfile::tempdir().unwrap();
    let mut ledger = Ledger::open(temp.path().join("state")).unwrap();
    let (report, _) = scan(&mut ledger, &enrollment(), Recorded::new(), NOW);
    assert_eq!(report.status, Status::DiscoveryComplete);
    assert_eq!(ledger.work_keys().unwrap().len(), 4);
    for id in [7, 8] {
        let state = ledger.read(&key(id)).unwrap();
        assert_eq!(state.latest().unwrap().number, 1);
        assert_eq!(state.desired().unwrap().admission.descriptor.head, head());
    }
}
#[test]
fn restart_304_retains_subjects_pagination_and_no_duplicate_generations() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("state");
    let mut ledger = Ledger::open(&path).unwrap();
    let (_, mut transport) = scan(&mut ledger, &enrollment(), Recorded::new(), NOW);
    drop(ledger);
    transport.conditional = true;
    transport.calls.clear();
    let mut ledger = Ledger::open(&path).unwrap();
    let (report, transport) = scan(&mut ledger, &enrollment(), transport, NOW + 60);
    assert_eq!(report.status, Status::DiscoveryComplete);
    assert_eq!(report.changed, 0);
    assert!(transport.calls.iter().all(|(_, etag)| etag.is_some()));
    assert!(ledger.read(&key(7)).unwrap().is_open());
}
#[test]
fn main_advance_does_not_retarget_unchanged_pr_head() {
    let temp = tempfile::tempdir().unwrap();
    let mut ledger = Ledger::open(temp.path().join("state")).unwrap();
    let (_, mut transport) = scan(&mut ledger, &enrollment(), Recorded::new(), NOW);
    let original = ledger
        .read(&key(7))
        .unwrap()
        .latest()
        .unwrap()
        .descriptor
        .clone();
    let branch = format!("/repos/{NAME}/branches/main");
    let mut changed: Value = serde_json::from_slice(&transport.responses[&branch].body).unwrap();
    let new_base = "d".repeat(40);
    changed["commit"]["sha"] = json!(new_base);
    transport.responses.insert(branch, response(&changed));
    for name in ["lanes.json", "executor.json"] {
        let old = format!(
            "/repos/{NAME}/contents/.mergemaster/{name}?ref={}",
            original.base
        );
        let r = transport.responses.remove(&old).unwrap();
        transport.responses.insert(
            format!("/repos/{NAME}/contents/.mergemaster/{name}?ref={new_base}"),
            r,
        );
    }
    let (report, _) = scan(&mut ledger, &enrollment(), transport, NOW + 60);
    assert_eq!(report.status, Status::DiscoveryComplete);
    let state = ledger.read(&key(7)).unwrap();
    assert_eq!(state.latest().unwrap().number, 1);
    assert_eq!(state.latest().unwrap().descriptor, original);
}
#[test]
fn close_merge_and_head_deletion_cancel_only_unstarted_work() {
    for event in ["closed", "merged", "head_deleted"] {
        let temp = tempfile::tempdir().unwrap();
        let mut ledger = Ledger::open(temp.path().join("state")).unwrap();
        let (_, mut transport) = scan(&mut ledger, &enrollment(), Recorded::new(), NOW);
        let current = ledger.read(&key(7)).unwrap().latest().unwrap().clone();
        ledger
            .apply(
                &key(7),
                Command::ClaimStart {
                    generation: current.number,
                    descriptor: current.descriptor,
                    handle: AttemptHandle {
                        host: "host".into(),
                        boot_id: "12345678-1234-1234-1234-123456789abc".into(),
                        unit: "lane.service".into(),
                        invocation_id: "a".repeat(32),
                        attempt: 1,
                    },
                },
            )
            .unwrap();
        if event == "head_deleted" {
            transport
                .responses
                .get_mut(&format!("/repos/{NAME}/git/ref/heads/topic"))
                .unwrap()
                .status = 404;
        } else {
            transport.closed(event == "merged");
        }
        let (report, _) = scan(&mut ledger, &enrollment(), transport, NOW + 60);
        assert_eq!(report.status, Status::DiscoveryComplete);
        assert!(!ledger.read(&key(8)).unwrap().is_open());
        assert!(ledger.read(&key(8)).unwrap().desired().is_none());
        let running = ledger.read(&key(7)).unwrap();
        assert!(!running.is_open());
        assert!(running.running().is_some());
    }
}
#[test]
fn de_enrollment_closes_before_any_network_or_cooldown() {
    let temp = tempfile::tempdir().unwrap();
    let mut ledger = Ledger::open(temp.path().join("state")).unwrap();
    scan(&mut ledger, &enrollment(), Recorded::new(), NOW);
    let mut config = enrollment();
    config.repositories.clear();
    let (report, transport) = scan(&mut ledger, &config, Recorded::default(), NOW + 1);
    assert_eq!(report.status, Status::NotRun);
    assert!(transport.calls.is_empty());
    for key in ledger.work_keys().unwrap() {
        assert!(!ledger.read(&key).unwrap().is_open());
    }
}
#[test]
fn removing_lane_from_base_cancels_existing_subjects() {
    let temp = tempfile::tempdir().unwrap();
    let mut ledger = Ledger::open(temp.path().join("state")).unwrap();
    let (_, mut transport) = scan(&mut ledger, &enrollment(), Recorded::new(), NOW);
    let base = ledger
        .read(&key(7))
        .unwrap()
        .latest()
        .unwrap()
        .descriptor
        .base
        .clone();
    transport.responses.insert(
        format!("/repos/{NAME}/contents/.mergemaster/executor.json?ref={base}"),
        contents(
            "executor.json",
            &json!({"version":1,"launcher_identity":"isolated-v1","lanes":{}}),
        ),
    );
    scan(&mut ledger, &enrollment(), transport, NOW + 60);
    for key in ledger.work_keys().unwrap() {
        assert!(!ledger.read(&key).unwrap().is_open());
    }
}
#[test]
fn non_enrolled_base_is_not_run_and_cancels_prior_pending_pr() {
    let temp = tempfile::tempdir().unwrap();
    let mut ledger = Ledger::open(temp.path().join("state")).unwrap();
    let (_, mut transport) = scan(&mut ledger, &enrollment(), Recorded::new(), NOW);
    let mut pull = Recorded::pull(7);
    pull["base"]["ref"] = json!("untrusted");
    transport
        .responses
        .insert(page(1), response(&json!([pull, Recorded::pull(8)])));
    let (report, _) = scan(&mut ledger, &enrollment(), transport, NOW + 60);
    assert_eq!(report.status, Status::NotRun);
    assert!(report.not_run.iter().any(|r| r.pull_request == Some(7)));
    assert!(!ledger.read(&key(7)).unwrap().is_open());
    assert!(ledger.read(&key(8)).unwrap().is_open());
}
#[test]
fn incomplete_pagination_never_commits_work_or_cursors() {
    let temp = tempfile::tempdir().unwrap();
    let mut ledger = Ledger::open(temp.path().join("state")).unwrap();
    let mut config = enrollment();
    config.max_pages = 1;
    let mut transport = Recorded::new();
    transport.responses.get_mut(&page(1)).unwrap().headers.insert("link".into(),format!("<https://api.github.com/repos/{NAME}/pulls?state=open&per_page=100&page=2>; rel=\"next\""));
    let (report, _) = scan(&mut ledger, &config, transport, NOW);
    assert_eq!(report.status, Status::NotRun);
    assert!(ledger.work_keys().unwrap().is_empty());
    assert!(
        ledger
            .cursor(&DiscoveryKey {
                repository_id: ID,
                resource: "discovery-v1:repository".into()
            })
            .unwrap()
            .is_none()
    );
}
#[test]
fn cached_304_page_still_follows_its_committed_next_link() {
    let temp = tempfile::tempdir().unwrap();
    let mut ledger = Ledger::open(temp.path().join("state")).unwrap();
    let mut transport = Recorded::new();
    transport.responses.get_mut(&page(1)).unwrap().headers.insert("link".into(),format!("<https://api.github.com/repositories/{ID}/pulls?state=open&per_page=100&page=2>; rel=\"next\""));
    transport.responses.insert(page(2), response(&json!([])));
    let (_, mut transport) = scan(&mut ledger, &enrollment(), transport, NOW);
    transport.calls.clear();
    transport.conditional = true;
    let (report, transport) = scan(&mut ledger, &enrollment(), transport, NOW + 60);
    assert_eq!(report.status, Status::DiscoveryComplete);
    assert!(transport.calls.iter().any(|(p, _)| p == &page(2)));
}
#[test]
fn durable_backoff_and_private_anonymous_refusal_make_no_extra_requests() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("state");
    let mut ledger = Ledger::open(&path).unwrap();
    let mut transport = Recorded::new();
    let r = transport
        .responses
        .get_mut(&format!("/repos/{NAME}"))
        .unwrap();
    r.status = 429;
    r.headers.insert("retry-after".into(), "300".into());
    let (report, transport) = scan(&mut ledger, &enrollment(), transport, NOW);
    assert_eq!(report.status, Status::NotRun);
    assert_eq!(transport.calls.len(), 1);
    drop(ledger);
    let mut ledger = Ledger::open(&path).unwrap();
    let (report, transport) = scan(&mut ledger, &enrollment(), Recorded::default(), NOW + 60);
    assert_eq!(report.status, Status::NotRun);
    assert!(transport.calls.is_empty());
    assert!(report.retry_at.unwrap() >= NOW + 300);
    let mut config = enrollment();
    config.repositories[0].private = true;
    let (report, transport) = scan(&mut ledger, &config, Recorded::default(), NOW + 400);
    assert_eq!(report.status, Status::NotRun);
    assert!(report.not_run[0].reason.contains("no discovery credential"));
    assert!(transport.calls.is_empty());
}
#[test]
fn request_bound_missing_policy_and_moving_head_fail_closed() {
    for case in ["budget", "missing_policy", "moved_head", "wrong_id"] {
        let temp = tempfile::tempdir().unwrap();
        let mut ledger = Ledger::open(temp.path().join("state")).unwrap();
        let mut config = enrollment();
        let mut transport = Recorded::new();
        match case {
            "budget" => config.max_requests = 1,
            "missing_policy" => {
                let base = "9dbfba45d56aaa2f5abdfe5634e2d53591b77e05";
                transport
                    .responses
                    .get_mut(&format!(
                        "/repos/{NAME}/contents/.mergemaster/executor.json?ref={base}"
                    ))
                    .unwrap()
                    .status = 404;
            }
            "moved_head" => {
                transport.responses.insert(format!("/repos/{NAME}/git/ref/heads/topic"),response(&json!({"ref":"refs/heads/topic","object":{"type":"commit","sha":"e".repeat(40)}})));
            }
            "wrong_id" => {
                transport.responses.insert(
                    format!("/repos/{NAME}"),
                    response(
                        &json!({"id":99,"full_name":NAME,"default_branch":"main","private":false}),
                    ),
                );
            }
            _ => unreachable!(),
        }
        let (report, _) = scan(&mut ledger, &config, transport, NOW);
        assert_eq!(report.status, Status::NotRun);
        assert!(ledger.work_keys().unwrap().is_empty());
    }
}
#[test]
fn stale_etag_only_cursor_is_refetched_without_validator() {
    let temp = tempfile::tempdir().unwrap();
    let mut ledger = Ledger::open(temp.path().join("state")).unwrap();
    ledger
        .set_cursor(
            &DiscoveryKey {
                repository_id: ID,
                resource: "discovery-v1:repository".into(),
            },
            mergemaster_executor::storage::DiscoveryCursor {
                etag: "\"legacy\"".into(),
                response: None,
            },
        )
        .unwrap();
    let (report, transport) = scan(&mut ledger, &enrollment(), Recorded::new(), NOW);
    assert_eq!(report.status, Status::DiscoveryComplete);
    assert!(transport.calls[0].1.is_none());
}

#[test]
fn deleting_verified_base_declaration_de_enrolls_and_is_not_run() {
    let temp = tempfile::tempdir().unwrap();
    let mut ledger = Ledger::open(temp.path().join("state")).unwrap();
    let (_, mut transport) = scan(&mut ledger, &enrollment(), Recorded::new(), NOW);
    let base = ledger
        .read(&key(7))
        .unwrap()
        .latest()
        .unwrap()
        .descriptor
        .base
        .clone();
    transport
        .responses
        .get_mut(&format!(
            "/repos/{NAME}/contents/.mergemaster/executor.json?ref={base}"
        ))
        .unwrap()
        .status = 404;
    let (report, _) = scan(&mut ledger, &enrollment(), transport, NOW + 60);
    assert_eq!(report.status, Status::NotRun);
    assert!(report.not_run[0].reason.contains("declaration absent"));
    for key in ledger.work_keys().unwrap() {
        assert!(!ledger.read(&key).unwrap().is_open());
    }
}

#[test]
fn alternate_base_requires_operator_allowlist_and_github_protection() {
    for protected in [false, true] {
        let temp = tempfile::tempdir().unwrap();
        let mut ledger = Ledger::open(temp.path().join("state")).unwrap();
        let mut config = enrollment();
        config.repositories[0]
            .protected_branches
            .push("release".into());
        let mut transport = Recorded::new();
        let source = &transport.responses[&format!("/repos/{NAME}/branches/main")];
        let mut branch: Value = serde_json::from_slice(&source.body).unwrap();
        branch["name"] = json!("release");
        branch["protected"] = json!(protected);
        transport
            .responses
            .insert(format!("/repos/{NAME}/branches/release"), response(&branch));
        let mut pull = Recorded::pull(7);
        pull["base"]["ref"] = json!("release");
        transport
            .responses
            .insert(page(1), response(&json!([pull])));
        let (report, _) = scan(&mut ledger, &config, transport, NOW);
        if protected {
            assert_eq!(report.status, Status::DiscoveryComplete);
            assert_eq!(
                ledger
                    .read(&key(7))
                    .unwrap()
                    .desired()
                    .unwrap()
                    .admission
                    .descriptor
                    .base_ref,
                "release"
            );
        } else {
            assert_eq!(report.status, Status::NotRun);
            assert!(ledger.work_keys().unwrap().is_empty());
        }
    }
}

#[test]
fn standalone_cli_help_works_with_empty_path_and_environment() {
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_mm-executor"))
        .env_clear()
        .env("PATH", "")
        .arg("--help")
        .output()
        .unwrap();
    assert!(output.status.success());
    assert!(
        String::from_utf8(output.stdout)
            .unwrap()
            .contains("discover")
    );
}

#[test]
fn legacy_queue_lanes_do_not_opt_into_native_discovery() {
    let definitions = serde_json::to_vec(&json!({"version":1,"lanes":{
        "quick":{"events":["pull_request"],"argv":["check"]},
        "legacy":{"events":["queue","merge_group"],"argv":["check"]}
    }}))
    .unwrap();
    let mut profile = json!({"version":1,"launcher_identity":"isolated-v1","lanes":{
        "quick":{"max_hold_seconds":600}
    }});
    let allowed = ["isolated-v1".into()];
    assert!(
        mergemaster_executor::discovery_policy::parse(
            &definitions,
            &serde_json::to_vec(&profile).unwrap(),
            &allowed
        )
        .is_ok()
    );
    profile["lanes"]["legacy"] = json!({"max_hold_seconds":600});
    assert!(
        mergemaster_executor::discovery_policy::parse(
            &definitions,
            &serde_json::to_vec(&profile).unwrap(),
            &allowed
        )
        .is_err()
    );
}
