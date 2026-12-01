//! Bounded, GET-only GitHub discovery. No credential acquisition or retry loop.

use std::collections::BTreeMap;
use std::fmt;
use std::io::{Read, Write};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use serde::Deserialize;

pub const MAX_BODY_BYTES: usize = 4 * 1024 * 1024;
const MAX_HEADER_BYTES: usize = 64 * 1024;
const MAX_TIMEOUT_SECONDS: u64 = 60;

#[derive(Debug, PartialEq, Eq)]
pub struct Response {
    pub status: u16,
    pub headers: BTreeMap<String, String>,
    pub body: Vec<u8>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum HttpError {
    NotRun {
        reason: String,
        retry_at: Option<u64>,
    },
}

impl fmt::Display for HttpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotRun { reason, .. } => write!(f, "discovery NOT RUN: {reason}"),
        }
    }
}
impl std::error::Error for HttpError {}

fn refused(reason: &str) -> HttpError {
    HttpError::NotRun {
        reason: reason.into(),
        retry_at: None,
    }
}

pub trait Transport {
    /// Validated installation repository authority; None means public anonymous.
    fn repository_scope(&self) -> Option<u64> {
        None
    }

    /// Perform exactly one GET, without following redirects.
    ///
    /// # Errors
    /// Returns a sanitized refusal when the bounded request cannot complete.
    fn get(
        &mut self,
        path: &str,
        etag: Option<&str>,
        timeout_seconds: u64,
    ) -> Result<Response, HttpError>;
}

pub struct Client<T> {
    transport: T,
    max_requests: usize,
    deadline: u64,
    requests: usize,
    backoff_until: Option<u64>,
}

impl<T: Transport> Client<T> {
    #[must_use]
    pub const fn new(transport: T, max_requests: usize, deadline: u64) -> Self {
        Self {
            transport,
            max_requests,
            deadline,
            requests: 0,
            backoff_until: None,
        }
    }

    /// Fetch within the invocation's absolute Unix deadline and request budget.
    ///
    /// # Errors
    /// Refuses exhausted budgets, oversized responses, unsupported status codes,
    /// and rate limits. Never sleeps or retries.
    pub fn get(&mut self, path: &str, etag: Option<&str>, now: u64) -> Result<Response, HttpError> {
        validate_request(path, etag)?;
        if let Some(retry_at) = self.backoff_until.filter(|until| *until > now) {
            return Err(HttpError::NotRun {
                reason: "GitHub rate backoff".into(),
                retry_at: Some(retry_at),
            });
        }
        if now >= self.deadline || self.requests >= self.max_requests {
            return Err(refused("discovery request budget or deadline exhausted"));
        }
        self.requests += 1;
        let mut response =
            self.transport
                .get(path, etag, (self.deadline - now).min(MAX_TIMEOUT_SECONDS))?;
        if response.body.len() > MAX_BODY_BYTES {
            return Err(refused("GitHub body exceeds discovery limit"));
        }
        let mut headers = BTreeMap::new();
        let mut header_bytes = 0_usize;
        for (name, value) in response.headers {
            header_bytes = header_bytes
                .saturating_add(name.len())
                .saturating_add(value.len());
            if header_bytes > MAX_HEADER_BYTES || !valid_header(&name, &value) {
                return Err(refused("invalid or oversized GitHub headers"));
            }
            if headers.insert(name.to_ascii_lowercase(), value).is_some() {
                return Err(refused("duplicate GitHub response header"));
            }
        }
        response.headers = headers;
        let retry_at = retry_time(&response.headers, now);
        if response.status == 403 || response.status == 429 {
            let retry_at = retry_at.unwrap_or_else(|| now.saturating_add(60));
            self.backoff_until = Some(retry_at);
            return Err(HttpError::NotRun {
                reason: "GitHub access or rate limit refusal".into(),
                retry_at: Some(retry_at),
            });
        }
        if response
            .headers
            .get("x-ratelimit-remaining")
            .is_some_and(|value| value == "0")
        {
            self.backoff_until = Some(retry_at.unwrap_or_else(|| now.saturating_add(60)));
        }
        match response.status {
            200 | 304 | 404 => Ok(response),
            _ => Err(refused("unsupported GitHub response status")),
        }
    }

    #[must_use]
    pub const fn requests(&self) -> usize {
        self.requests
    }
    #[must_use]
    pub fn into_transport(self) -> T {
        self.transport
    }
    #[must_use]
    pub fn repository_scope(&self) -> Option<u64> {
        self.transport.repository_scope()
    }
}

fn retry_time(headers: &BTreeMap<String, String>, now: u64) -> Option<u64> {
    let reset = headers
        .get("x-ratelimit-reset")
        .and_then(|value| value.parse::<u64>().ok());
    let retry =
        headers.get("retry-after").and_then(|value| {
            value
                .parse::<u64>()
                .ok()
                .map(|seconds| now.saturating_add(seconds))
                .or_else(|| {
                    let target = chrono::DateTime::parse_from_rfc2822(value)
                        .ok()?
                        .timestamp();
                    let reference = headers
                        .get("date")
                        .and_then(|date| chrono::DateTime::parse_from_rfc2822(date).ok())
                        .map_or_else(
                            || i64::try_from(now).unwrap_or(i64::MAX),
                            |date| date.timestamp(),
                        );
                    Some(now.saturating_add(
                        u64::try_from(target.saturating_sub(reference)).unwrap_or(0),
                    ))
                })
        });
    reset
        .into_iter()
        .chain(retry)
        .max()
        .map(|time| time.max(now.saturating_add(1)))
}

fn valid_header(name: &str, value: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        && value
            .bytes()
            .all(|byte| byte == b'\t' || (byte >= 32 && byte != 127))
}

fn validate_request(path: &str, etag: Option<&str>) -> Result<(), HttpError> {
    if !path.starts_with('/')
        || path.starts_with("//")
        || path.len() > 8192
        || !path
            .bytes()
            .all(|byte| byte.is_ascii_graphic() && !matches!(byte, b'\\' | b'#' | b'"'))
        || etag.is_some_and(|value| value.len() > 1024 || !valid_header("etag", value))
    {
        return Err(refused("invalid GitHub request path or validator"));
    }
    Ok(())
}

/// Fixed-origin curl transport. Credentials are never inherited or put in argv.
/// The executable is an operator-owned absolute path, not candidate input.
pub struct CurlTransport {
    curl: PathBuf,
    token: Option<String>,
    credential_deadline: Option<Instant>,
    repository_id: Option<u64>,
}

#[derive(Deserialize)]
struct MintResponse {
    token: String,
    expires_at: String,
    permissions: BTreeMap<String, String>,
    repositories: Vec<MintRepository>,
    repository_selection: Option<String>,
}
#[derive(Deserialize)]
struct MintRepository {
    id: u64,
}

impl CurlTransport {
    /// Use the unauthenticated public GitHub API capability.
    ///
    /// # Errors
    /// Refuses a non-absolute curl executable path.
    pub fn anonymous(curl: PathBuf) -> Result<Self, HttpError> {
        if !curl.is_absolute() {
            return Err(refused("curl executable must be absolute"));
        }
        Ok(Self {
            curl,
            token: None,
            credential_deadline: None,
            repository_id: None,
        })
    }

    /// Accept an already-minted installation response from a trusted source.
    /// This is not proof of provenance: callers must own the credential source.
    ///
    /// # Errors
    /// Refuses broad permissions, multiple/wrong repositories, invalid tokens,
    /// or an expired/non-hourly mint response. Never acquires credentials.
    pub fn from_app_mint_response(
        curl: PathBuf,
        response: &[u8],
        expected_repository_id: u64,
        now: u64,
    ) -> Result<Self, HttpError> {
        let mut transport = Self::anonymous(curl)?;
        if response.len() > MAX_HEADER_BYTES {
            return Err(refused("invalid App mint response"));
        }
        let mint: MintResponse =
            serde_json::from_slice(response).map_err(|_| refused("invalid App mint response"))?;
        let permissions_ok = mint
            .permissions
            .get("contents")
            .is_some_and(|value| value == "read")
            && mint
                .permissions
                .get("pull_requests")
                .is_some_and(|value| value == "read")
            && mint.permissions.iter().all(|(name, value)| {
                matches!(name.as_str(), "contents" | "pull_requests" | "metadata")
                    && value == "read"
            });
        let expires = chrono::DateTime::parse_from_rfc3339(&mint.expires_at)
            .ok()
            .and_then(|date| u64::try_from(date.timestamp()).ok());
        let lifetime = expires
            .and_then(|expiry| expiry.checked_sub(now))
            .filter(|life| *life > 0 && *life <= 3600);
        if !permissions_ok
            || expected_repository_id == 0
            || mint.repositories.len() != 1
            || mint.repositories[0].id != expected_repository_id
            || mint
                .repository_selection
                .as_deref()
                .is_some_and(|selection| selection != "selected")
            || !mint.token.starts_with("ghs_")
            || !(8..=1024).contains(&mint.token.len())
            || !mint
                .token
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
        {
            return Err(refused(
                "App credential is not repository-scoped read-only discovery authority",
            ));
        }
        let lifetime = lifetime.ok_or_else(|| refused("invalid App credential expiry"))?;
        transport.token = Some(mint.token);
        transport.credential_deadline = Some(Instant::now() + Duration::from_secs(lifetime));
        transport.repository_id = Some(expected_repository_id);
        Ok(transport)
    }
}

fn curl_command(curl: &std::path::Path, path: &str, etag: Option<&str>, timeout: u64) -> Command {
    let mut command = Command::new(curl);
    command.env_clear().args([
        "--disable",
        "--silent",
        "--show-error",
        "--globoff",
        "--path-as-is",
        "--proto",
        "=https",
        "--proto-redir",
        "=https",
        "--max-redirs",
        "0",
        "--proxy",
        "",
        "--noproxy",
        "*",
        "--request",
        "GET",
        "--include",
        "--max-time",
        &timeout.to_string(),
        "--connect-timeout",
        &timeout.min(10).to_string(),
        "--max-filesize",
        &MAX_BODY_BYTES.to_string(),
        "--header",
        "Accept: application/vnd.github+json",
        "--header",
        "X-GitHub-Api-Version: 2022-11-28",
        "--user-agent",
        "mergemaster-discovery",
        "--config",
        "-",
    ]);
    // Opaque ETags stay literal argv, never curl configuration syntax.
    if let Some(etag) = etag {
        command
            .arg("--header")
            .arg(format!("If-None-Match: {etag}"));
    }
    command
        .arg("--url")
        .arg(format!("https://api.github.com{path}"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    command
}

impl Transport for CurlTransport {
    fn repository_scope(&self) -> Option<u64> {
        self.repository_id
    }

    fn get(
        &mut self,
        path: &str,
        etag: Option<&str>,
        timeout_seconds: u64,
    ) -> Result<Response, HttpError> {
        validate_request(path, etag)?;
        if timeout_seconds == 0
            || self
                .credential_deadline
                .is_some_and(|deadline| Instant::now() >= deadline)
        {
            return Err(refused("request deadline or App credential expired"));
        }
        let timeout = timeout_seconds.min(MAX_TIMEOUT_SECONDS);
        let mut command = curl_command(&self.curl, path, etag, timeout);
        let mut child = command.spawn().map_err(|error| HttpError::NotRun {
            reason: format!("cannot start discovery curl: {error}"),
            retry_at: None,
        })?;
        let mut input = child
            .stdin
            .take()
            .ok_or_else(|| refused("curl stdin unavailable"))?;
        let configured = self.token.as_ref().map_or(Ok(()), |token| {
            writeln!(input, "header = \"Authorization: Bearer {token}\"")
        });
        drop(input);
        if configured.is_err() {
            let _ = child.kill();
            let _ = child.wait();
            return Err(refused("cannot supply discovery credential"));
        }
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| refused("curl stdout unavailable"))?;
        let (sender, receiver) = mpsc::channel();
        // Keep the channel connected after the reader finishes, allowing bounded
        // recv_timeout waits even if a faulty executable closes stdout early.
        let keepalive = sender.clone();
        let _reader = std::thread::spawn(move || {
            let mut bytes = Vec::new();
            let result = stdout
                .take((MAX_BODY_BYTES + MAX_HEADER_BYTES + 1) as u64)
                .read_to_end(&mut bytes);
            let _ = sender.send(result.map(|_| bytes));
        });
        let deadline = Instant::now() + Duration::from_secs(timeout);
        let mut output = None;
        let result = loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                break Err(refused("discovery curl timed out"));
            }
            match receiver.recv_timeout(remaining.min(Duration::from_millis(10))) {
                Ok(Ok(bytes)) if bytes.len() <= MAX_BODY_BYTES + MAX_HEADER_BYTES => {
                    output = Some(bytes);
                }
                Ok(_) => {
                    break Err(refused(
                        "discovery curl output exceeds limit or cannot be read",
                    ));
                }
                Err(mpsc::RecvTimeoutError::Timeout) => {}
                Err(mpsc::RecvTimeoutError::Disconnected) => {
                    break Err(refused("discovery curl output unavailable"));
                }
            }
            match child.try_wait() {
                Ok(Some(status)) if !status.success() => {
                    break Err(refused("discovery curl failed"));
                }
                Ok(Some(_)) if output.is_some() => break Ok(output.take().unwrap_or_default()),
                Ok(_) => {}
                Err(_) => break Err(refused("cannot observe discovery curl")),
            }
        };
        drop(keepalive);
        if result.is_err() {
            let _ = child.kill();
        }
        let _ = child.wait();
        parse_response(result?)
    }
}

fn parse_response(mut bytes: Vec<u8>) -> Result<Response, HttpError> {
    let mut offset = 0;
    loop {
        let remaining = &bytes[offset..];
        let end = remaining
            .windows(4)
            .position(|window| window == b"\r\n\r\n")
            .ok_or_else(|| refused("invalid GitHub response headers"))?;
        offset += end + 4;
        if offset > MAX_HEADER_BYTES {
            return Err(refused("GitHub headers exceed discovery limit"));
        }
        let text = std::str::from_utf8(&remaining[..end])
            .map_err(|_| refused("invalid GitHub response headers"))?;
        let mut lines = text.split("\r\n");
        let mut status = lines.next().unwrap_or_default().split_whitespace();
        if !matches!(
            status.next(),
            Some("HTTP/1.0" | "HTTP/1.1" | "HTTP/2" | "HTTP/3")
        ) {
            return Err(refused("invalid GitHub HTTP version"));
        }
        let status = status
            .next()
            .and_then(|value| value.parse::<u16>().ok())
            .filter(|value| (100..=599).contains(value))
            .ok_or_else(|| refused("invalid GitHub status"))?;
        let mut headers = BTreeMap::new();
        for line in lines {
            let (name, value) = line
                .split_once(':')
                .ok_or_else(|| refused("invalid GitHub response header"))?;
            let value = value.trim();
            if !valid_header(name, value)
                || headers
                    .insert(name.to_ascii_lowercase(), value.to_owned())
                    .is_some()
            {
                return Err(refused("invalid or duplicate GitHub response header"));
            }
        }
        if (100..200).contains(&status) {
            continue;
        }
        if bytes.len() - offset > MAX_BODY_BYTES {
            return Err(refused("GitHub body exceeds discovery limit"));
        }
        bytes.drain(..offset);
        return Ok(Response {
            status,
            headers,
            body: bytes,
        });
    }
}
