//! One bounded observation pass. Discovery completion is never execution evidence.
use crate::discovery_http::{Client, HttpError, Transport};
use crate::discovery_policy::{self, Lane};
use crate::model::{CancellationReason, Command, EventStream, Occurrence, WorkDescriptor, WorkKey};
use crate::storage::{
    CachedResponse, DiscoveryCursor, DiscoveryKey, DiscoveryPoll, Ledger, LedgerError,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Enrollment {
    pub version: u32,
    pub repositories: Vec<Repository>,
    pub interval_seconds: u64,
    pub max_requests: usize,
    pub max_pages: usize,
}
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Repository {
    pub repository_id: u64,
    pub repository: String,
    pub default_branch: String,
    pub protected_branches: Vec<String>,
    pub allowed_launchers: Vec<String>,
    pub private: bool,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    DiscoveryComplete,
    NotRun,
}
#[derive(Debug, Serialize)]
pub struct NotRun {
    pub repository_id: u64,
    pub pull_request: Option<u64>,
    pub reason: String,
}
#[derive(Debug, Serialize)]
pub struct Report {
    pub status: Status,
    pub requests: usize,
    pub changed: usize,
    pub repositories_scanned: usize,
    pub not_run: Vec<NotRun>,
    pub retry_at: Option<u64>,
}
#[derive(Debug)]
pub enum Error {
    Configuration(&'static str),
    Ledger(LedgerError),
}
impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Configuration(s) => f.write_str(s),
            Self::Ledger(e) => e.fmt(f),
        }
    }
}
impl std::error::Error for Error {}
impl From<LedgerError> for Error {
    fn from(e: LedgerError) -> Self {
        Self::Ledger(e)
    }
}
fn segment(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
}
fn valid_reference(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 256
        && !s.starts_with('-')
        && !s.contains("..")
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"/._-".contains(&b))
}
impl Enrollment {
    /// Validate trusted operator input before changing any ledger cell.
    ///
    /// # Errors
    /// Refuses unsupported versions, identities and unbounded polling settings.
    pub fn validate(&self) -> Result<(), Error> {
        if self.version != 1
            || self.repositories.len() > 16
            || !(60..=3600).contains(&self.interval_seconds)
            || !(1..=256).contains(&self.max_requests)
            || !(1..=100).contains(&self.max_pages)
        {
            return Err(Error::Configuration(
                "invalid discovery enrollment or polling bounds",
            ));
        }
        let mut ids = BTreeSet::new();
        let mut names = BTreeSet::new();
        for repo in &self.repositories {
            let parts: Vec<_> = repo.repository.split('/').collect();
            if repo.repository_id == 0
                || parts.len() != 2
                || !parts.iter().all(|s| segment(s))
                || !ids.insert(repo.repository_id)
                || !names.insert(repo.repository.to_ascii_lowercase())
                || !valid_reference(&repo.default_branch)
                || repo.protected_branches.len() > 16
                || repo.protected_branches.iter().any(|r| !valid_reference(r))
                || repo
                    .protected_branches
                    .iter()
                    .collect::<BTreeSet<_>>()
                    .len()
                    != repo.protected_branches.len()
                || repo.allowed_launchers.is_empty()
                || repo.allowed_launchers.len() > 16
                || repo.allowed_launchers.iter().any(|s| {
                    s.is_empty() || s.len() > 256 || !s.bytes().all(|b| b.is_ascii_graphic())
                })
            {
                return Err(Error::Configuration(
                    "invalid or duplicate discovery repository enrollment",
                ));
            }
        }
        Ok(())
    }
}
fn refused(reason: &str) -> HttpError {
    HttpError::NotRun {
        reason: reason.into(),
        retry_at: None,
    }
}
fn string<'a>(v: &'a Value, key: &str) -> Result<&'a str, HttpError> {
    v.get(key)
        .and_then(Value::as_str)
        .ok_or_else(|| refused("malformed GitHub response"))
}
fn number(v: &Value, key: &str) -> Result<u64, HttpError> {
    v.get(key)
        .and_then(Value::as_u64)
        .filter(|n| *n > 0)
        .ok_or_else(|| refused("malformed GitHub identity"))
}
fn sha(s: &str) -> Result<&str, HttpError> {
    if [40, 64].contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        Ok(s)
    } else {
        Err(refused("malformed GitHub object identity"))
    }
}
fn encode(s: &str) -> String {
    let mut encoded = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
            encoded.push(char::from(b));
        } else {
            use std::fmt::Write;
            write!(encoded, "%{b:02X}").expect("String formatting");
        }
    }
    encoded
}
struct JsonResponse {
    value: Value,
    link: Option<String>,
}
enum HeadSnapshot {
    Deleted,
    Moved,
    Ready { head: String, tree: String },
}
// A moved fork costs two reads, one fresh PR read, then three resolution reads.
const MAX_PULL_REQUESTS: usize = 6;
struct Scan<'a, T> {
    ledger: &'a Ledger,
    client: &'a mut Client<T>,
    repo: &'a Repository,
    now: u64,
    cached: Vec<(DiscoveryKey, DiscoveryCursor)>,
    bytes: usize,
    next_poll: u64,
    started: std::time::Instant,
    request_limit: usize,
    pull_request_end: Option<usize>,
}
impl<T: Transport> Scan<'_, T> {
    fn get(
        &mut self,
        path: &str,
        slot: &str,
        cache: bool,
    ) -> Result<Option<JsonResponse>, HttpError> {
        if self
            .pull_request_end
            .is_some_and(|end| self.client.requests() >= end)
        {
            return Err(refused("PR request sub-budget exhausted; NOT RUN"));
        }
        if self.client.requests() >= self.request_limit {
            return Err(refused("incomplete scan: operator request bound reached"));
        }
        let key = DiscoveryKey {
            repository_id: self.repo.repository_id,
            resource: format!("discovery-v1:{slot}"),
        };
        let old = if cache {
            self.ledger
                .cursor(&key)
                .map_err(|_| refused("discovery cursor unavailable or corrupt"))?
        } else {
            None
        };
        let usable = old
            .as_ref()
            .filter(|c| c.response.as_ref().is_some_and(|s| s.path == path));
        let current = self.now.saturating_add(self.started.elapsed().as_secs());
        let response = self
            .client
            .get(path, usable.map(|c| c.etag.as_str()), current)?;
        if response
            .headers
            .get("x-ratelimit-remaining")
            .is_some_and(|n| n == "0" || n == "1")
            && let Some(reset) = response
                .headers
                .get("x-ratelimit-reset")
                .and_then(|s| s.parse::<u64>().ok())
        {
            self.next_poll = self.next_poll.max(reset.saturating_add(1));
        }
        match response.status {
            404 => Ok(None),
            304 => {
                let snapshot = usable
                    .and_then(|c| c.response.as_ref())
                    .ok_or_else(|| refused("304 without a matching durable snapshot"))?;
                self.bytes = self
                    .bytes
                    .checked_add(snapshot.json.len())
                    .ok_or_else(|| refused("cached response budget exceeded"))?;
                if self.bytes > 8 * 1024 * 1024 {
                    return Err(refused("cached response budget exceeded"));
                }
                let value = serde_json::from_str(&snapshot.json)
                    .map_err(|_| refused("corrupt cached GitHub JSON"))?;
                Ok(Some(JsonResponse {
                    value,
                    link: snapshot.link.clone(),
                }))
            }
            200 => {
                if response.body.len() > 1_048_576 {
                    return Err(refused(
                        "discovery JSON response exceeds 1 MiB snapshot bound",
                    ));
                }
                self.bytes = self
                    .bytes
                    .checked_add(response.body.len())
                    .ok_or_else(|| refused("discovery response budget exceeded"))?;
                if self.bytes > 8 * 1024 * 1024 {
                    return Err(refused("discovery response budget exceeded"));
                }
                let json = String::from_utf8(response.body)
                    .map_err(|_| refused("GitHub response is not UTF-8 JSON"))?;
                let value =
                    serde_json::from_str(&json).map_err(|_| refused("malformed GitHub JSON"))?;
                let link = response.headers.get("link").cloned();
                if cache && let Some(etag) = response.headers.get("etag") {
                    self.cached.push((
                        key,
                        DiscoveryCursor {
                            etag: etag.clone(),
                            response: Some(CachedResponse {
                                path: path.into(),
                                json,
                                link: link.clone(),
                            }),
                        },
                    ));
                }
                Ok(Some(JsonResponse { value, link }))
            }
            _ => Err(refused("unexpected discovery HTTP status")),
        }
    }
    fn required(&mut self, path: &str, slot: &str, cache: bool) -> Result<JsonResponse, HttpError> {
        self.get(path, slot, cache)?.ok_or_else(|| {
            refused("GitHub resource unavailable; no discovery credential or resource missing")
        })
    }
    fn branch(&mut self, reference: &str) -> Result<(String, String), HttpError> {
        let path = format!(
            "/repos/{}/branches/{}",
            self.repo.repository,
            encode(reference)
        );
        let response = self
            .required(&path, &format!("branch:{reference}"), true)?
            .value;
        if string(&response, "name")? != reference {
            return Err(refused("branch identity mismatch"));
        }
        if reference != self.repo.default_branch
            && response.get("protected").and_then(Value::as_bool) != Some(true)
        {
            return Err(refused("enrolled alternate BASE is not protected"));
        }
        let commit = &response["commit"];
        let head = sha(string(commit, "sha")?)?.to_owned();
        let tree = sha(string(&commit["commit"]["tree"], "sha")?)?.to_owned();
        Ok((head, tree))
    }
    fn policy(&mut self, reference: &str, base: &str) -> Result<Option<Vec<Lane>>, HttpError> {
        let Some(lanes) = self.file(reference, base, "lanes.json")? else {
            return Ok(None);
        };
        let Some(executor) = self.file(reference, base, "executor.json")? else {
            return Ok(None);
        };
        discovery_policy::parse(&lanes, &executor, &self.repo.allowed_launchers)
            .map(Some)
            .map_err(|e| refused(&format!("BASE execution declaration refused: {e}")))
    }
    fn file(
        &mut self,
        reference: &str,
        base: &str,
        name: &str,
    ) -> Result<Option<Vec<u8>>, HttpError> {
        use base64::Engine;
        let path = format!(
            "/repos/{}/contents/.mergemaster/{name}?ref={base}",
            self.repo.repository
        );
        let Some(response) = self.get(&path, &format!("policy:{reference}:{name}"), true)? else {
            return Ok(None);
        };
        let value = response.value;
        if string(&value, "type")? != "file"
            || string(&value, "encoding")? != "base64"
            || string(&value, "path")? != format!(".mergemaster/{name}")
        {
            return Err(refused(
                "BASE execution declaration is not an exact regular file",
            ));
        }
        let content: String = string(&value, "content")?
            .chars()
            .filter(|c| !c.is_ascii_whitespace())
            .collect();
        base64::engine::general_purpose::STANDARD
            .decode(content)
            .map(Some)
            .map_err(|_| refused("malformed BASE content encoding"))
    }
    fn pulls(&mut self, max_pages: usize) -> Result<BTreeMap<u64, Value>, HttpError> {
        let mut pulls = BTreeMap::new();
        for page in 1..=max_pages {
            let path = format!(
                "/repos/{}/pulls?state=open&sort=created&direction=asc&per_page=100&page={page}",
                self.repo.repository
            );
            let response = self.required(&path, &format!("pulls:{page}"), true)?;
            let items = response
                .value
                .as_array()
                .filter(|a| a.len() <= 100)
                .ok_or_else(|| refused("malformed PR page"))?;
            for pull in items {
                let id = number(pull, "number")?;
                if pulls.insert(id, pull.clone()).is_some() {
                    return Err(refused("inconsistent duplicate PR pagination"));
                }
            }
            if !has_next(response.link.as_deref(), self.repo, page + 1)? {
                return Ok(pulls);
            }
        }
        Err(refused("incomplete PR scan: page bound reached"))
    }
    fn head(&mut self, pull: &Value, id: u64) -> Result<HeadSnapshot, HttpError> {
        let head = &pull["head"];
        let Some(repository) = head.get("repo").filter(|v| !v.is_null()) else {
            return Ok(HeadSnapshot::Deleted);
        };
        let full_name = string(repository, "full_name")?;
        let parts: Vec<_> = full_name.split('/').collect();
        if parts.len() != 2 || !parts.iter().all(|p| segment(p)) {
            return Err(refused("malformed head repository"));
        }
        let repo_id = number(repository, "id")?;
        if repo_id == self.repo.repository_id
            && !full_name.eq_ignore_ascii_case(&self.repo.repository)
        {
            return Err(refused("head repository identity mismatch"));
        }
        if repo_id != self.repo.repository_id && self.client.repository_scope().is_some() {
            return Err(refused(
                "fork head needs its own scoped discovery credential",
            ));
        }
        if repo_id != self.repo.repository_id {
            let visible = self
                .required(
                    &format!("/repos/{full_name}"),
                    &format!("head-repo:{id}"),
                    true,
                )?
                .value;
            if number(&visible, "id")? != repo_id || string(&visible, "full_name")? != full_name {
                return Err(refused("head repository identity mismatch"));
            }
        }
        let reference = string(head, "ref")?;
        if !valid_reference(reference) {
            return Err(refused("malformed head branch"));
        }
        let path = format!("/repos/{full_name}/git/ref/heads/{}", encode(reference));
        let Some(branch) = self.get(&path, &format!("head-ref:{id}"), true)? else {
            return Ok(HeadSnapshot::Deleted);
        };
        if string(&branch.value, "ref")? != format!("refs/heads/{reference}")
            || string(&branch.value["object"], "type")? != "commit"
        {
            return Err(refused("head reference identity mismatch"));
        }
        let observed = sha(string(&branch.value["object"], "sha")?)?;
        let expected = sha(string(head, "sha")?)?;
        if observed != expected {
            return Ok(HeadSnapshot::Moved);
        }
        let commit = self
            .required(
                &format!("/repos/{full_name}/git/commits/{expected}"),
                &format!("head-commit:{id}"),
                true,
            )?
            .value;
        if sha(string(&commit, "sha")?)? != expected {
            return Err(refused("head commit identity mismatch"));
        }
        Ok(HeadSnapshot::Ready {
            head: expected.into(),
            tree: sha(string(&commit["tree"], "sha")?)?.into(),
        })
    }
}
fn has_next(link: Option<&str>, repo: &Repository, page: usize) -> Result<bool, HttpError> {
    let Some(link) = link else { return Ok(false) };
    let mut next = false;
    for part in link.split(',') {
        let part = part.trim();
        let Some((url, params)) = part.strip_prefix('<').and_then(|s| s.split_once('>')) else {
            return Err(refused("malformed pagination link"));
        };
        if !params.split(';').any(|p| p.trim() == "rel=\"next\"") {
            continue;
        }
        if next {
            return Err(refused("duplicate pagination next link"));
        }
        let path = url
            .strip_prefix("https://api.github.com/")
            .ok_or_else(|| refused("untrusted pagination host"))?;
        let (resource, query) = path
            .split_once('?')
            .ok_or_else(|| refused("malformed pagination query"))?;
        if resource != format!("repos/{}/pulls", repo.repository)
            && resource != format!("repositories/{}/pulls", repo.repository_id)
        {
            return Err(refused("pagination repository mismatch"));
        }
        let mut fields = BTreeMap::new();
        for field in query.split('&') {
            let (key, value) = field
                .split_once('=')
                .ok_or_else(|| refused("malformed pagination query"))?;
            if fields.insert(key, value).is_some() {
                return Err(refused("duplicate pagination query"));
            }
        }
        if fields.get("page").and_then(|v| v.parse::<usize>().ok()) != Some(page)
            || fields.get("per_page") != Some(&"100")
            || fields.get("state") != Some(&"open")
            || fields.iter().any(|(k, v)| {
                !matches!(
                    (*k, *v),
                    ("page", _)
                        | ("per_page", "100")
                        | ("state", "open")
                        | ("sort", "created")
                        | ("direction", "asc")
                )
            })
        {
            return Err(refused("inconsistent pagination continuation"));
        }
        next = true;
    }
    Ok(next)
}
struct Ready {
    descriptor: WorkDescriptor,
    occurrence: Option<Occurrence>,
}
struct Planned {
    ready: BTreeMap<WorkKey, Ready>,
    close: BTreeMap<WorkKey, CancellationReason>,
    not_run: Vec<NotRun>,
    deferred: BTreeSet<u64>,
}
fn descriptor(
    repo: &Repository,
    reference: &str,
    base: &str,
    head: &str,
    tree: &str,
    lane: &Lane,
) -> WorkDescriptor {
    WorkDescriptor {
        repository: repo.repository.clone(),
        base_ref: reference.into(),
        base: base.into(),
        head: head.into(),
        tree: tree.into(),
        policy_digest: lane.policy_digest.clone(),
        input_digest: lane.input_digest.clone(),
        launcher_identity: lane.launcher_identity.clone(),
    }
}
struct Base {
    head: String,
    tree: String,
    lanes: Vec<Lane>,
    configured: bool,
}

fn bases<T: Transport>(scan: &mut Scan<'_, T>) -> Result<BTreeMap<String, Base>, HttpError> {
    let repo = scan.repo;
    let metadata = scan
        .required(&format!("/repos/{}", repo.repository), "repository", true)?
        .value;
    if number(&metadata, "id")? != repo.repository_id
        || !string(&metadata, "full_name")?.eq_ignore_ascii_case(&repo.repository)
        || string(&metadata, "default_branch")? != repo.default_branch
    {
        return Err(refused(
            "operator-enrolled repository/default branch mismatch",
        ));
    }
    if metadata
        .get("private")
        .and_then(Value::as_bool)
        .ok_or_else(|| refused("missing repository visibility"))?
        && scan.client.repository_scope().is_none()
    {
        return Err(refused("no discovery credential for private enrollment"));
    }
    let mut bases = BTreeMap::new();
    for reference in std::iter::once(&repo.default_branch).chain(repo.protected_branches.iter()) {
        if bases.contains_key(reference) {
            continue;
        }
        let (head, tree) = scan.branch(reference)?;
        let policy = scan.policy(reference, &head)?;
        let configured = policy.is_some();
        bases.insert(
            reference.clone(),
            Base {
                head,
                tree,
                lanes: policy.unwrap_or_default(),
                configured,
            },
        );
    }
    Ok(bases)
}

fn defer_pull<T: Transport>(
    scan: &mut Scan<'_, T>,
    result: &mut Planned,
    id: u64,
    error: HttpError,
) {
    let HttpError::NotRun { reason, retry_at } = error;
    scan.next_poll = scan.next_poll.max(retry_at.unwrap_or(0));
    result.deferred.insert(id);
    result.not_run.push(NotRun {
        repository_id: scan.repo.repository_id,
        pull_request: Some(id),
        reason,
    });
}

fn observe_pulls<T: Transport>(
    scan: &mut Scan<'_, T>,
    bases: &BTreeMap<String, Base>,
    pulls: &BTreeMap<u64, Value>,
    known: &[WorkKey],
    result: &mut Planned,
) {
    for (id, pull) in pulls {
        scan.pull_request_end = Some(
            scan.client
                .requests()
                .saturating_add(MAX_PULL_REQUESTS)
                .min(scan.request_limit),
        );
        let observed = observe_pull(scan, bases, pull, *id, known, result, true);
        scan.pull_request_end = None;
        if let Err(error) = observed {
            defer_pull(scan, result, *id, error);
        }
    }
}

fn close_pull_keys(known: &[WorkKey], id: u64, reason: CancellationReason, result: &mut Planned) {
    for key in known
        .iter()
        .filter(|k| matches!(k.stream, EventStream::PullRequest {number} if number == id))
    {
        result.close.insert(key.clone(), reason);
    }
}

fn observe_pull<T: Transport>(
    scan: &mut Scan<'_, T>,
    bases: &BTreeMap<String, Base>,
    pull: &Value,
    id: u64,
    known: &[WorkKey],
    result: &mut Planned,
    retry_moved: bool,
) -> Result<(), HttpError> {
    let repo = scan.repo;
    if number(pull, "number")? != id {
        return Err(refused("PR identity mismatch"));
    }
    let state = string(pull, "state")?;
    if state == "closed" {
        close_pull_keys(known, id, closed_reason(pull), result);
        result.not_run.push(NotRun {
            repository_id: repo.repository_id,
            pull_request: Some(id),
            reason: "PR closed during discovery; pending work retired".into(),
        });
        return Ok(());
    }
    if state != "open" {
        return Err(refused("malformed PR state"));
    }
    if number(&pull["base"]["repo"], "id")? != repo.repository_id {
        return Err(refused("PR BASE repository mismatch"));
    }
    let reference = string(&pull["base"], "ref")?;
    let Some(base) = bases.get(reference) else {
        result.not_run.push(NotRun {
            repository_id: repo.repository_id,
            pull_request: Some(id),
            reason: "PR targets a non-enrolled BASE; NOT RUN".into(),
        });
        close_pull_keys(known, id, CancellationReason::DeEnrolled, result);
        return Ok(());
    };
    if !base
        .lanes
        .iter()
        .any(|l| l.events.iter().any(|e| e == "pull_request"))
    {
        return Ok(());
    }
    let head = scan.head(pull, id)?;
    if matches!(head, HeadSnapshot::Moved) {
        if !retry_moved {
            return Err(refused(
                "PR head moved again after one fresh PR read; NOT RUN",
            ));
        }
        let fresh = scan
            .required(
                &format!("/repos/{}/pulls/{id}", repo.repository),
                &format!("pull:{id}"),
                false,
            )?
            .value;
        // Recheck identity, state and BASE too: a retarget is not a head-only update.
        return observe_pull(scan, bases, &fresh, id, known, result, false);
    }
    plan_pull_head(repo, reference, base, id, &head, result);
    Ok(())
}

fn plan_pull_head(
    repo: &Repository,
    reference: &str,
    base: &Base,
    id: u64,
    head: &HeadSnapshot,
    result: &mut Planned,
) {
    for lane in base
        .lanes
        .iter()
        .filter(|l| l.events.iter().any(|e| e == "pull_request"))
    {
        let key = WorkKey {
            repository_id: repo.repository_id,
            lane: lane.name.clone(),
            stream: EventStream::PullRequest { number: id },
        };
        match head {
            HeadSnapshot::Ready { head, tree } => {
                result.ready.insert(
                    key,
                    Ready {
                        descriptor: descriptor(repo, reference, &base.head, head, tree, lane),
                        occurrence: None,
                    },
                );
            }
            HeadSnapshot::Deleted => {
                result.close.insert(key, CancellationReason::HeadDeleted);
            }
            HeadSnapshot::Moved => unreachable!("movement handled before admitting work"),
        }
    }
}

fn closed_reason(value: &Value) -> CancellationReason {
    if value.get("merged").and_then(Value::as_bool) == Some(true)
        || value.get("merged_at").is_some_and(|v| !v.is_null())
    {
        CancellationReason::Merged
    } else {
        CancellationReason::Closed
    }
}

fn enrolled_pull<T>(
    scan: &Scan<'_, T>,
    bases: &BTreeMap<String, Base>,
    key: &WorkKey,
) -> Result<bool, HttpError> {
    let state = scan
        .ledger
        .read(key)
        .map_err(|_| refused("ledger subject unavailable"))?;
    Ok(state.is_open()
        && state
            .latest()
            .and_then(|a| bases.get(&a.descriptor.base_ref))
            .is_some_and(|b| {
                b.lanes
                    .iter()
                    .any(|l| l.name == key.lane && l.events.iter().any(|e| e == "pull_request"))
            }))
}

fn closed_pull<T: Transport>(
    scan: &mut Scan<'_, T>,
    id: u64,
) -> Result<CancellationReason, HttpError> {
    let value = scan
        .required(
            &format!("/repos/{}/pulls/{id}", scan.repo.repository),
            &format!("pull:{id}"),
            true,
        )?
        .value;
    if number(&value, "number")? != id || string(&value, "state")? != "closed" {
        return Err(refused("PR changed during reconciliation; NOT RUN"));
    }
    Ok(closed_reason(&value))
}

fn retire_absent<T: Transport>(
    scan: &mut Scan<'_, T>,
    bases: &BTreeMap<String, Base>,
    pulls: &BTreeMap<u64, Value>,
    known: &[WorkKey],
    result: &mut Planned,
) -> Result<(), HttpError> {
    let mut missing: BTreeMap<u64, Vec<&WorkKey>> = BTreeMap::new();
    for key in known {
        let EventStream::PullRequest { number: id } = key.stream else {
            continue;
        };
        if !pulls.contains_key(&id) && enrolled_pull(scan, bases, key)? {
            missing.entry(id).or_default().push(key);
        }
    }
    for (id, keys) in missing {
        scan.pull_request_end = Some(
            scan.client
                .requests()
                .saturating_add(MAX_PULL_REQUESTS)
                .min(scan.request_limit),
        );
        let observed = closed_pull(scan, id);
        scan.pull_request_end = None;
        match observed {
            Ok(reason) => {
                for key in keys {
                    result.close.insert(key.clone(), reason);
                }
            }
            Err(error) => defer_pull(scan, result, id, error),
        }
    }
    Ok(())
}

fn observe_tip<T>(scan: &Scan<'_, T>, base: &Base, result: &mut Planned) -> Result<(), HttpError> {
    let repo = scan.repo;
    for lane in &base.lanes {
        if lane.events.iter().any(|e| e == "push") {
            result.ready.insert(
                WorkKey {
                    repository_id: repo.repository_id,
                    lane: lane.name.clone(),
                    stream: EventStream::Push {
                        reference: repo.default_branch.clone(),
                    },
                },
                Ready {
                    descriptor: descriptor(
                        repo,
                        &repo.default_branch,
                        &base.head,
                        &base.head,
                        &base.tree,
                        lane,
                    ),
                    occurrence: None,
                },
            );
        }
        if let Some(calendar) = &lane.schedule {
            let now = i64::try_from(scan.now)
                .map_err(|_| refused("clock outside supported UTC calendar"))?;
            let occurrence = calendar
                .latest_occurrence(now)
                .map_err(|_| refused("no valid due UTC occurrence"))?;
            result.ready.insert(
                WorkKey {
                    repository_id: repo.repository_id,
                    lane: lane.name.clone(),
                    stream: EventStream::Schedule {
                        name: calendar.name.clone(),
                    },
                },
                Ready {
                    descriptor: descriptor(
                        repo,
                        &repo.default_branch,
                        &base.head,
                        &base.head,
                        &base.tree,
                        lane,
                    ),
                    occurrence: Some(occurrence),
                },
            );
        }
    }
    Ok(())
}

fn plan<T: Transport>(
    scan: &mut Scan<'_, T>,
    max_pages: usize,
    known: &[WorkKey],
) -> Result<Planned, HttpError> {
    let bases = bases(scan)?;
    let mut result = Planned {
        ready: BTreeMap::new(),
        close: BTreeMap::new(),
        not_run: Vec::new(),
        deferred: BTreeSet::new(),
    };
    for (reference, base) in &bases {
        if !base.configured {
            result.not_run.push(NotRun {
                repository_id: scan.repo.repository_id,
                pull_request: None,
                reason: format!(
                    "BASE {reference}: execution declaration absent; native discovery NOT RUN"
                ),
            });
        }
    }
    let has_pr = bases.values().any(|b| {
        b.lanes
            .iter()
            .any(|l| l.events.iter().any(|e| e == "pull_request"))
    });
    let pulls = if has_pr {
        scan.pulls(max_pages)?
    } else {
        BTreeMap::new()
    };
    observe_pulls(scan, &bases, &pulls, known, &mut result);
    retire_absent(scan, &bases, &pulls, known, &mut result)?;
    observe_tip(
        scan,
        bases
            .get(&scan.repo.default_branch)
            .expect("default branch snapshot"),
        &mut result,
    )?;
    for key in known {
        if let EventStream::PullRequest { number } = key.stream
            && result.deferred.contains(&number)
            && enrolled_pull(scan, &bases, key)?
        {
            continue;
        }
        if !result.ready.contains_key(key) && !result.close.contains_key(key) {
            result
                .close
                .insert(key.clone(), CancellationReason::DeEnrolled);
        }
    }
    Ok(result)
}
fn apply(ledger: &mut Ledger, planned: Planned, report: &mut Report) -> Result<(), Error> {
    for (key, reason) in planned.close {
        report.changed += usize::from(ledger.apply(&key, Command::Close { reason })?.changed);
    }
    for (key, ready) in planned.ready {
        let state = ledger.read(&key)?;
        if let Some(occurrence) = &ready.occurrence
            && state
                .last_occurrence()
                .is_some_and(|old| old.occurrence.unix_seconds_utc >= occurrence.unix_seconds_utc)
        {
            continue;
        }
        let reopen = !state.is_open()
            || state
                .latest()
                .is_some_and(|a| a.descriptor.base_ref != ready.descriptor.base_ref);
        if reopen {
            if state.is_open() {
                report.changed += usize::from(
                    ledger
                        .apply(
                            &key,
                            Command::Close {
                                reason: CancellationReason::Closed,
                            },
                        )?
                        .changed,
                );
            }
            report.changed += usize::from(ledger.apply(&key, Command::Reopen {})?.changed);
        }
        let generation = state
            .latest()
            .map_or(Some(1), |a| a.number.checked_add(1))
            .ok_or(Error::Configuration("generation counter exhausted"))?;
        let command = match ready.occurrence {
            Some(occurrence) => Command::AdmitOccurrence {
                generation,
                descriptor: ready.descriptor,
                occurrence,
            },
            None => Command::Observe {
                generation,
                descriptor: ready.descriptor,
            },
        };
        report.changed += usize::from(ledger.apply(&key, command)?.changed);
    }
    report.not_run.extend(planned.not_run);
    Ok(())
}
/// Perform one bounded pass. The caller schedules future invocations; no sleeps.
///
/// # Errors
/// Returns invalid trusted configuration or a durable ledger failure. Network,
/// incomplete-scan and policy refusals are explicit NOT RUN reports, never passes.
fn poll_repository<T: Transport>(
    ledger: &mut Ledger,
    enrollment: &Enrollment,
    repo: &Repository,
    client: &mut Client<T>,
    now: u64,
    known: &[WorkKey],
    report: &mut Report,
) -> Result<(), Error> {
    let poll_key = DiscoveryKey {
        repository_id: repo.repository_id,
        resource: "discovery-v1:poll".into(),
    };
    let not_before = ledger.poll(&poll_key)?.map_or(0, |p| p.not_before);
    if not_before > now {
        report.not_run.push(NotRun {
            repository_id: repo.repository_id,
            pull_request: None,
            reason: "discovery interval/backoff has not elapsed".into(),
        });
        report.retry_at = Some(report.retry_at.unwrap_or(0).max(not_before));
        return Ok(());
    }
    let next_poll = now
        .checked_add(enrollment.interval_seconds)
        .ok_or(Error::Configuration("clock overflow"))?;
    ledger.set_poll(
        &poll_key,
        DiscoveryPoll {
            not_before: next_poll,
        },
    )?;
    let unavailable = if repo.private && client.repository_scope().is_none() {
        Some("no discovery credential for private enrollment")
    } else if client
        .repository_scope()
        .is_some_and(|id| id != repo.repository_id)
    {
        Some("discovery credential repository scope mismatch")
    } else {
        None
    };
    if let Some(reason) = unavailable {
        report.not_run.push(NotRun {
            repository_id: repo.repository_id,
            pull_request: None,
            reason: reason.into(),
        });
        return Ok(());
    }
    let mut scan = Scan {
        ledger,
        client,
        repo,
        now,
        cached: Vec::new(),
        bytes: 0,
        next_poll,
        started: std::time::Instant::now(),
        request_limit: enrollment.max_requests,
        pull_request_end: None,
    };
    match plan(&mut scan, enrollment.max_pages, known) {
        Ok(planned) => {
            let cached = std::mem::take(&mut scan.cached);
            let next_poll = scan.next_poll;
            apply(ledger, planned, report)?;
            // Work is durable before advancing any response validator.
            for (key, cursor) in cached {
                ledger.set_cursor(&key, cursor)?;
            }
            ledger.set_poll(
                &poll_key,
                DiscoveryPoll {
                    not_before: next_poll,
                },
            )?;
            report.repositories_scanned += 1;
        }
        Err(HttpError::NotRun { reason, retry_at }) => {
            let next_poll = scan.next_poll.max(retry_at.unwrap_or(0));
            ledger.set_poll(
                &poll_key,
                DiscoveryPoll {
                    not_before: next_poll,
                },
            )?;
            report.retry_at = Some(report.retry_at.unwrap_or(0).max(next_poll));
            report.not_run.push(NotRun {
                repository_id: repo.repository_id,
                pull_request: None,
                reason,
            });
        }
    }
    Ok(())
}

/// Run one bounded pass; completion is discovery status, never execution evidence.
///
/// # Errors
/// Refuses invalid trusted enrollment and unavailable/corrupt durable state.
/// Network or incomplete observations return an explicit NOT RUN report.
pub fn poll<T: Transport>(
    ledger: &mut Ledger,
    enrollment: &Enrollment,
    client: &mut Client<T>,
    now: u64,
) -> Result<Report, Error> {
    enrollment.validate()?;
    if client.repository_scope().is_none() && enrollment.max_requests > 60 {
        return Err(Error::Configuration(
            "scan exceeds anonymous budget: max_requests must be at most 60; use a separate read-only discovery App for more",
        ));
    }
    let mut report = Report {
        status: Status::DiscoveryComplete,
        requests: 0,
        changed: 0,
        repositories_scanned: 0,
        not_run: Vec::new(),
        retry_at: None,
    };
    let known = ledger.work_keys()?;
    let mut by_repository: BTreeMap<u64, Vec<WorkKey>> = BTreeMap::new();
    for key in known {
        if enrollment
            .repositories
            .iter()
            .any(|r| r.repository_id == key.repository_id)
        {
            by_repository
                .entry(key.repository_id)
                .or_default()
                .push(key);
        } else {
            report.changed += usize::from(
                ledger
                    .apply(
                        &key,
                        Command::Close {
                            reason: CancellationReason::DeEnrolled,
                        },
                    )?
                    .changed,
            );
        }
    }
    for repo in &enrollment.repositories {
        let known = by_repository
            .get(&repo.repository_id)
            .map_or(&[][..], Vec::as_slice);
        poll_repository(ledger, enrollment, repo, client, now, known, &mut report)?;
    }
    report.requests = client.requests();
    if !report.not_run.is_empty() || enrollment.repositories.is_empty() {
        report.status = Status::NotRun;
    }
    Ok(report)
}
