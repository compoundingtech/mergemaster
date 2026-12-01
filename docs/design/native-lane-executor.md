# Native lane executor (design)

Proposal against `32a4a1c596904e45de5627a6e8262b81dc5002f1` (v0.15.0).
Nothing in this document is deployed. Existing CI remains authoritative until
an operator approves a measured parity report.

## 1. Boundary and existing primitives

Add `mergemaster executor run`, with one active instance per local state directory.
It discovers enrolled repositories' PR heads and default-branch tips, schedules
BASE-declared lanes, and publishes exact-target observations. It does not merge,
approve reviews, or replace a consumer's isolation/admission policy.

Reuse the existing gate's eligibility/input-binding logic, evidence serialization,
explicit signer protocol, immutable notes publication and reconciler check-run
publication. Do not call the evidence gate a scheduler: v0.15's reconciler only
verifies existing observations, and its log watcher only detects stalled logs.
The legacy shadow queue signer is not an execution implementation to enable:
it runs consumer code with the host signing key within reach.

The existing `evidence wrap` directly executes literal BASE argv in its caller's
environment. Its exact-argv check forbids simply prefixing an isolation command.
v0.16 therefore needs an explicit launcher execution path, not a shell shim or
caller-supplied successful observation. Preserve direct/manual wrap semantics
for lanes that have not opted into the executor contract.

## 2. Discovery: bounded conditional polling in v0.16

v0.16 uses polling with ETags; it has no public listener, webhook secret or ingress
deployment. Discovery has a separate GET-only, header-aware capability; the
reconciler/publisher's write-scoped identity is never its discovery credential.
The existing reconciler remains an evidence verifier/publisher, not an executor.

- Discover enrolled repositories' open PR pages and default-branch tips using a
  read-only identity. Preserve endpoint/page ETags and issue conditional requests;
  unchanged authenticated responses avoid redundant discovery and rate-budget use.
- Serialize observations per event stream; stale in-flight responses cannot
  replace a newer accepted observation. Resolve repository IDs and branch targets
  from GitHub, not PR-authored configuration or commit timestamps.
- Bound intervals, requests/pages, retries and backoff; honor Retry-After and
  rate-limit responses. An incomplete scan is NOT RUN, never an empty green set.
- Reconciliation also closes unstarted work when a PR closes/merges, its head
  branch disappears, or its repository/lane is de-enrolled. Record reason `closed`;
  do not wait for a separate event delivery. Running work follows its custody
  contract; de-enrolment also removes permission to publish authoritative output.

BASE is an authenticated snapshot of the operator-enrolled default branch, or an
explicit protected-branch allowlist. A PR targeting any other branch is NOT RUN.
Record repository ID, base ref and exact SHA in the protected admission domain;
the executor ledger cannot substitute a different base. Branch snapshots are
resolved through the read-only identity, not a candidate-provided ref.

### Slice 2: one bounded observation pass

`mm-executor discover --enrollment ENROLLMENT.json --state-dir STATE` performs
one pass and prints a JSON discovery report. It neither executes a task nor
publishes evidence. `discovery_complete` is not a pass; incomplete observations
return `not_run` and exit 75, while invalid enrollment/durable-state refusal exits 7. The packaged binary pins curl by Nix store path; a native development
invocation supplies `--curl` with a trusted absolute executable. It never uses a
candidate executable or inherited GitHub/curl credentials, proxy or config.
The service/timer and protected dispatch remain later slices, not implied by
this command.

The trusted operator enrollment is version 1:

```json
{
  "version": 1,
  "interval_seconds": 120,
  "max_requests": 60,
  "max_pages": 20,
  "repositories": [
    {
      "repository_id": 123,
      "repository": "example/project",
      "default_branch": "main",
      "protected_branches": [],
      "allowed_launchers": ["isolated-v1"],
      "private": false
    }
  ]
}
```

Enrollment limits are 16 repositories, 16 alternate protected branches per
repository, 60–3600 seconds between attempts, 1–256 total requests for a scoped
App (anonymous configuration above 60 refuses before I/O), and 1–100 PR pages
per repository. The CLI bounds the whole pass to 1–300 seconds (default
120), measured monotonically between requests; each subprocess also has a wall
deadline. Transport bounds headers to 64 KiB and body to 4 MiB. Reconciliation
accepts at most 1 MiB per JSON snapshot and 8 MiB total, including cached 304
responses. Reaching a bound is NOT RUN, never an empty successful workload.

Persist the next permitted poll before network I/O; crashes, restarts and
repeated invocations cannot bypass the interval. Honor both Retry-After forms,
GitHub rate-limit reset/remaining headers and bounded fallback backoff for
403/429; do not retry/sleep for rate limits inside the pass. Authenticated 304s can avoid
GitHub's primary rate cost; anonymous reads still share the 60/hour budget and
must honor the returned remaining/reset values. A successful response exhausting
that budget also fences the next request.

The library's credential-source boundary accepts a trusted GitHub App
installation mint response only for exactly contents:read and
pull_requests:read (plus GitHub's implicit metadata:read), exactly the enrolled
repository and a live, bounded expiry. Reject wider permission or repository
scope. This response must come from the trusted credential source, never HEAD
or a candidate-supplied JSON file. The CLI currently uses anonymous public
reads only; it does not mint tokens, read credential files or borrow publisher
tokens. Private enrollment without a discovery credential is explicit
`NOT RUN: no discovery credential`. Johannes must provision the separate
read-only App source when enabling the service in slice 4.

Each protected BASE branch snapshot and both declarations come from GitHub at
the exact BASE SHA. Its default-branch identity must match operator enrollment;
alternate allowlisted branches must also report GitHub protection. PR target
branches outside that set are NOT RUN and lose unstarted work. Branch/commit
identity is rechecked while resolving HEAD/tree. Retry a moved head once with
an uncached PR read, rechecking its number, state and BASE as well as HEAD;
movement on that second observation is per-PR NOT RUN.
Anonymous public fork heads can be observed; an App-scoped fork head is refused
before any fork fetch, rather than silently widening the base token.

Each PR resolution has at most six requests within the remaining invocation
budget. Unsupported branch names, fork redirects/unavailability, moved heads
and exhausted sub-budgets record NOT RUN for that PR, not the repository.
Healthy neighbors and push/schedule work still reconcile. A deferred PR gets
no new descriptor; its already-enrolled state stays unchanged, while removed
lane/base enrollment still retires it. Closed/head-deleted observations retire
only that PR's pending work. Known absent PRs use the same local failure boundary.

Commit every planned idempotent work mutation before any corresponding ETag.
Persist the cached JSON and pagination Link with the validator so a restart's
304 retains its subjects and continuation. ETag-only legacy cursors are fetched
unconditionally once; invalid cached data refuses. A failed/incomplete
repository-level metadata, BASE, policy or pagination scan advances no cursors
and infers no missing PRs. Once that complete snapshot exists, per-PR refusals
do not discard other subjects' valid plans or validators.
Known absent PRs get explicit close/merge observations; closed/head-deleted
and de-enrolled subjects lose pending work, while running custody survives.
Deleting a declaration at a verified BASE de-enrolls its pending work and is
itself NOT RUN, not a green empty configuration.

Webhooks are deferred as a latency optimization. A future receiver must verify
HMAC, delivery/repository/installation identity, bound requests, persist dedupe
before acknowledgement and reconcile out-of-order hints against authoritative
state. None of that ingress is claimed implemented by v0.16.
Merge-group/queue streams are out of v0.16 scope; no queue events are fabricated.

## 3. Durable work, coalescing and start ownership

The initial backend is atomic per-key JSON with a lifetime daemon lock, chosen
after the [measured bakeoff](https://github.com/compoundingtech/mergemaster/issues/462#issuecomment-7283931765)
and [storage decision](https://github.com/compoundingtech/mergemaster/issues/462#issuecomment-7284146126).
JSON and bundled SQLite had comparable model/crash results and implementation
size; JSON avoids a new native dependency. Ship one production backend, behind
a small scheduling boundary. Initial operation is single-host on a local
filesystem, not multi-host failover or shared load. Do not place the ledger on
NFS or mistake a local daemon lock for distributed coordination.
Any local ledger directory is mode `0700`, owned only by the dedicated executor UID.
The ledger is scheduling state, never signing, policy or custody authority.
Protected admission and the signer independently verify authoritative bindings;
ledger tampering must at worst delay work or produce NOT RUN, never authorize
a different launcher/base or manufacture successful evidence.

The `mergemaster-executor` library owns scheduling state; slice 2 adds only
the complete one-shot discovery command, not task dispatch or a service.
A committed cell replacement must sync the new file, atomically rename it within
the same private directory, then sync that directory before acknowledging success.
Creating the state directory must
also sync its existing parent. Only absence means an empty cell; incompatible,
corrupt, wrongly bound or unreadable records refuse instead.

Work cells and HTTP discovery cursors are separate atomic records. Discovery
must persist its idempotent work changes before advancing the corresponding
ETag; a crash can replay a page, never skip unapplied work. No cross-cell
transaction or distributed fencing is implied. SIGKILL/reopen tests exercise
the process-crash boundary; they are not a physical power-loss test.

An event stream includes its subject: `pull_request:<number>`, `push:<ref>` or
`schedule:<name>`. Thus the latest-pending key `(repository ID, lane, event stream)`
never lets one PR supersede another PR. Default-branch force pushes replace the
observed target; commit timestamps do not determine ordering.

A job binds repository ID/name, event stream, BASE/HEAD/tree, policy and input
digests, launcher identity, generation and attempt number. Ordinary admission of
the same immutable descriptor is idempotent. Keep only the latest unstarted
generation and any already-running generation in the scheduling cell; remove
terminal and superseded rows. A bounded latest-admission checkpoint preserves
generation ordering and unchanged-PR coalescing after completion. Execution
audit and signed observations belong outside the live ledger, never to a
forever-growing per-key history.

A PR generation is created for a newly observed PR head or an explicit retry,
not every main advance. It binds the authenticated BASE snapshot it actually
runs against. Main moving while pending or running does not enqueue fresh
generations for all unchanged PRs. The landing gate decides freshness against
its current base and can rerun only the PR being landed. A protected admission
record retains the authenticated base snapshot independently of the ledger.
Heavy-slot estimates count this rule; do not model every push as all-PR fan-out.

States are `pending -> preparing/waiting_admission -> running -> terminal`.
Preparing and waiting are still supersedable. A launcher process existing is
not evidence that candidate execution started.

1. Persist the new desired generation and supersede older unstarted work in one
   transaction; ask its trusted launcher to withdraw pending admission.
2. After admission, the launcher must claim start through authenticated local
   control IPC. The daemon atomically compares the desired generation before
   marking it running. A stale claim releases admission without executing code.
3. Once start is claimed, the run may finish while a newer generation waits.
   Never mutate a running checkout to advance its target.
4. Attempt handles bind host boot ID, system-manager unit name and InvocationID.
   The signer's attempt identity binds boot ID, unit and InvocationID, never the
   ledger's monotonic scheduling counter.
   On restart, inspect that exact incarnation, never PID alone. For an in-flight
   row without a verified final observation, a changed boot ID or a terminal/gone
   unit closes the attempt as NOT RUN and permits re-dispatch. Do not leave
   pre-reboot work blocked forever. A still-live matching invocation is recovered
   through its launcher. Only genuinely undecidable custody needs an operator
   command; never kill arbitrary processes or count a missing unit as success.

Enforce operator host, repository and lane in-flight caps. v0.16 uses bounded FIFO
dispatch; multi-repository fairness is deferred. Resource admission belongs to
the launcher. Bound subjects, logs and history; capacity refusal is visible.
Check-runs and evidence retain the exact job subject, never a newer main head.
Existing verifier-authorized identical-tree reuse remains an explicit reuse
decision, not a fabricated fresh execution.

## 4. Consumer and operator contracts

The consumer declares versioned `.mergemaster/executor.json` in accepted BASE.
In slice 2 its strict shape is:

```json
{
  "version": 1,
  "launcher_identity": "isolated-v1",
  "lanes": {
    "quick": { "max_hold_seconds": 600 },
    "weekly": {
      "max_hold_seconds": 5400,
      "schedule": {
        "name": "weekly",
        "weekday": 5,
        "hour": 4,
        "minute": 0,
        "timezone": "UTC"
      }
    }
  }
}
```

This map opts named BASE lanes into an execution profile; it cannot contain
events or task argv. Both remain solely in `.mergemaster/lanes.json`. Each
named lane must exist, use supported events and have nonempty literal argv.
A schedule event requires exactly its named weekly UTC calendar (weekday
0=Monday); non-UTC calendars refuse. Default-branch push and schedule targets
use its actual snapshot; missed occurrences coalesce to the latest due instant.
The hold declaration is bounded but grants no resource authority: protected
admission must independently enforce operator ceilings.

Both documents are at most 1 MiB with at most 64 lanes. Discovery binds
`policy_digest` to SHA-256 of exact BASE lanes.json bytes and `input_digest` to
SHA-256 of exact executor.json bytes, both `sha256:` prefixed. These are
scheduling bindings only; protected admission and the signer recompute their
expected declarations and full execution inputs independently in slice 3.

Operator enrollment independently approves repository ID, allowed launcher
ID/executable digest/argv and ceilings. A BASE declaration cannot authorize an
arbitrary executable, expand privilege, or raise operator limits. Launchers are
installed immutable host programs, never executables loaded from HEAD. Operator
configuration cannot narrow the lane's required tests without changing policy.

A fixed, versioned JSON launcher protocol carries a read-only request descriptor;
no shell interpolation or free-form candidate argv becomes executor options.
The protocol supplies start, inspect and pending-cancel operations and terminal
receipts. It binds attempt/generation, repository, authenticated BASE ref/SHA,
HEAD/tree, actual task argv, policy/launcher identity, admission, clean/head
start/end, boot ID, unit name/InvocationID, exit status and output digest.
The launcher reports only after candidate termination and resource drain.
Control IPC is inaccessible to the candidate; peer identity alone is not an
attestation. The signer independently verifies the execution as specified below.

The launcher owns source staging, isolation, admission, cancellation/drain and
cleanup. Fetches use trusted transport with hooks/config/redirects constrained;
credentials are never retained in checkouts. Missing inputs, unavailable launcher,
expired admission or unknown custody are NOT RUN. A semantic task failure is RED.
An operator must supply a real launcher; there is no direct-exec fallback.

Schedules are a real v0.16 `schedule` event, not fabricated pushes. Calendars are
UTC-only in this release; e.g. Saturday 04:00 UTC with a 5400-second total heavy hold.
Within each repository/lane/schedule key, persist the latest admitted canonical
UTC instant as a watermark. Replayed or older occurrences refuse without
changing state; restart cannot enqueue them as fresh work. An explicit retry
retains that occurrence identity. Attempt numbers use a persisted monotonic
counter, not retained closed-attempt records or a finite lifetime quota. Missed
occurrences coalesce to one current target, not a backlog. Preparation,
execution and drain fit the total hold; admission wait has its own bound.
Record the occurrence and actual exact main head.

## 5. Three trust domains, attested observations and publication

1. The executor is a dedicated system UID with no sudo, no signing key and no
   agent/interactive processes sharing its UID. Its private ledger only schedules.
2. The launcher is a root-owned fixed systemd service or a dedicated service UID
   shared with no agent/interactive process. Operator enrollment controls its
   immutable executable and system-manager unit definition. Candidate code runs
   in a different isolated UID/security domain, not the launcher's own process.
3. The signer/publisher is a separate UID holding the evidence key. Neither the
   executor nor launcher UID can access it or submit a trusted verdict.

Choose independent system-manager observation for v0.16 attestation, not an
executor-relayed receipt. The signer queries the system manager itself and binds
unit name, InvocationID, boot ID, fixed unit/ExecStart identity and ExecMainStatus
to its protected attempt descriptor. It observes completion and drain, verifies
the root-protected output/clean-head metadata against exact BASE/HEAD/tree/argv
and independently re-derives policy/input bindings before signing. Root-owned
unit construction prevents either service UID creating a substitute success
unit or replacing the measured launcher. Host root/system manager is the trust
root. A same-UID non-launcher process cannot mint an attestation by submitting
matching-looking JSON. An unknown/mismatched invocation is NOT RUN, never success.
Signer RPC authorization checks kernel peer PID/start identity and system-manager
unit membership/InvocationID, not just UID. A same-UID process outside the approved
launcher invocation is refused, even with a matching-looking receipt. Service UIDs
cannot join or modify the root-managed execution cgroup.

Protected admission, in the signer domain, independently records the enrolled-branch
BASE snapshot and approved attempt before dispatch. The signer checks receipt ->
protected attempt -> exact repository/BASE/HEAD/tree, not ledger assertions.
No generic endpoint
accepts caller-authored status, producer identity or successful observations.
This follows `selective-evidence-reuse.md`'s protected-execution boundary without
enabling that document's separate derivation-rebinding feature.

Separate read-only discovery credentials from scoped publisher credentials.
Publishing notes/check-runs needs write permissions; discovery must not acquire
them implicitly. Keys/tokens use service credentials, never CLI argv, repository
files, candidate environment or candidate-readable credential mounts.

Extend the observation path deliberately: v1 denies unknown fields. Version the
launcher-backed contract and verifier bindings. Executor lanes reject missing,
forged or replayed attestations and legacy direct-wrap observations. Do not
relax BASE argv, tree, workspace or producer checks to fit launcher execution.

Shadow mode is a separate authority domain: distinct `refs/notes/executor-shadow/`
refs, `executor-shadow/...` check-run names, an explicitly shadow observation
version/domain and a key absent from production allowed-signers. Ref separation
alone is insufficient. No v0.15 gate, review-GO evaluator or branch-protection
context may accept shadow output, even if its Git object is copied to a normal
notes ref. Shadow mode never emits review GO records or production check names.
An explicit operator activation configuration/pin change selects the reviewed
authoritative mode and its supported verifier/issuer contract; no automatic
promotion, reused shadow pass or running mixed-mode transition is allowed.

Publication is idempotent by immutable attempt identity. A crash after verified
observation/publication retries publication, not execution. Publish only to the
enrolled repository and immutable job head. Superseded work is cancelled with
reason `superseded`; closed work records `closed`; infrastructure gaps are NOT RUN.
None is success. Reuse reconciler publication primitives with these typed outcomes;
a publication failure is neither a task failure nor a green result.

## 6. Packaging, release and consumer rollout

Ship an upstream NixOS `nixosModules.executor`, not consumer-local daemons.
Expose enable/package, enrolled repositories, approved launchers, credential-file
references, bounded conditional polling, state/log retention and resource ceilings.
Default disabled; no credentials or launcher are provisioned implicitly.
Separate hardened control, launcher and signer boundaries. Do not
hide an admission namespace behind a private temporary directory.

Build through independently reviewable changes: protocol/state invariants;
authenticated discovery; launcher-backed dispatch/observation/publication; then
Nix integration and end-to-end acceptance. Do not release a partially functioning
executor. Preserve Cargo test auto-discovery and existing parity/oracle contracts.
Coordinate around the open Buck2 foundation and legacy Python-removal work.

Cut v0.16 with signed release artifacts and updated tool/schema compatibility
checks only after the complete path passes. Consumers then bump the verifier/tool
pin and enable the upstream module with their reviewed launcher. Old observations
are not silently upgraded. Existing GitHub CI stays enabled during shadow operation.
Disabling the executor restores manual operation; it does not disable existing CI.

Measure parity at exact heads against existing CI, including eligibility, selected
lanes, outcomes, supersession, latency and heavy-slot seconds. Report per-lane
queue/preparation/run/drain/publication timings and estimate heavy-slot hours/day
from measured run durations and observed post-coalescing arrival rates. No fixture
or early-red timing is presented as a successful full-lane cost. Only an explicit
operator decision after this report permits retiring existing CI.

## 7. Acceptance and review gates

Required tests include ETag304/pagination/rate-limit recovery; independent PR
streams; admission/start supersession races; unchanged PRs across main advances;
close/merge/head deletion/de-enrolment through reconciliation; wrong base-branch
targets; crash at each durable transition; reboot with in-flight attempts and
redispatch after terminal/gone units; genuinely unknown custody; forged/replayed
attestations and a same-UID non-launcher submitting a receipt; ledger tampering;
candidate access to control/key/token paths; wrong BASE/launcher/argv; publication
retries; UTC schedule occurrence idempotency/catch-up; shadow output rejected by
every v0.15/production authority even after ref relocation; and one exact-head
consumer lane through a real isolated launcher with rollback.

Review before implementation: system-manager attestation and signer authentication,
the measured ledger/dependency choice (including whether multi-machine operation
is needed now), protected admission and operator enrollment.
Deferred: webhooks, merge-group/queue discovery, non-UTC calendars and multi-repo
fairness. Landing follows the exact-head reviewer plus security GO policy in
`AGENTS.md`, including for this design and policy change. No Fractal restoration,
executor implementation or CI retirement is authorized by this design alone.
