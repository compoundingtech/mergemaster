# Merge rule

Land as `schickling-assistant` only after one independent exact-head reviewer GO
and a second independent exact-head security GO. Each verdict must identify the
full 40-hex head SHA, reviewer agent name and role, and assert that the reviewer
ran in a separate session that did not write the change. The two reviewer
sessions must be distinct. A shared GitHub account or governed provenance
runtime is allowed; neither substitutes for session independence.

The lander may publish both reviewers' verdicts in one native PR COMMENT landing
record whose immutable `commit_id` equals the reviewed head, with the lander's
governed publication provenance. Name each reviewer, role, verdict and reviewer
session, or a stable reference to the original review output identifying that
session (for example, `agent://<name>` plus the harness session id). Explicitly
assert the session independence above. Neither reviewer session may be the
lander's session, and the lander may not supply, upgrade or restate a missing
verdict. Reviewers may instead publish their own native COMMENT reviews when
able, with the same exact-head binding, reviewer/session identity, independence
assertion and governed publication provenance.
Issue-comment GOs, stale-head GOs, mailbox GOs and unattributed GOs do not count.
The landing record lists every exact-head verdict the lander received for this
head, including NO-GOs and their withdrawals; a NO-GO received but not recorded
voids the record. A current-head NO-GO blocks regardless of the channel it arrived
through. It blocks until that reviewer explicitly withdraws it and a fresh GO
from that reviewer is recorded by either route.
This rule applies to all agent-authored PRs, including changes to this policy;
there is no special author-agent allowlist or Fractal mailbox/seat requirement.

- Require every exact-head check-run to finish success/skipped and hosted CI to pass; explain reruns of every workflow at the head.
- Verify CI's tested merge tree at its first-parent base; refuse overlap between CI-base..main changes and the PR's CI-base...head changes.
- Require an open, non-draft, mergeable PR, the head carrying both required exact-head GOs, current merge parents, and matching local merge-tree.
- Refuse Johannes Schickling as author or committer in origin/main..head (name or schickling.j@gmail.com); re-author on a new signed agent branch or squash as Manager decides, and verify the merged commit's identities afterward, posting any miss on COORD.
- Lock local runs and recheck main immediately before merging; another writer can still race the API call, so verify the merged first parent/tree afterward and report a revert command on mismatch.
- Keep Cargo test auto-discovery enabled so every `crates/*/tests/*.rs` runs.

Trust model: independence rests on asserted session provenance among cooperative
agents, not cryptographic proof of separate governed runtimes or GitHub approval
identity. This gate prevents mistakes, not a malicious same-uid agent.

Use the agent gh configuration and verify the effective account is
`schickling-assistant`. After the checks and both GOs above, and with explicit
landing authority, use
`gh pr merge N --repo compoundingtech/mergemaster --merge --match-head-commit FULL_HEAD_SHA`.
Recheck head and main immediately beforehand;
verify the merged first parent/tree afterward as above. The legacy
`scripts/merge-pr` still implements mailbox authorization and is not this landing
route; do not restore Fractal or bypass these checks to use it.
