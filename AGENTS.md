# Merge rule

Land as `schickling-assistant` only after one independent exact-head reviewer GO
and a second independent exact-head security GO. Both records must identify the
full 40-hex head SHA and the reviewer's governed agent/session; the security GO
must state its security role. The two reviewer sessions must be distinct, and
neither may have written the change. A shared GitHub account is allowed: recorded
session independence, not GitHub approval identity, is the review boundary.
Record GOs as native PR COMMENT reviews whose immutable `commit_id` equals the
reviewed head, with governed provenance. Issue-comment GOs, stale-head verdicts,
mailbox messages and unattributed records do not count. Any current-head NO-GO
blocks until its reviewer explicitly withdraws it and publishes a fresh GO.
This rule applies to all agent-authored PRs, including changes to this policy;
there is no special author-agent allowlist or Fractal mailbox/seat requirement.

- Require every exact-head check-run to finish success/skipped and hosted CI to pass; explain reruns of every workflow at the head.
- Verify CI's tested merge tree at its first-parent base; refuse overlap between CI-base..main changes and the PR's CI-base...head changes.
- Require an open, non-draft, mergeable PR, approved head, current merge parents, and matching local merge-tree.
- Refuse Johannes Schickling as author or committer in origin/main..head (name or schickling.j@gmail.com); re-author on a new signed agent branch or squash as Manager decides, and verify the merged commit's identities afterward, posting any miss on COORD.
- Lock local runs and recheck main immediately before merging; another writer can still race the API call, so verify the merged first parent/tree afterward and report a revert command on mismatch.
- Keep Cargo test auto-discovery enabled so every `crates/*/tests/*.rs` runs.

Trust model: agents on these hosts are assumed cooperative; this gate prevents mistakes, not a malicious same-uid agent.

Use the agent gh configuration and verify the effective account is
`schickling-assistant`. After the checks and both GOs above, and with explicit
landing authority, use
`gh pr merge N --repo compoundingtech/mergemaster --merge --match-head-commit FULL_HEAD_SHA`.
Recheck head and main immediately beforehand;
verify the merged first parent/tree afterward as above. The legacy
`scripts/merge-pr` still implements mailbox authorization and is not this landing
route; do not restore Fractal or bypass these checks to use it.
