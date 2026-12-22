# Engineering guidelines

Use JavaScript ESM, modular responsibilities and node:test. Keep technical documentation in semantic HTML under /doc with separate CSS, shared navigation, English technical prose and Brazilian Portuguese summaries. Keep English canonical; provide Brazilian Portuguese and Spanish language controls and disclose automatic translation limitations. Keep identifiers conventional and comments limited to important invariants, security decisions and compatibility constraints; write necessary comments in English, Spanish and Brazilian Portuguese. Preserve third-party notices and accurate contributor attribution.

Never invent cryptographic primitives, fabricate findings or claim certification. Require explicit approval for migrations and key changes. Preserve uncertainty and original review evidence. Maintain Runtime independence and versioned policies.

Every functional change requires relevant tests and matching documentation. After an authorized release, reconcile the published version, README, HTML changelog and installation instructions against the registry evidence; preserve historical release records and badges. Private source manifests do not imply that an exact version has never been published. Do not edit immutable registry archives, infer dist-tags, relabel SBOMs or deploy the portal without separate authorization. Verify the actual CI results for the resulting revision, including platform, interoperability, resource and private packaging checks as applicable. Never represent a pending or failed check as successful. Distinguish external AI assessments from professional independent security audits.

Phase 1 is the authorized scope. A passing CI, a release approval or a general instruction to continue is not Phase 2 authorization. Only Saulo Pavanello can explicitly authorize Phase 2. Authorization to publish npm is also a separate explicit decision.

Before every npm publication, ask Saulo Pavanello for explicit authorization specifying package names, versions, tags, exact revision, verified CI, residual limitations and preview digests. Wait for his affirmative decision covering that specific release. Do not remove private flags, configure registry credentials, add publication automation or upload a package before approval. A changed release requires renewed approval.

The maintained public project criteria are in [roadmap](../doc/roadmap.html), [readiness](../doc/phase-1-readiness.html), [security](../doc/security.html) and [contributing](../doc/contributing.html). Internal maintainer workflow instructions are kept outside the tracked repository.

## External contributions and integration approval

Maintainer decision (2026-12-20): proposals from external contributors may be submitted through forks and pull requests for analysis. Submission is not acceptance. No change may merge into main until its exact revision has documented human review, confirmed licensing and provenance, all required checks passing, and explicit approval from Saulo Pavanello. CI and AI review are not substitutes for human review; no automatic or bypass merge. Project-wide external acceptance licensing review remains pending. Do not grant elevated access by default.

## Pull request capacity and integration order

Maintainer decision (2026-12-17): allow at most two open pull requests in this repository, including drafts. Prefer one active integration at a time. Before opening or reopening another PR when two are open, integrate the next eligible PR into main through the normal protected workflow and verify the resulting main CI. Do not create duplicate PRs, bypass failing checks or close active work merely to evade the cap. If existing work exceeds the cap, explicitly defer lower-priority drafts, preserve their exact branch heads and evidence, and record their pending gates. Reconcile deferred work against current main before resuming. Handoff summaries must include this rule, the current open PRs, integration order, main revision, CI and unresolved alerts. Close security findings only after documented verification and use the correct disposition; successful CI alone does not establish that an alert is fixed.

## Archived branch cleanup

Only remove an integrated obsolete branch or an explicitly deferred/superseded branch with a recorded maintainer disposition. For the archival exception, preserve a verified local backup, the exact original branch name and SHA, and reachability from a retained named archive checkpoint. Verify the live remote tip and protection/PR status; use an exact-tip lease and stop on mismatch. Do not delete main, the retained archive, active PR branches or unresolved review branches. Archive reachability is not main integration. Never rewrite history, suppress findings or change protections to clean branches.
