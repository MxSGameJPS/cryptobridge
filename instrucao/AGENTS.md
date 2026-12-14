# Engineering guidelines

Use JavaScript ESM, modular responsibilities and node:test. Keep technical documentation in semantic HTML under /doc with separate CSS, shared navigation, English technical prose and Brazilian Portuguese summaries. Keep English canonical; provide Brazilian Portuguese and Spanish language controls and disclose automatic translation limitations. Keep identifiers conventional and comments limited to important invariants, security decisions and compatibility constraints; write necessary comments in English, Spanish and Brazilian Portuguese. Preserve third-party notices and accurate contributor attribution.

Never invent cryptographic primitives, fabricate findings or claim certification. Require explicit approval for migrations and key changes. Preserve uncertainty and original review evidence. Maintain Runtime independence and versioned policies.

Every functional change requires relevant tests and matching documentation. Verify the actual CI results for the resulting revision, including platform, interoperability, resource and private packaging checks as applicable. Never represent a pending or failed check as successful. Distinguish external AI assessments from professional independent security audits.

Phase 1 is the authorized scope. A passing CI, a release approval or a general instruction to continue is not Phase 2 authorization. Only Saulo Pavanello can explicitly authorize Phase 2. Authorization to publish npm is also a separate explicit decision.

Before every npm publication, ask Saulo Pavanello for explicit authorization specifying package names, versions, tags, exact revision, verified CI, residual limitations and preview digests. Wait for his affirmative decision covering that specific release. Do not remove private flags, configure registry credentials, add publication automation or upload a package before approval. A changed release requires renewed approval.

The maintained public project criteria are in [roadmap](../doc/roadmap.html), [readiness](../doc/phase-1-readiness.html), [security](../doc/security.html) and [contributing](../doc/contributing.html). Internal maintainer workflow instructions are kept outside the tracked repository.
