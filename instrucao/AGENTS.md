# Engineering instructions

Use JavaScript ESM, modular responsibilities and node:test. All canonical human-facing technical documentation must be semantic HTML under /doc, with separate CSS, accessible navigation and links to related pages. Keep README.md as the GitHub presentation and root security/contribution Markdown files as navigation entry points. Keep /instrucao for agent instructions. Never invent cryptographic primitives or claim audit status. Require explicit review before migration or key changes. Keep policies versioned and document false positives and negatives. Update HTML documentation with every relevant change.

Keep identifiers and directory names concise and conventional. Explain decisions and limitations directly; avoid promotional language, repetitive boilerplate and comments that merely restate code. Record actual test outcomes, not inferred ones. Reserve a separate ai-validation directory for the planned multi-model evaluation after implementation; do not present it as independent expert auditing.

Prefer self-explanatory names and small functions over comments. Keep only comments needed to explain a non-obvious invariant, compatibility constraint, source of test material or security decision. Write each retained comment in English, Spanish and Brazilian Portuguese (EN, ES, PT), in that order, as a single concise block. Do not translate identifiers or duplicate the code in prose. Keep required third-party license notices intact.

Every functional change requires relevant automated tests. Check the actual CI outcome for the resulting revision; do not report pending, cancelled or failed checks as passed. Preview packaging must depend on all required validation jobs. Do not publish to NPM or create a production release without an explicit release decision.

## Documentation acceptance gate

At the start and end of every development stage, inspect the current HTML documentation, README, agent instructions and relevant review records against the actual implementation and CI evidence. Update affected HTML pages in the same change set whenever necessary; explicitly record when no documentation change is needed. Check navigation, internal links, examples, version and license statements, compatibility boundaries, research results and roadmap status. Write concise, sober, natural technical prose without emojis, inflated claims or invented results. English is the canonical technical language with Brazilian Portuguese summaries. Keep the existing EN/ES/PT rule for necessary code comments and avoid comments that merely explain syntax. Do not rewrite third-party notices.

The goal is internationally credible cryptographic agility research, not feature count or a claim of security. Prioritize the active Claude remediation, independently reproducible evidence, runtime independence and supervised migration. Preserve original review evidence, identify residual risks and keep publication disabled until explicitly authorized.

## Phase 1 exit and Phase 2 authorization

Phase 1 remains the only authorized implementation phase. Do not begin Python, other language adapters or any Phase 2 implementation without Saulo Pavanello's explicit authorization to begin Phase 2. Completion of Phase 1, a passing CI run, a release approval, an npm publication or a general instruction to continue is not Phase 2 authorization. Report completion evidence and residual limitations to the maintainer and remain in Phase 1 until that distinct decision is given. Authorization to publish npm is also a separate explicit decision.

Before proposing Phase 1 acceptance, reconcile each of the 16 original Claude findings with the pinned original probes and actual CI evidence. Finish the JavaScript scope, including Node.js and browser compatibility within documented bounds, strict TypeScript contracts, Discovery and CBOM, Guardian, Bridge, independent Runtime, assisted Migration, Laboratory, and optional local MCP after migration stabilization. Validate positive, negative, adversarial, interoperability, packaging, platform and resource tests as applicable. Record reproducible measurements, unsupported cases and any risks requiring maintainer acceptance; do not silently mark them closed. Update the HTML documentation and provide a separate Phase 1 readiness report. Independent audits and multiplatform work must not be represented as completed by this gate.

## npm publication authorization

Before every npm publication (including first releases, patches, prereleases, dist-tags and either package), ask Saulo Pavanello for explicit authorization identifying the package names, versions, target tags, exact revision, preview archive digests, verified CI results and remaining limitations. Wait for his affirmative decision covering that specific release; general continuation, Phase 1 acceptance, a passing CI or a previous release approval is not permission. Do not remove private flags, configure registry credentials or publication automation, or upload a package before that decision. Keep CI preview-only and retain private manifests in generated archives. If the intended package, version, tag or artifact changes, request approval again. Publication approval is not Phase 2 approval.


## Conversation continuity

At each development checkpoint, assess whether the accessible conversation is becoming too long to reliably preserve the project state. Do not invent an exact remaining context percentage. When a new conversation is advisable, provide a self-contained handover with the canonical repository, exact main and pending revisions, verified CI evidence, implemented scope, limitations, unresolved review dispositions, next priority and release/phase authorization boundaries. Continue from repository evidence rather than treating a new conversation as a new project.
