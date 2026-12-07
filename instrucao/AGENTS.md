# Engineering instructions

Use JavaScript ESM, modular responsibilities and node:test. All canonical human-facing technical documentation must be semantic HTML under /doc, with separate CSS, accessible navigation and links to related pages. Keep README.md as the GitHub presentation and root security/contribution Markdown files as navigation entry points. Keep /instrucao for agent instructions. Never invent cryptographic primitives or claim audit status. Require explicit review before migration or key changes. Keep policies versioned and document false positives and negatives. Update HTML documentation with every relevant change.

Keep identifiers and directory names concise and conventional. Explain decisions and limitations directly; avoid promotional language, repetitive boilerplate and comments that merely restate code. Record actual test outcomes, not inferred ones. Reserve a separate ai-validation directory for the planned multi-model evaluation after implementation; do not present it as independent expert auditing.

Prefer self-explanatory names and small functions over comments. Keep only comments needed to explain a non-obvious invariant, compatibility constraint, source of test material or security decision. Write each retained comment in English, Spanish and Brazilian Portuguese (EN, ES, PT), in that order, as a single concise block. Do not translate identifiers or duplicate the code in prose. Keep required third-party license notices intact.

Every functional change requires relevant automated tests. Check the actual CI outcome for the resulting revision; do not report pending, cancelled or failed checks as passed. Preview packaging must depend on all required validation jobs. Do not publish to NPM or create a production release without an explicit release decision.

## Documentation acceptance gate

At the start and end of every development stage, inspect the current HTML documentation, README, agent instructions and relevant review records against the actual implementation and CI evidence. Update affected HTML pages in the same change set whenever necessary; explicitly record when no documentation change is needed. Check navigation, internal links, examples, version and license statements, compatibility boundaries, research results and roadmap status. Write concise, sober, natural technical prose without emojis, inflated claims or invented results. English is the canonical technical language with Brazilian Portuguese summaries. Keep the existing EN/ES/PT rule for necessary code comments and avoid comments that merely explain syntax. Do not rewrite third-party notices.

The goal is internationally credible cryptographic agility research, not feature count or a claim of security. Prioritize the active Claude remediation, independently reproducible evidence, runtime independence and supervised migration. Preserve original review evidence, identify residual risks and keep publication disabled until explicitly authorized.
