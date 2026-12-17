# Adopted VEX — public npm distributions 0.1.0

**Decision owner:** Saulo Pavanello, maintainer. **Adoption date:** 2026-12-17. **Notice:** [CB-SN-2026-12-16-01](https://github.com/MxSGameJPS/CryptoBridge/issues/20).

The maintainer explicitly authorized official adoption and publication of the Toolkit and Runtime VEX documents, linked to the existing notice. This record and its documents were prepared with ChatGPT assistance. No new advisory, release, merge, protection change or Phase 2 is authorized.

- [Toolkit VEX](toolkit.vex.json) — cryptobridge-research@0.1.0.
- [Runtime VEX](runtime.vex.json) — cryptobridge-runtime-research@0.1.0.

Both are CycloneDX 1.6 document revision 2. The only changes from the preserved revision 1 are the document revision and adoption status property. All vulnerability IDs, affected versions, package hashes, exploitability states, justifications and details are unchanged. The Toolkit has two exploitable findings and one in triage (CWE-367-23); the Runtime is not affected by these three findings because the affected code is absent from its exact 16-file archive. This is not a claim of absence of other vulnerabilities. The unpublished Toolkit 0.1.1 candidate is not a distributed correction.

Revision 1 remains preserved in the parent directory. [Evidence verification run #1](https://github.com/MxSGameJPS/CryptoBridge/actions/runs/49969060532) verified the original npm archives against the enrolled maintainer signature, schema-validated the draft VEX and compared regenerated documents byte-for-byte. A dedicated adoption check verifies revision 2 against revision 1 and the recorded hashes, and validates both adopted documents against the pinned CycloneDX CLI. See the workflow results separately; this record does not assert an unobserved result or signature for revision 2.

Scope: the three findings publicly described in the existing notice and the exact two npm archives only. The portal, development-tool advisories and future findings are not covered by these statements. No finding outside this scope is declared non-exploitable. The maintainer must update the VEX when new applicability evidence or a release changes a disposition. No security certification or independent audit is implied.
