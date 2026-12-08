# Codex Astra assessment remediation

The independent assessment dated 8 December 2026 examined `fe7c82c0e05aa9b9eaedea810de2a43d9575ebe2` using GPT-6.2 Astra with Extra High reasoning. Its 19 files are preserved in the repository. This register tracks our engineering responses, not a new independent audit.

## Baseline reconciliation

CI #1057 validated the compound JWE implementation with 307/307 tests on Node 24 and ten successful jobs. The review-only main commit `f52f88d` passed CI #1059, but diverged from the assessed implementation. Merge `6bf4fb5` combines both histories and preserves the original review. All changes below build upon that combined tree; main is not advanced until validation.

## Findings and acceptance gates

| Finding | Priority | Status | Acceptance and remaining work |
|---|---|---|---|
| CX-001 | P1 | Validated in CI #1063 | RS256 to PS512 produces distinct identifiers and CBOM references, JSON/XML properties, worklist and diff changes. Test role separation and rejected metadata. Also retain simple JWE identifiers. Dynamic alternatives remain uncertain; family-level policy semantics unchanged. |
| CX-002 | P1 | Validated in CI #1063 | Recognize Web Crypto wrapKey/unwrapKey, distinguish wrapping algorithm from imported key algorithm, preserve shadowing and unknowns. The original corpus expected one family for unwrap; the new contract explicitly records both roles. Historical corpus unchanged. |
| CX-003 | P1 | Validated in CI #1063 | Preserve direct and peer manifest declarations without fabricated versions, distinguish lockfile resolution and library-level usage evidence. Usage is not proof of installed version or a workspace-specific binding. |
| CX-004 | P2 | Validated in CI #1065 | Only discount redundant wrapper-body uncertainty for a proven closed call set; preserve open/escaped/exported and unknown calls. |
| CX-005 | P2 | Validated in CI #1063 | Report per-suite and operation availability on Node 22/24, with unknown state and explicit failures. |
| CX-006 | P3 | Validated in CI #1063 | Installed Runtime documentation must have zero missing relative destinations; keep essential offline guidance and footprint budgets. |
| CX-007 | P2 | Validated in CI #1065 | Verifiable scanner build identity, provenance in archives, and distinct-build comparison warning. |

## Validation

Added focused regressions for protocol identity across all report consumers, wrapping domains, and manifest-only migration planning. No original Codex or Claude evidence is rewritten. No new external dependencies, cryptographic primitive implementations, Runtime changes, publication or phase transition. CI #1065 passed the combined remediation branch; packaging and historical replay are separate gates.

## Combined follow-up

CI #1061 passed eight validation jobs; Node 24 passed 310 of 311 tests. The sole failing legacy Yarn assertion expected an empty dependency worklist, contrary to CX-003. Updated the assertion to require the manifest declaration, its range and source, no resolved version, and the existing separate Yarn records. CI #1062 passed eleven jobs including packaging of the reconciled baseline. Added optional ephemeral per-suite round trips to capabilities, with operation-level available/unavailable/unknown states and no automatic fallback. Default enumeration performs no crypto operations. Generated Runtime navigation now links only to local files included in the package or the explicitly online documentation; the full portal navigation remains unchanged. Added link checks and capability regressions. New validation pending. CX-004 and CX-007 remain open.

## Closed local wrappers and scanner build identity

CI #1063 passed ten jobs and all 312 Node 24 tests, including the five prior remediations, and the eight historical Discovery dispositions. Integrated `b788459` into main without force. Packaging for that revision is a separate gate. CX-004 retains the unresolved body operation and marks its proven closed single top-level caller using the existing symbol reference index. Only the strict CLI's redundant unresolved count excludes that body. The caller remains fully subject to policy. Exported, escaped, nested, conditionally invoked, multiple-call, dynamically valued and unsupported patterns remain conservative. No change to historical probes. CBOM and Migration continue to retain conservative body evidence. CX-007 adds a deterministic SHA-256 fingerprint of installed JavaScript package sources, package manifest and the actual TypeScript version. It requires no Git checkout and makes no attestation claim. Node/OpenSSL runtime differences and dependency byte integrity are outside the fingerprint. CBOM JSON/XML retain the build identifier, and report comparison warns on distinct or missing/invalid mixed build identities. Added regression tests and a CLI option for explicit suite probes. Fresh CI required.

## Functional evidence replay

CI #1065 (47983326243) passed ten validation jobs: Node 24 reported 314/314 tests; Node 22 reported 311 passes, three skips and no failures. CX-004 and CX-007 regression tests passed in both logs. The validated commit `e71f517` was fast-forwarded to main; CI #1066 (47983836484) approved all eleven jobs, including the separate package-preview gate. The Runtime archive is 11,888 bytes compressed and 35,674 bytes unpacked, with zero installed external dependencies. All seven findings have bounded implementation and regression evidence, not final independent acceptance.

Run `node scripts/revalidate-codex.js <new-output-directory>` after `npm ci --ignore-scripts` on Linux with Node 22 or 24, npm and Python 3. The runner reuses the original corpus, flow, suite and Runtime link scripts, compares current output to the committed historical JSON, preserves the old corpus expectations (including the conservative class and wrapper-body records), and checks wrapping roles, JOSE identity, manifest provenance, strict gate and build fingerprint. The legacy-shape report is a derived control, not an original scanner output. The matrix archives raw outputs and comparison JSON per Node version and commit. Full original performance, coverage and external-source experiments are not repeated by this focused runner. CI #1068 on Node 24 reported 39 successful comparisons before the replay stopped: the fingerprint fixture lacked a root manifest, so scan returned the documented incomplete-analysis exit code 2. The replay now supplies a private fixture manifest, expects exit code 2 for the intentional legacy-build comparison warning, and records execution errors as failed checks. No scanner or policy behavior was changed. The corrected replay awaits CI.

## Corrected replay results

CI #1069 (47984368350) completed the corrected functional replay: 40/40 comparisons on Node 22 and 40/40 on Node 24, with 314/314 conventional tests on Node 24 and 311 passes, three skips and no failures on Node 22. All ten branch jobs passed; commit 0945bcbe was fast-forwarded to main. This is a bounded replay of existing evidence, not a new independent assessment. The original corpus expectations and the documented residual class/wrapper evidence remain unchanged. Main packaging is a separate gate.

## Follow-up: original class fixture

Discovery now attempts bounded class dispatch for a Node createHash call whose sole argument is this.method() in a zero-parameter method returning that call. The non-exported module-local class must have exactly one direct top-level invocation on a fresh zero-argument instance. Other methods must return bounded string literals; one non-exported local base class with literal methods may supply or be overridden by the selected method. Constructors, fields, accessors, computed names, additional references, exports, mutations, eval, escaped instances, other call sites and general inheritance remain unresolved. No execution or universal runtime dispatch guarantee is implied. The Codex classe fixture now expects SHA-512 in the current replay; original fixtures, observations and historical scores are unchanged. CI #1078 passed all ten validation jobs, including 323/323 Node 24 tests, 320 Node 22 passes with three skips and 40/40 Codex replay comparisons on each version. The original classe fixture resolved SHA-512. Integrated 5126b0e without force. The current replay explicitly changes only the expected observation for classe; all other historical dispositions remain pinned. This follow-up does not add an eighth numbered Codex remediation.


The bounded class resolver now supports up to 32 direct top-level invocations of the same operation method, including repeated calls on fresh instances or top-level single-declaration, non-exported const instances with no other references. It also follows up to four non-exported local ancestors, each referenced solely by its direct descendant, preserving the nearest literal override. All references must match the supported form; any escape, write, alias, unsupported use, additional descendant, constructor, field, accessor or exceeded budget keeps the operation unresolved. Evidence remains one record per static operation site, not one per call or a runtime execution count. The original review artifacts and existing replay expectations remain unchanged. CI pending for this extension.
