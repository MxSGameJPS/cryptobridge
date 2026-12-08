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
| CX-004 | P2 | Implemented, CI pending | Only discount redundant wrapper-body uncertainty for a proven closed call set; preserve open/escaped/exported and unknown calls. |
| CX-005 | P2 | Validated in CI #1063 | Report per-suite and operation availability on Node 22/24, with unknown state and explicit failures. |
| CX-006 | P3 | Validated in CI #1063 | Installed Runtime documentation must have zero missing relative destinations; keep essential offline guidance and footprint budgets. |
| CX-007 | P2 | Implemented, CI pending | Verifiable scanner build identity, provenance in archives, and distinct-build comparison warning. |

## Validation

Added focused regressions for protocol identity across all report consumers, wrapping domains, and manifest-only migration planning. No original Codex or Claude evidence is rewritten. No new external dependencies, cryptographic primitive implementations, Runtime changes, publication or phase transition. CI results are pending for this revision.

## Combined follow-up

CI #1061 passed eight validation jobs; Node 24 passed 310 of 311 tests. The sole failing legacy Yarn assertion expected an empty dependency worklist, contrary to CX-003. Updated the assertion to require the manifest declaration, its range and source, no resolved version, and the existing separate Yarn records. CI #1062 passed eleven jobs including packaging of the reconciled baseline. Added optional ephemeral per-suite round trips to capabilities, with operation-level available/unavailable/unknown states and no automatic fallback. Default enumeration performs no crypto operations. Generated Runtime navigation now links only to local files included in the package or the explicitly online documentation; the full portal navigation remains unchanged. Added link checks and capability regressions. New validation pending. CX-004 and CX-007 remain open.

## Closed local wrappers and scanner build identity

CI #1063 passed ten jobs and all 312 Node 24 tests, including the five prior remediations, and the eight historical Discovery dispositions. Integrated `b788459` into main without force. Packaging for that revision is a separate gate. CX-004 retains the unresolved body operation and marks its proven closed single top-level caller using the existing symbol reference index. Only the strict CLI's redundant unresolved count excludes that body. The caller remains fully subject to policy. Exported, escaped, nested, conditionally invoked, multiple-call, dynamically valued and unsupported patterns remain conservative. No change to historical probes. CBOM and Migration continue to retain conservative body evidence. CX-007 adds a deterministic SHA-256 fingerprint of installed JavaScript package sources, package manifest and the actual TypeScript version. It requires no Git checkout and makes no attestation claim. Node/OpenSSL runtime differences and dependency byte integrity are outside the fingerprint. CBOM JSON/XML retain the build identifier, and report comparison warns on distinct or missing/invalid mixed build identities. Added regression tests and a CLI option for explicit suite probes. Fresh CI required.
