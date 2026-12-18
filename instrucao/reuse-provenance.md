<!-- SPDX-FileCopyrightText: 2026 Saulo Pavanello -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
# REUSE provenance triage — 2026-12-17

Inventory revision: `abed75121f2335f00d7c265dc1ef46f0dbb0c73e`. Classification under the existing Apache-2.0 LICENSE and NOTICE is limited to explicit project-maintained source, documentation and selected regression code. Existing attribution remains binding; this is not legal clearance. No historical files are reclassified. External vectors, reports, fixtures, generated artifacts, design assets and unknown provenance remain pending.

## Historical evidence inventory

The Git tree contains 799 paths under reviews/, 596 distinct blob identities, 52 repeated-content groups and 203 repeated occurrences beyond the first instance. 0 nonempty evidence files match a current non-review, non-reference, non-test project blob in this snapshot. Identity is not a license grant. Retain every original path, object, attribution and recorded disposition.

| Path group | Files |
| --- | ---: |
| reviews/claude-opus-evidence | 3 |
| reviews/claude-opus-fase1-evidence | 13 |
| reviews/claude-opus-fase1-r3-evidence | 75 |
| reviews/claude-opus-fase1-r3.md | 1 |
| reviews/claude-opus-fase1-r4-evidence | 209 |
| reviews/claude-opus-fase1-r4.md | 1 |
| reviews/claude-opus-fase1-r5-evidence | 213 |
| reviews/claude-opus-fase1-r5-revalidacao-evidence | 141 |
| reviews/claude-opus-fase1-r5-revalidacao.md | 1 |
| reviews/claude-opus-fase1-r5.md | 1 |
| reviews/claude-opus-fase1-r5.pdf | 1 |
| reviews/claude-opus-fase1.md | 1 |
| reviews/claude-opus-remediation.md | 1 |
| reviews/claude-opus.md | 1 |
| reviews/codex-astra-evidence | 18 |
| reviews/codex-astra-remediation.md | 1 |
| reviews/codex-astra.md | 1 |
| reviews/codex-fase1 | 113 |
| reviews/npm-publication-0.1.0.json | 1 |
| reviews/phase-1-dispositions.json | 1 |
| reviews/security-analysis | 2 |

Reproduce using `git ls-tree -r -z <revision> -- reviews` and group blob object IDs without changing the files. Within each provenance group, identify source revision, generator, original author/rightsholder, license and redistributability; inspect one exact blob per group only after establishing equivalent rights for each occurrence. Preserve original notices, review transcripts and hashes; if a group has mixed provenance, split it. Use explicit path annotations and retain unknowns until the maintainer establishes permission. AI-assisted review output is not automatically a human author's copyrighted work. No claim of complete REUSE compliance.

## Scorecard findings and decisions

Recognition diagnostics #5 ([run](https://github.com/MxSGameJPS/CryptoBridge/actions/runs/50131993511)) reported 6.5/10 with local repository identity file://. and unknown commit; REUSE recognized 34/1207. The root LICENSE and LICENSES/Apache-2.0.txt have identical text after whitespace normalization; do not relabel the license to improve a heuristic. CodeQL write permissions are narrowed to its analysis job, preserving that job's effective permissions. The fuzz-boundaries test already exists; the local Scorecard did not detect a supported integration. No claim of OSS-Fuzz or equivalent integration. No automatic Dependabot configuration is introduced because of the global PR limit. Security settings remain unchanged.

Pinned-dependency diagnostics identified six npm-command warnings: historical replay script, preview npm12 script and four CI consumer installations. Local preview tarballs are checked separately; the typed consumer and npm12 bootstrap still require exact integrity review. Keep historical replay bytes unchanged. The 11 Scorecard advisory IDs include six already observed in the Semgrep Python scope and five pending cross-check against the schema reference remediation in PR #22. Do not waive or equate the local diagnostic to a complete SCA inventory. SCA #28 remains blocked, and Opengrep replacement is not authorized.

## Consolidated follow-up — 2026-12-17

Recognition diagnostics #6 ([run](https://github.com/MxSGameJPS/CryptoBridge/actions/runs/50134269809)) recognized 249/1208 files, zero invalid SPDX expressions or read errors. Local Scorecard increased to 6.6/10; token permissions reached 10/10. The candidate adds 76 explicit first-party test paths, not external test vectors or historical reviews. The review guides document AI-assisted generation, original evidence, historical inputs and reproduction; none is treated as a license grant. No historical files are reclassified.

Five Scorecard advisory records were matched to fast-uri 3.1.7 in the schema reference lock. The same override and exact lock blobs as PR #22 at `6212a2bb03986c3127e1bfdcf2b87bbc545d3ba3` are reused in this candidate: fast-uri 3.1.9, the only changed package entry, with SHA-512 integrity retained. Ajv remains 8.20.0. Upstream fixed ranges cover these five IDs: [GHSA-333x-w4r6-6crp](https://github.com/fastify/fast-uri/security/advisories/GHSA-333x-w4r6-6crp), [GHSA-hrr3-gc8f-f4qj](https://github.com/fastify/fast-uri/security/advisories/GHSA-hrr3-gc8f-f4qj), [GHSA-w74x-v6f9-j3xg](https://github.com/fastify/fast-uri/security/advisories/GHSA-w74x-v6f9-j3xg), [GHSA-wjr9-j795-jxcr](https://github.com/fastify/fast-uri/security/advisories/GHSA-wjr9-j795-jxcr), [GHSA-xhq7-xmqj-769h](https://github.com/fastify/fast-uri/security/advisories/GHSA-xhq7-xmqj-769h). New schema validation and advisory diagnostics are required; do not claim an overall SCA pass or dismissal. Semgrep remains active and its Python advisories remain unresolved. This is an isolated reference dependency, not a shipped dependency or release.

## Configuration and reference harness follow-up — 2026-12-17

Recognition diagnostics #7 ([run](https://github.com/MxSGameJPS/CryptoBridge/actions/runs/50136169199)) confirmed 325/1208 files with copyright and license information, no missing license texts and no invalid SPDX expressions. Local Scorecard 7.1/10, Vulnerabilities 4/10, six remaining Semgrep advisory records; the five fast-uri records no longer appeared. CI #1907 ([run](https://github.com/MxSGameJPS/CryptoBridge/actions/runs/50136169235)) passed 17/17 including CBOM schema, packaging and browser/SDK references. These observations apply to 59c194da45dff217ce4db10daa390042c76b13f7, not the next candidate.

The candidate explicitly adds 16 project configuration and documentation paths and 21 project reference harness and private manifest paths. The reference scripts exercise CryptoBridge against external APIs without licensing those dependencies. No generated locks, captured browser results, external vectors, design assets or historical reviews are newly classified. Reference paths are individually allowlisted in the regression test; any other reference annotation fails. Source and configuration bytes are unchanged. The scoped classification follows the existing project NOTICE and is not independent legal clearance. A new diagnostic is required to establish the resulting coverage.

## Isolated property test candidate — 2026-12-17

Recognition diagnostics #8 ([run](https://github.com/MxSGameJPS/CryptoBridge/actions/runs/50138014318)) confirmed 362/1208 classified files, no invalid SPDX expressions or missing license texts, local Scorecard 7.1/10. The new reference manifest and harness are project-maintained and explicitly classified; generated lock remains pending separate provenance treatment.

Fast-check 4.11.0 SHA-512 matches the exact lock entries in [Undici](https://github.com/nodejs/undici/blob/e5cacdd15b48b7d5944eced515221cdb87dfde20/package-lock.json) and [Repomix](https://github.com/yamadashy/repomix/blob/2a0a302acb5d143f626d49b1626ea1a23883a8c8/package-lock.json). Pure-rand 8.4.2 SHA-512 matches Repomix and [fast-check upstream](https://github.com/dubzzz/fast-check/blob/60d68efc639aba994f489bd0dedeceba2be4cf51/pnpm-lock.yaml). Both list MIT licensing. The lock was assembled from those independently matching entries; direct registry verification and npm audit are pending on CI, not claimed locally. The reference has no runtime dependencies in either shipped manifest. CI must fail if audit, lock integrity, installation or property assertions fail. Reconcile the SCA candidate's explicit scope with the new reference before integration; do not waive findings. A local Scorecard change is not guaranteed.

## Fuzzing recognition and npm bootstrap integrity — 2026-12-17

CI #1909 passed 17/17. Recognition diagnostics #9 ([run](https://github.com/MxSGameJPS/CryptoBridge/actions/runs/50144290647)) recognized JavaScript property testing, Fuzzing 10/10, local Scorecard 7.9/10, and 364/1211 files with copyright and license information. No invalid SPDX expressions or missing license texts. Recognition alone does not establish execution of the new tests. CI #1911 is not yet confirmed. A static review found the property isolation regression referenced a Runtime manifest that is generated, not tracked; the candidate now invokes the existing Runtime builder in a temporary directory and cleans up.

The npm 12.2.3 bootstrap archive's SHA-512 matches independent lock entries in [SoundSwitch](https://github.com/Belphemur/SoundSwitch/blob/8686d1729dcc18d27edf257f9ccdd20a73804fda/package-lock.json) and [Fontra](https://github.com/fontra/fontra/blob/cfc08508c0268ef1761b98846a98dbf9f2aa51f7/package-lock.json). The candidate downloads the exact archive over HTTPS with bounded transfer, verifies that digest before extraction/execution, records the verified digest, and runs the bundled npm CLI in an isolated temporary directory without an extra dependency resolution step. This is an integrity pin, not an independent publisher signature or a complete SCA audit of bundled dependencies. CI must verify real package consumption and the bootstrap; no published package or Runtime dependency changes.

## Typed consumer integrity — 2026-12-17

CI #1913 ([run](https://github.com/MxSGameJPS/CryptoBridge/actions/runs/50144829891)) passed 17/17, including npm 12.2.3 verified archive bootstrap and property tests on Node 22/24 with zero npm audit findings. Recognition #10 ([run](https://github.com/MxSGameJPS/CryptoBridge/actions/runs/50144829965)) retained 7.9/10, Fuzzing 10/10, REUSE 364/1211, and reduced unpinned npm-command warnings from six to five; pinning score remains 8/10.

Node declarations 22.15.3 and undici-types 6.21.0 exact URL and SHA-512 entries agree in [sipcore](https://github.com/TECH7Fox/sipcore-hass-integration/blob/09f42aa6ab661918c4670c2c401eff0e3167b134/package-lock.json) and [simpletasks](https://github.com/fredmaiaarantes/simpletasks/blob/f16c96adcb77431f713c73beae980e1d42a6896f/package-lock.json). The candidate verifies those archives, the root-locked TypeScript archive, and both private previews before offline installation, and checks the complete five-package installed lock. No runtime dependency changes. Actual installation and strict type checks remain pending for this candidate. Build-only dependency advisory coverage must be reconciled separately with PR #22; no SCA completeness or public score claim. Historical replay commands remain untouched.

## Explicit reference tests and historical review inventory — 2026-12-17

Recognition #11 ([run](https://github.com/MxSGameJPS/CryptoBridge/actions/runs/50151627231)) observed 365/1212 classified files, local Scorecard 7.9/10 and five unpinned-command heuristic warnings including the verified offline typed consumer. CI #1915 was not yet complete when this follow-up was prepared. Do not hide or rewrite historical commands to satisfy heuristics.

The candidate explicitly classifies 15 project-maintained files, including two strict TypeScript consumer fixtures, browser and MCP test implementations, a project-authored reference-input index and the synthetic fixed-width Ed25519 fixture. The latter is introduced by bea029579b582d73d4f107afa0cc4968cf52b610 and reproduced from the project-specific seed derivation in test/browser-reference-fixtures.test.js; it is not the RFC 8032 external vector file. The reference input index lists external sources and hashes without copying the upstream sources. The Bun harness is separate from external input bytes. The website evidence module contains project publication facts and examples. No external vector tests, generated lockfiles, captured evidence, design assets or historical reviews are newly classified. Two new project provenance tools/tests are also explicitly annotated.

Use `node scripts/review-provenance-inventory.js <exact-commit>` to produce a deterministic JSON index from Git tree objects, with original file modes, exact paths, duplicate counts and unresolved rights for each occurrence. No checkout mutation, history changes, execution of archived files, license grants or automatic legal decisions. This reduces repetitive inventory work, not the maintainer's responsibility to establish provenance and permissions. Original historical files remain untouched.

## Reconciliation with public portal revision — 2026-12-17

Main f6c846dfdd1b18137ab39ec29acefd4c24bb4f43 is incorporated into this draft. Sixteen main-only paths retain their exact blob identities; the contributing guide and documentation tests preserve both corrective release evidence and the recognition changes. Recognition diagnostics #14 reported local Scorecard 7.9/10 and REUSE metadata for 382/1214 files, zero invalid expressions, missing license texts or read errors. No additional licensing claims are made by this reconciliation. Fresh CI and full-repository diagnostics required. No historical files are reclassified. No merge into main, public score publication, registry publication or protection change. AI-assisted reconciliation.

## Synthetic regression provenance — 2026-12-17

Recognition diagnostics #15 ([run](https://github.com/MxSGameJPS/cryptobridge/actions/runs/50208621391)) retained 382/1214 files with both metadata fields, zero invalid SPDX expressions, missing license texts and read errors, and a local Scorecard result of 7.9/10. The SCA #40 and #41 runs each checked 239 identities and retained seven Python tooling findings; the nine npm lock audits were clear. Neither SCA nor full-repository REUSE passed.

The following three project-maintained tests were inspected in full at the pinned draft revision. Their file histories show maintainer-attributed commits implementing project-specific regression cases. Under the existing LICENSE and NOTICE, annotate only these implementations; keep AI assistance and historical reviewer attribution intact. Commit attribution alone is not legal proof of authorship or permission. No original review transcripts, external vector bytes, evidence files or generated locks are reclassified.

| Path | Reviewed blob | Path history (oldest first) | Basis |
| --- | --- | --- | --- |
| `test/adversarial-regressions.test.js` | `ffffdd9cf78f875141ed9ef19daf785233ca70bb` | [9378709](https://github.com/MxSGameJPS/cryptobridge/commit/93787090f1fb5e75a03d9c537678ccaed727ac39) | Project synthetic seeded semantic corpus and temporary byte/depth fixtures. |
| `test/review-import-residuals.test.js` | `20b371aa48f3ad00dfdfdc7eb7f615b06e725bfe` | [c0d6c84](https://github.com/MxSGameJPS/cryptobridge/commit/c0d6c84ae86720db2283b64c220518de5204b1e6), [d1fb80c](https://github.com/MxSGameJPS/cryptobridge/commit/d1fb80cf14d6bfcc3656df3b596825488bc5bf50) | Project synthetic TypeScript re-export, enum, extension and cycle tests. |
| `test/review-residuals.test.js` | `2bc8336d7283f1ba4978da90e0b93fff26ac8041` | [9f2d046](https://github.com/MxSGameJPS/cryptobridge/commit/9f2d046d110b6e56860fbb426a81a25fa8567ff7), [87b4cdb](https://github.com/MxSGameJPS/cryptobridge/commit/87b4cdb02d8e7092ec93e0fa2d59077916ab8772) | Project synthetic API calls and passive markup cases; references to package APIs are not redistributed library source. |

Do not extend these annotations to tests/vectors.test.js, which embeds RFC 8032 vectors, or to mixed replay scripts and fixtures without separate provenance review. Expected coverage is three additional classified files, not a measured result. Full REUSE lint and CI must be rerun. AI-assisted review.

## Replay controls and portal artwork — 2026-12-17

Recognition [run 16](https://github.com/MxSGameJPS/cryptobridge/actions/runs/50209021294) listed 829 missing paths at ef8e81bdcfba973ff69e4cd11acfa318c82c1ab7. All 799 paths under reviews/ were listed. The other 30 paths included eight npm locks, the Python requirements, nine browser and website records, three scripts, six tests and three design files.

The following seven paths were reviewed individually against the project LICENSE, NOTICE, contents and path histories. Both implementation and design commits are attributed to Saulo Pavanello. This AI-assisted classification covers the project work only. It makes no rights determination about archived inputs, fonts, external reports, RFC material or the associated marks. Preserve the original reviewer attribution and all source bytes. Recheck the evidence if project assets or control implementations change.

| Path | Reviewed blob | Path history (oldest first) | Basis |
| --- | --- | --- | --- |
| `test/phase1-dispositions.test.js` | `51256af63cf4a598b2db8c44b8c5310430d85bdb` | [7eaa75b](https://github.com/MxSGameJPS/cryptobridge/commit/7eaa75b935f5166bfd1a8d5d4de23e8d93a92e25), [470b444](https://github.com/MxSGameJPS/cryptobridge/commit/470b44407d596e8072e0168f872782e7f0854e88), [05c121d](https://github.com/MxSGameJPS/cryptobridge/commit/05c121dfb59a09b6e17ec80238e6f366101f3cac), [e384cbf](https://github.com/MxSGameJPS/cryptobridge/commit/e384cbf823054cdd2312a40618d3180a0d985746) | Project checks for the disposition schema, links, residual counts and pending approval states. Original reports are read by path. |
| `test/r5-import-equals.test.js` | `ce207b04dffabb5d792eefc5e24c2a15ff35e288` | [ed92dd5](https://github.com/MxSGameJPS/cryptobridge/commit/ed92dd5546530d8d6ca8e4b92ae4aeced5aa2927) | Project CLI assertions and TypeScript controls. The test copies R5 inputs at runtime from separate archived paths. |
| `scripts/claude-cli-bridge-check.js` | `16edaa3e479fdf786b37016dfcc66aa51836f3ce` | [0c4a1b8](https://github.com/MxSGameJPS/cryptobridge/commit/0c4a1b8c7db22fcd5f6c48eed93f4a9dcbfe9779) | Project comparison logic for CLI statuses and Bridge output. The IDs and expected outputs describe observable behavior. |
| `test/claude-cli-bridge-check.test.js` | `3b7a5be3861395899ae104b16beb005407c3ff20` | [0c4a1b8](https://github.com/MxSGameJPS/cryptobridge/commit/0c4a1b8c7db22fcd5f6c48eed93f4a9dcbfe9779) | Project control rows and negative tests for missing, altered, duplicate and unexpected outcomes. No original probe implementation is embedded. |
| `website/public/icon.svg` | `f54e77b7cca360442bb4a6e8a4216456af861345` | [faa0d62](https://github.com/MxSGameJPS/cryptobridge/commit/faa0d62d703dbcab14e1d30b314f81b86c0e7d66) | Project bridge geometry shared with Landing.jsx and the documentation builder. |
| `website/design/share-card.svg` | `a1c9eee64387537fbc9598d34e021e410c9f5ade` | [48059bf](https://github.com/MxSGameJPS/cryptobridge/commit/48059bfbc4bd3e9a281bc89a3b7e217d95f6036a), [f6c846d](https://github.com/MxSGameJPS/cryptobridge/commit/f6c846dfdd1b18137ab39ec29acefd4c24bb4f43) | Editable project layout and release text with the same bridge geometry. Font families are referenced by name. No font files or linked images are embedded. |
| `website/public/share-card.png` | `6897ccd0dec9dfcd37009dd8e5800c44b1d9fa29` | [48059bf](https://github.com/MxSGameJPS/cryptobridge/commit/48059bfbc4bd3e9a281bc89a3b7e217d95f6036a), [f6c846d](https://github.com/MxSGameJPS/cryptobridge/commit/f6c846dfdd1b18137ab39ec29acefd4c24bb4f43) | Reviewed 1200 × 630 project raster, paired with the editable layout in both commits. SHA-256 matches website/lib/share-card.mjs. No claim that rendering the SVG reproduces identical bytes. |
