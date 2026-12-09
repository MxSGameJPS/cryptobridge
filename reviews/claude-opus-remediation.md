# Claude review remediation — Phase 1

Baseline: `0c7e200d078e40b771cfe391a1d1371a4993b523`.
Original assessment and probes: [claude-opus.md](claude-opus.md), [evidence](claude-opus-evidence/).
Review import: `b2a1ae0f62e37419f64790b822c4ed80e89ccb2c`.

No feature expansion beyond remediation until all findings have a documented disposition and relevant regression evidence. Preserve the original report unchanged. A disposition may be a correction, a documented design decision backed by evidence, or a residual risk requiring owner acceptance. No claim of independent audit or complete security.

Snapshot: CI #1047 (main packaging and 298/298 Node 24 tests) and #1048 (ten branch jobs, 298/298 Node 24 tests and original evidence disposition gate). The four entries marked validated within scope have regression evidence for their implemented remediation; none is an independent audit or a final owner closure. The remaining twelve have explicit outstanding work. Historical entries below are preserved as preparation-time records.

| ID | Original severity | Status | Validated evidence / remaining work |
|---|---|---|---|
| CB-01 | High | Validated within scope | Nine original receiver probes pass in CI #1048; mutation, escape and shadowing regressions are retained. General dynamic receiver and module inference remains out of scope of the validated subset. |
| CB-02 | High | Partial — validated advances | Node API, generated and imported key provenance, bounded conditional flow, native public SPKI and PQ parameters validated through #1047. FN-06/FN-36 preserve distinct DES/3DES evidence. Own-runtime inventory, broader key provenance and private-content handling remain open. |
| CB-03 | High | Partial — validated advances | FN-23–27 pass in #1048; bounded local JOSE builder attribution passed #889; allowlist roles and unsigned evidence preserved. Broader JOSE APIs and builder patterns remain open. |
| CB-04 | Medium-high | Partial — validated gate | Strict is the default; explicit investigative mode retained. Unknown evidence is inconclusive in strict mode; incomplete coverage is inconclusive in both modes. #1046/#1047 validate SPKI limits. Unsupported operations and formats remain open. |
| CB-05 | Medium | Validated within scope | Definite policy violations take precedence over incomplete coverage; structured outcomes and configuration error code 3 retained. Original adapted CLI probes run in #1048; G-11 non-gate scan error remains 2 with sanitized diagnostics. |
| CB-06 | Medium | Partial — validated advances | Explicit relative imports, TypeScript extension mapping, test exclusions and restricted Vue/Svelte/Astro adapters validated; #639 and #948. Rich component/template semantics, framework-specific resolution and configuration analysis remain open. |
| CB-07 | Medium | Partial — validated advances | Context and source roles, repeated occurrences, escaped literals (#901), literal-if pruning (#911) and shared Guardian/Migration correlation (#938) validated. FP-01/02/04/05 preserve contextual evidence. Broader precision, token-level correlation and owner disposition remain open. |
| CB-08 | Medium | Partial — validated advances | Bounded enumeration, cooperative deadlines, subprocess time/output limits, AST cache and SPKI admission budgets/memoization validated. #1043 confirms 1 classifier invocation for 1536 admitted identical literals. #1046 validates incomplete coverage propagation. Hard OS memory isolation and broader performance studies remain open. |
| CB-09 | Medium | Partial — validated advances | DER/P1363, opt-in low-S, provider contracts and native interoperability validated; B-06 incomplete provider rejection recorded in adapted probes. Trusted custom providers, hybrid protocols, versioned artifacts, non-extractable storage and rotation remain open. |
| CB-10 | Low-medium | Validated within scope | Contextual policy, weak signature digest and unsigned JOSE blocking, custom families, candidate uncertainty and override precedence validated; adapted G-12/G-13 exercised in #1048. Broader rule catalog remains roadmap work. |
| CB-11 | Low | Partial — validated advances | RSA modulus inference (#878), AES/PQ parameters, purpose and role identity, JSON/XML schema and shared comparison/Migration evidence validated. #1046 propagates analysis limits. Target component identity and broader parameter inference remain open. |
| CB-12 | Low | Partial — validated advances | npm and partial Yarn Classic/Modern, pnpm v9 and Bun text v1 evidence validated with pinned references; positive pnpm graph #864. Positive upstream Bun and unmodified upstream Modern graph comparisons, complete graph/peer/workspace resolution and other lockfile formats remain open. |
| CB-13 | Low | Partial — validated advances | Stable root/ancestor identity and before/after read checks, sanitized G-11 and focused Windows/macOS filesystem matrices pass through #1048. Portable traversal is not atomic; hostile concurrent writers, hard links/reparse risks and isolated snapshots remain open. |
| CB-14 | Low | Partial — validated advances | Seeded corpus, enumeration budgets, mandatory Wycheproof expectations (#555), expanded ACVP 195 selected cases (#576) including 45 deterministic reference sigGen cases verified by Node, and current regressions validated. Coverage-guided fuzzing and broader vector/operation coverage remain open. |
| CB-15 | Informational | Validated within scope | Pinned CycloneDX digests, isolated lockfile-based Ajv and independent schema validator confirmed in #555 and current schema job. Broader consumer interoperability and future schema updates remain separate work. |
| CB-16 | Informational | Partial — validated archives | Apache-2.0 and NOTICE in private previews; #1047 packaging passed archive and strict installed consumer checks. Third-party provenance review, final release artifacts and explicit publication authorization remain open. |

## First remediation batch

- Scanner limits: `f53a1781`, `a8b18653`, `9daeef7a`, `b731ed41`; regression tests `7383aa7d`.
- Gate behavior: `56cf00c5`; regressions `b42d08b4`; public report types `2985ca21`.
- Documentation: `924896f0`, `89368c9a`, `3c55c154`, `4d778b15`.

The review branch must pass CI before integration. After integration, main must pass packaging and strict type checks. Re-run original probes against a pinned revision and record actual outcomes; do not count an implemented change as independently revalidated.

## Second remediation batch (CB-01)

- Receiver recognition: `94484b6e`; bounded alias checks: `39dd7186`.
- Receiver and spread regression tests: `8983c5be`; CLI G-03: `b4093678`.
- CI #378 completed successfully for the first remediation/licensing branch; package preview is main-only. CI #382 Node 22 passed the receiver regressions; final revision requires fresh CI and original probe revalidation.

## Third remediation batch (CB-02)

- Native operations and family mapping: `1b4f0f23`, `33edab14`.
- Policy families, lexical rules and CBOM: `5d4331a2`, `5a1b4aa0`, `caaa606b`.
- API regressions: `b7ea9b06`; CLI cipher/KDF regressions: `8e8c279d`.
- CI #387 passed CB-01, CI #388 passed all five main jobs including package preview and license files. The new branch descends from the reviewed CB-01 revision. Revalidate original adversarial probes before closure.

## Fourth remediation batch (CB-03)

- JWT/JOSE semantic coverage: `ebfe3674`; policy 0.5.0: `7fe275b1`; lexical evidence: `84740423`; CBOM: `1cd01245`, `e14b197b`; migration guidance: `f0b03f18`.
- Allowlist role: `15a25081`, `52fbb453`; regressions: `f0e79cc5`, `57ea340a`.
- CI #402 (47732586599) passed all five main jobs for CB-02. This branch requires CI and original probe revalidation; no finding is closed solely by implementation.

## Fifth remediation batch (CB-06/07)

- Lexical context and occurrence counting: `7b0b9e0c`; scope discovery: `12e9710c`; explicit .mts/.cts imports: `06a278bc`; lexical catalog: `c84433e8`.
- Scope contracts and gate: `2a87b708`, `4cad619f`, `2c2c6eb5`, `866824ab`; CBOM: `f75ec27e`; migration grouping: `73c36627`, `936aa2d1`.
- Regression fixtures: `5e0ddfc6`, `a8c7abea`. CI #418 (47733371853) passed all five main jobs for CB-03. New branch requires validation and original probe revalidation.

## Sixth remediation batch (CB-08)

- CI #437 (47812918564) passed CB-06/07: Node 24 125/125, Node 22 123 passed and 2 skipped; CBOM and PQ reference passed. Integrated to main at `26d4a604`.
- Literal memoization and bounded AST cache: `5d7cff60`; cooperative deadline: `404192ae`, `671b2392`; contracts/CLI: `610e7078`, `24904fdb`.
- Resource regression tests: `8a63043b`; fresh-process measurement harness: `5d9d331f`. CI runs the harness on Node 24 and retains measurements. The new synthetic flood and import fixtures are comparable in shape, not identical to the Claude environment or proof of a measured speedup against that baseline. Original probes remain unchanged.

## Seventh remediation batch (CB-09)

- CI #453 (47814285227): Node 24 129/129, Node 22 127 passed and 2 skipped; CBOM/PQ passed. All original performance probes ran. Integrated `641022a9` after successful branch CI.
- Native ECDSA contract: `2cd264a1`; provider checks: `5f28bc36`; native types and strict fixture: `6e9e1df1`, `4add0a69`; regression tests: `d31c8b4a`.
- B-06 original probe intentionally uses an incomplete custom provider and now rejects at construction; the original script assumes success and cannot be interpreted as an unchanged pass/fail suite. Keep original evidence intact. New regressions test the same-signature high-S twin, supported explicit encoding and malformed contracts. A structurally conforming malicious provider remains capable of lying; no trust certification is claimed.

## Eighth remediation batch (CB-10)

- CI #464 (47816787192): Node 24 133/133, Node 22 131 passed and 2 skipped; CBOM/PQ passed. Integrated CB-09 at `2c037030` after branch CI; main packaging requires verification.
- Base policy 0.6.0: `80f7a73b`; contextual custom policy: `1d970efd`, `e935544c`; type contracts and migration: `f931e82f`, `2b76cfa7`, `c7cffcd8`, `8894781b`.
- Regression tests: `d9b577ce`, `ce2767a0`. Explicit family declarations preserve typo rejection. Custom configuration can override inherited rules; no security-purpose inference from generic hashes, no CVSS claim, no scanner extension from policy declarations.

## Ninth remediation batch (CB-11)

- CI #480 (47817889758) passed CB-10 branch validation; integrated `fc154f02` into main. Main packaging must be verified separately.
- Discovery parameter evidence `54d4e296`; enriched JSON/XML export `f17cfe4f`, `ddfed347`, `a1d36bda`, `9923fd23`; contracts and CLI updated; independent XML readback and enriched fixture `b964f278`, `f961b219`, `ef6b4511`; new regressions `f52aa13a`.
- Default exports remain deterministic and omit paths. UUID/timestamp are opt-in; target component identity and unknown parameters are not invented. New references distinguish family, known parameters, purpose and role, not individual key instances. Original report remains untouched.

## Tenth remediation batch (CB-12)

- CI #500 (47819007145) passed all five main jobs for CB-10. CB-11 CI #505 failed one legacy XML assertion because the new exporter metadata contains its own components element. The regression now checks specifically for cryptographic assets (`bb0d7a9c`); schema and PQ jobs had passed. CI #507 (47819990081) passed all four branch jobs; integrated CB-11 into main. Main packaging requires verification.
- Workspace validation `d650e5db`; dependency graph `62d59123`, `4efcf50f`, `6c060974`; manifest/catalog/unsupported lockfile detection `7ca590e5`, `18a850b3`; contracts `1edb123c`, `2809ce6e`; regressions `21fd59d0`; path and byte limits `5e8696f2`, `a06d40f2`, `75e3bc6a`.
- Workspace graph evidence is based on the lockfile, not on loading dependencies or following installed symlinks. Unsupported package manager formats remain explicitly incomplete. No new dependency or publication.

## Eleventh remediation batch (CB-13)

- CI #525 (47820924389) passed CB-12 branch validation; integrated `a06b1006` into main. Main CI #526 (47821297903) reported success; confirm package-preview job separately.
- Canonical filesystem scope and bounded identity checks: `e0167075`, `e108dce6`, `35cd045e`; sanitized diagnostics: `94dd8231`, `d72c6329`; regression fixtures: `79ba753a`; platform matrix: `da4bed23`.
- New matrix covers focused filesystem, scanner, inventory and CLI tests on Windows and macOS (Node 22/24) and is required for main package preview. It is not full cryptographic platform validation. Portable stat/realpath checks are not atomic no-follow traversal; isolation and a stable snapshot remain necessary against a hostile concurrent writer.

## Twelfth remediation batch (CB-14/15)

- CI #539 (47821910160) passed all eight validation jobs including Windows/macOS Node 22/24; integrated CB-13 at `e62059e4` into main. Main packaging requires verification.
- Isolated Ajv lockfile: `3f697c0a`, `ad2d0b59`. Source lock: open-feature/flagd-schemas revision 5d7e45770bf8f57fde3adcc1c10fd255bb3997be, blob 843aab591048ea39fc09a6402bb582a0789d7dcb. Reference revision and SHA-256 manifest: `a31fd0e3`.
- Validation scripts: `9fb1b4e7`, `e97c23d1`, `0dc260b5`; workflow `bf6b8a4f`; adversarial and gate regressions `93787090`, `c7650172`. The 694 Wycheproof cases are dataset counts, not yet observed passes. Acceptable cases are reported separately, not counted as mandatory successes.
- No new production dependencies or publication. Remaining work includes original review revalidation, additional PQ operations, coverage-guided fuzzing and the entry-limit regression.

## Closure pass — original review revalidation

- Main CI #555 (47823541409) passed all eleven jobs, including packaging; 155 tests on Node 24, 153 passed and two skipped on Node 22. Both Wycheproof matrices passed mandatory expectations; all three CycloneDX schema digests verified and locked Ajv accepted the positive and rejected the negative fixture.
- Additional explicit crypto-js/node-forge calls, restricted var/function/literal-join handling and type assertion unwrapping: `b10de701`, `a5922885`. Standalone markup subset: `d19c66c1`, `a57015f6`, `05dd2b22`, `f72880ac`, `383f8f7`, `e05ea3d7`. Regressions: `9f2d046d`.
- Original probe revalidation harness `c49943fd`, workflow `d26ff60c`: preserves original verdicts and records an explicit adaptation for B-06 so B-07–09 execute; both investigative and strict CLI modes are reported. Original P-01–08 remain in CI.
- Expanded ACVP operations: `49ce18bf`, `ac91a82e`; pinned sigGen vector blob c090942249958e2071d56bf458b19e31256ded3e, SHA-256 72dcaf5f69853ca267ccd16af9cb40949786aca0fcfbf05d1ebeba132b93af22. 195 selected cases across all parameter sets, including 45 deterministic Noble sigGen cases verified by Node; 50 overlap existing tests. CI must confirm execution. CI #571 failed a legacy gate assertion because a standalone script now yields definite blocked evidence; `62ecfd64` retains the unsupported mixed markup test and adds a definitive-block assertion.
- Do not reinterpret retained lexical evidence as false operation attribution, or map 3DES to DES merely to satisfy a historical expectation. Standalone script coverage remains partial. Remaining gaps must be judged against observed probe results, not assumed fixed.

## Final gaps pass

CI #576 (47825561654) passed all ten validation jobs and was integrated to main at `f12a720a`. Node 24: 158/158; Node 22: 156 passed and two skipped. Expanded ACVP operations passed all 195 selected cases; 145 are additional to the earlier 50 operation cases. Original 71 Discovery probes: 58 PASS, 6 PARTIAL, 7 FAIL (historical scoring), versus 22/17/32 at baseline. All original performance scenarios ran; all 23 CLI/Bridge probes ran in both explicitly adapted modes. Original CLI/Bridge script aborts at B-06 due to the newly enforced complete provider contract. The preserved original script and adapted outputs are separate CI artifacts.

- FN-06 and FN-36 require correction of the historical expectation (3DES, not DES). FP-01/02/04/05 retain contextual lexical evidence; FP-03 retains static call evidence without claiming execution. These are documented design decisions, not claims that original verdicts passed.
- FN-11 and FN-15 now report actual unresolved operations, not silent no-op passes. OK-20 has semantic MD5 evidence; raw lexical spelling remains escaped. OK-28 preserves lexical evidence and parse-error uncertainty rather than guessing from a malformed AST.
- G-05 strict mode returns 2; the previous default returned 0. The final gaps branch makes strict the default and preserves --investigative explicitly (`de06b20d`, `d158e631`, `d6681986`). G-11 scan error remains exit 2 for non-gate compatibility with sanitized diagnostics. G-00–03/04/07–09 return 1, G-06 returns 2, G-10 returns 3, G-12/13 accepted; B-03/04/05/08/09 behave as expected. B-01/02 preserve default DER contract; opt-in low-S/P1363 verified separately. B-06 rejected at construction; B-07 native key export remains intentional.
- OK-15/16/23 corrections and tests: `b39590fb`, `d3057bbd`, `c0d6c84a`. Extensionless resolution OK-24 remains unsupported without explicit configuration evidence. npm shrinkwrap support: `f3bb0b8b`, `2b30a0a2`, `65eb732a`. Isolated subprocess limits and test: `7398d227`, `1e84b60d`. Pending CI for this branch.
- Remaining scope: mixed framework components and template semantics, additional lockfile formats, hard RSS limit via OS isolation, complex key-dependent inference/self-inventory, broader JOSE patterns, full fuzzing and third-party provenance review. No claim that all findings are closed or that every independent-review criterion is satisfied.

## Reconciliation and entry-budget gate

- CI #595 (47826715359) passed all ten validation jobs on the earlier entry-budget branch; packaging was skipped as expected. Main had advanced independently to `64c6e1e`, so the entry-budget changes were reapplied on a fresh branch instead of replacing main.
- Main CI #601 (47827082919) passed all eleven jobs including packaging: Node 24 163/163, Node 22 161 passed and two skipped. Historical Discovery scores: 61 PASS, 3 PARTIAL, 7 FAIL. OK-15/16/23 now pass; unresolved extensionless imports (OK-24), escaped lexical spelling (OK-20) and historical DES/3DES scoring (FN-06) remain partial. No change to original probes.
- Reconciled scanner budget, types and tests: `1022bfa0`, `62be307b`, `b045af0d`. CLI `--max-entries` and gate regressions: `75b4b545`, `6fe3a504`. Documentation: `76745820`, `2a42ce56`, `5767984c`. Lower-only ceiling (1–50,000); incomplete coverage returns 2 in either check mode, unless retained definite blocked evidence returns 1. Invalid flags return 3 in check. Branch CI must verify the combined revision. Directory listing allocation is not yet bounded by this processing ceiling.

## Documentation gate and restricted mixed framework components

- CI #612 (47828611303) passed all eleven main jobs after entry-budget integration. CI #626 (47829507540) passed all ten branch validation jobs, including the three new documentation tests (Node 24: 168/168), and was integrated at `6152b095`. CI #625 was cancelled after correcting the missing Runtime navigation. Original Discovery verdicts remained 61 PASS, 3 PARTIAL, 7 FAIL.
- The documentation now uses consistent navigation, the current license and policy version, a dated-by-revision research baseline, and current roadmap/compatibility boundaries. `instrucao/AGENTS.md` requires documentation review at both ends of every stage. The automated tests check selected landmarks, internal links and release metadata; they do not validate all HTML syntax or technical assertions.
- CB-06 follow-up: `1c2cb3b4` extends restricted embedded script extraction to one script beside a passive Vue template, a leading Svelte script or Astro frontmatter followed by passive markup. No new parser dependency. Attribute-free allowlisted balanced tags, 64 levels and 4,096 tags; dynamic expressions, multiple scripts and ambiguous boundaries are rejected. Coverage remains explicitly incomplete. Regression fixtures `f01a995f`, `4677e2ae`; HTML/README updated. Combined branch CI must confirm execution before integration.

## Framework validation and bounded directory enumeration

- CI #637 (47830094907) passed all eleven main jobs including packaging after documentation integration. Framework CI #638 failed a legacy assertion expecting passive template content to be unsupported. Commit `87b4cdb0` updates that local regression to assert the new supported behavior and retains an active-template negative. The original Claude evidence is unchanged. CI #639 (47830877863) passed all ten branch validation jobs; Node 24: 171/171, original Discovery verdicts 61 PASS, 3 PARTIAL, 7 FAIL. Integrated framework revision `87b4cdb0` by fast-forward; main packaging requires verification.
- CB-08/14 follow-up: `0c0589f5` replaces unbounded readdir with incremental opendir (64-entry native buffer), an independent scan-wide accepted-entry budget capped at 50,000, explicit incomplete enumeration evidence and deterministic rejection of incomplete directory listings. Earlier processed evidence is retained. `eb25da75` types, `fef67049` CLI, `bc6e56ed` and `d9a3595b` boundary/gate tests. Documentation: `cec04a4d`, `a9c745cb`, `d9d6d6ee`, `f35695eb`, `2fdcdfcc`. Combined branch CI must confirm execution. One sentinel entry and internal buffering may exceed the accepted-entry count; this is not a total RSS or wall-clock guarantee. Inventory resource limits remain separate.

## CB-12 follow-up — Yarn Classic package evidence

- Main CI #651 (47831306462) passed all eleven jobs including packaging. The directory enumeration branch CI #652 (47831404689) was not complete when this follow-up began; no integration or pass is inferred from an in-progress run.
- Yarn Classic v1 restricted extraction: `f84e0d7b`, `ca939a7a`, `0f781211`. The reader follows the documented Classic selector/version layout, bounds bytes, lines, records and selectors, omits ambiguous/non-semver records, and does not emit registry or integrity metadata. The result is always partial, with separate lockfilePackages evidence; npm resolved locations and graph traces are not changed. No new production dependency. Migration worklist integration: `a91aae3c`, `6ca9bfc1`.
- Tests: `b6c7ca30`, `b9d40bf7` cover synthetic Classic input, duplicate/ambiguous selectors, malformed data, multiple versions, separate npm graph, migration review and fail-closed CLI behavior. Documentation: `74deece1`, `95d35e67`, `fbc8e48a`, `ddc1e7de`, `75d366b3`. CI must verify this branch and its inherited enumeration changes. Real package-manager-generated fixture comparison and complete Yarn dependency graph, modern Yarn, pnpm and Bun remain open.

## CB-12 reference lockfile checks

- Main CI #667 (47832459657) passed all eleven jobs, including packaging, after bounded directory enumeration integration. Yarn branch CI #666 remained pending when the reference follow-up began; the new branch descends from its exact revision.
- Upstream Yarn Classic 1.22.22 repository lockfile pinned to revision 740c38c3a962c30ddb344a919bbfb7065620714b, Git blob f432c813e6ac9973a923528b0411682a006884be. Four expected package-version pairs were inspected directly in the source file. The harness `32208b8e` and CI step `0dd842f4` compare them to the public inventory API and record the input SHA-256, observed pairs and partial coverage. The pinned Git blob verifies object identity, not independent authenticity. No upstream code or dependencies are executed. Local network retrieval was unavailable; CI execution is required before a pass can be recorded.
- The committed PQ npm lockfile exposed a missing catalog indicator: @noble/ciphers. Added it in `b0aee994` and a four-package/trace regression in `ce6c93ee`. Updated documentation `2ed7ea0c`, `31851bb4`, `57a95a13`, `ed9c0cc1`, `def6e94b`. No runtime or full-toolkit dependency added. Security and agent instructions reviewed; no contract change requiring additional edits. Broader package-manager graphs and independently generated new fixtures remain open.

## Validated Yarn reference and restricted pnpm v9 evidence

- CI #666 (47832392924) passed all ten validation jobs: Node 24 177/177, Node 22 175 passed and two skipped, no failures. Integrated at `aa7dba73`. CI #678 (47833472499) passed all ten validation jobs, Node 24 178/178, including the Noble reference regression and the upstream Yarn comparison. Integrated at `a4ecddb5`. All four expected upstream package/version pairs matched; input length 313430 bytes, SHA-256 80653a1a393d3747fc6aefe19d3feafc2a9f8249ba843d25c26273020b721cd9. The digest is now pinned (`de766bdb`). Original Discovery scores remain 61 PASS, 3 PARTIAL, 7 FAIL. Main packaging of the new integrated revision requires its own CI.
- CB-12 follow-up: `4f82853a` adds a restricted pnpm v9 textual package-key reader based on the documented single-document block layout. `780b3934`, `6f6fc2f3`, `3d0db8ce` integrate separate provenance and type contracts. It does not interpret YAML generally, resolve importer/snapshot edges, verify installed packages or accept other lockfile formats. Both Yarn and pnpm evidence remain partial with warnings. No added dependencies. Regressions `33497a6e`, `2caf8001` cover positive/negative extraction, mixed lockfile provenance and Guardian outcomes. Documentation updated in architecture, getting-started, security, research, roadmap and README; agent instructions reviewed unchanged. Branch CI and an independent pnpm lockfile comparison remain required.

## CB-12 pnpm upstream reference and mapping boundaries

- CI #680 (47833805209) passed after integration of the Yarn Classic reference revision. pnpm branch CI #695 (47834347867) was still pending during this follow-up; the reference branch descends from `5e81705e`. No integration or successful pnpm execution is inferred.
- Inspected the pnpm 10.11.0 upstream lockfile at revision 789e7235ce2a7e528abdfe1e42afd643a3714d16, Git blob 7211622b9add7ca45a9963927d8c18e8aa0726cb. It declares lockfileVersion 9.0 and contains 1,695 package mapping records, including five matching catalog name/version pairs. Harness `50be86f1` and CI `aca83059` require exactly those five pairs, partial coverage and no fabricated npm locations or graph; the SHA-256 and byte length are recorded on execution. No upstream package is installed or executed.
- `d42db652` declines children following scalar or inline empty mapping values; `9afb3c54` adds negative fixtures. This is not general YAML validation. Updated research, architecture, security, roadmap and README (`e1fcc38c`, `f2ea0432`, `fbcfb1f4`, `7df27622`, `c2698c65`). Getting-started and agent rules reviewed; their existing descriptions remain applicable. No new dependency. Branch CI, digest pinning after reference execution, and non-npm graph resolution remain open.

## CB-12 Yarn Modern lockfile v8

- CI #695 (47834347867) passed all ten validation jobs, with 182/182 tests on Node 24 and original Discovery verdicts 61 PASS, 3 PARTIAL, 7 FAIL. Integrated pnpm initial revision `5e81705e` without force. CI #706 remained pending when this follow-up began; this branch descends from its exact revision and must pass before further integration.
- `8f08ed6d`, `cd49e8b9` add restricted Yarn Modern lockfile version 8 evidence: npm selectors for the same package, exact version, matching resolution, node language, hard link type. Aliases, workspace, virtual and patch protocols are omitted. Coverage is partial, with no installed paths or dependency graph. `c897b0ba`, `4e18df02` add positive, negative and Guardian regressions. No new dependency or runtime coupling.
- Reference `51cfa899`, CI `cd8a5faa`: Yarn Modern 4.9.2 upstream revision a9edb7777f04ba16f51503ef6775325b353b67cc, Git blob 6f1407ecf2cd139307aa48d626aa3459511ed432. Expected md5 2.3.0 and node-forge 1.3.1 inspected in the source; execution and SHA-256 pinning remain pending. Documentation updated in architecture, getting-started, security, roadmap, research and README. Agent instructions reviewed unchanged. This restricted textual reader is not general YAML validation or proof of package identity or reachability.

## CB-12 Bun text v1 and observed external reference checks

- CI #706 (47835123664) and #723 (47836088258) passed all ten validation jobs. CI #723 ran 186/186 on Node 24, 184 passed and two skipped on Node 22, with zero failures. Original Discovery results remained 61 PASS, 3 PARTIAL, 7 FAIL. Both branches were integrated by fast-forward to `bb5013d9`. pnpm matched five of five expected pairs, 719580 bytes, SHA-256 5a448f5a8f428fa77acdc83d7bd56ef23576a36342283842076b0a5a8b9e2901; Yarn Modern matched two of two, 813890 bytes, SHA-256 38ed16896134c2ae127528285776e10d3c12421988096065bcae677ddc048141. Digests pinned in `49a66ef2`, `c16f80e0`.
- `d33952bb`, `93f6329e` add restricted Bun text lockfile v1 evidence using the existing TypeScript scanner/JSON parser. Bound 8 MiB, 400000 tokens, 64 nesting levels, 20000 records; reject duplicate keys and malformed scalar/structure, accept only matching exact package identity in registry-shaped four-element tuples. Binary and other formats remain unsupported. Integration and types `2985ac20`, `81c03e0b`, `2603a4d1`; tests `e2ca8425`, `6a1b98fe`. No added dependency; Runtime unchanged. CBOM intentionally reports cryptographic algorithms/coverage, not package presence as algorithm use; JSON inventory and migration worklist retain partial evidence. No graph or installation claim.
- Upstream Bun 1.2.22 lockfile at revision 6bafe2602e9a24ad9072664115bc7fd195cf3211, blob be4ab107ae9e4cdd7a4ca6cc6d0c79f6d6c0d3e0. Harness `ad28e255`, CI `9478a2f7` compare three observed source package-version pairs and record digest, length, coverage without running upstream code. Branch execution and digest pin remain pending. Updated architecture, getting-started, security, roadmap, research and README; agent rules reviewed unchanged. A local TypeScript 5.8.3 probe confirmed parseJsonText nodes require explicit source file for getText; corrected before validation. No local full-suite result claimed.

## CB-12 bounded Classic selector traces and Bun validation

- CI #743 (47842125354) passed all ten validation jobs: Node 24 190/190; Node 22 188 passed, two skipped, zero failures. Original Discovery verdicts remain 61 PASS, 3 PARTIAL, 7 FAIL. Integrated `dd67a966` into main without force. Bun upstream comparison passed three of three expected pairs, 36039 bytes, SHA-256 5c23e1735e8d5cd76ae7cc94f1ea0e9b58cefe690eeee3ee9306fa27f6a49030; digest pinned in `891f68b2`.
- `39d18944`, `55f9bfa3`, `a53cbbdc`, `54122138` retain supported Classic selector records and bounded dependency requests; construct partial root-to-record traces through exact selector matches. Grouped selectors share a record, distinct records with equal versions do not merge. Conflicting declarations and overrides are declined. Missing requests count as unresolved; descriptor length, edges and path output are bounded. This is not semver satisfaction, installed paths, workspace or peer resolution, nor proof of runtime usage. `7698fd11`, `0e620a35` expose a separate lockfileGraphs field without changing npm graph semantics. `4b2b6edb` adds synthetic regression fixtures; `13023631` updates the upstream package-only harness to expect no root-reachable traces with an empty manifest. Independent upstream root-to-record validation remains pending.
- Updated architecture, getting-started, security, roadmap, research and README. Agent rules reviewed unchanged. No new dependency, comments or runtime coupling. New branch CI and main packaging checks must confirm the revisions. Non-npm inventory remains explicitly partial and Guardian cannot clear a check solely from this evidence.

## CB-12 Classic graph reference and trace boundary

- CI #761 (47843292678) passed all ten validation jobs: Node 24 193/193, Node 22 191 passed and two skipped, zero failures. Original Discovery verdicts remained 61 PASS, 3 PARTIAL, 7 FAIL. Integrated `8b8c1780` without force; CI #762 (47845169912) passed on the integrated revision.
- `cf79cc94`, `64fe630c` add pinned upstream Classic graph comparisons. Yarn 1.22.22 original manifest (blob 8b749fd3d93add621ce34a0963c23b89c2aa0c4d) contains resolutions; graph must be absent with four package indicators retained. Webpack 4.46.0 revision 444e59f8a427f94f0064cae6765e5a3c4b78596d, manifest blob dd30c9e1a0ff19458da97e8b8b050faacdbf0be6 and lockfile blob 8ebb0a32df266a1a106167ea9b580940bf86b6f6. Independently inspected root requests, lockfile selectors and transitive edges; four expected record paths are fixed in the harness. Actual CryptoBridge comparison and SHA-256 pinning for the new inputs remain pending. No upstream code is executed.
- `78519066` tests the exact 128-step graph path boundary and preservation of partial package evidence on a 129-step path. Updated research, architecture, roadmap and README. Getting-started, security and agent instructions reviewed; existing contracts remain applicable. No new dependency, production API change or Runtime change. Full non-npm graphs, actual installations and runtime reachability remain outside this evidence.

## CB-12 Modern v8 selector traces

- CI #771 (47846005227) passed. Node 24: 194/194, zero failures; original Discovery verdicts 61 PASS, 3 PARTIAL, 7 FAIL. The positive Webpack comparison matched all four expected paths (925 supported records, 1776 edges, 37 unresolved requests, 15 unsupported records); the original Yarn override manifest correctly declined graph construction. Integrated `65ddb004` without force. Input SHA-256 values now pinned in `81fca6cc`.
- `134c94c8` shares the bounded selector traversal without changing Classic behavior. `a7cca14f`, `e2b22b13`, `254f931c`, `77fd5b97` retain Modern v8 registry records and trace exact npm requests from supported root ranges, excluding peer/conditional/ambiguous records. Package evidence remains separate; no installed paths, semver satisfaction or runtime reachability inferred. `d1b16f39`, `ecb33669`, `40aaaa04` add synthetic regression coverage and update the empty-root upstream package comparison. Complete Modern graph resolution, upstream positive graph validation, pnpm/Bun graphs and other format versions remain pending. Documentation updated in architecture, getting-started, security, research, roadmap and README; agent rules reviewed unchanged. No new dependency, comments or Runtime change. Branch CI must verify the new revision before integration.

## CB-12 Modern graph reference controls

- CI #789 (47847129597) passed ten validation jobs: Node 24 197/197, Node 22 195 passed and two skipped, zero failures. Original Discovery verdicts remain 61 PASS, 3 PARTIAL, 7 FAIL. Integrated `e52cbfd0` without force; main packaging requires confirmation.
- `4c0e7788`, `48fafc8f` extend the pinned Berry 4.9.2 reference harness to test its original root manifest (blob 83f8f7e419a7909c466279865a46ed43d461dbe3) and a synthetic control root against the unchanged upstream lockfile. The original root contains resolutions overrides, so traces must be omitted and package evidence retained. In the control root selfsigned ^2.1.1, independently inspected lockfile declarations imply selfsigned@npm:^2.1.1 -> node-forge@npm:^1, version 1.3.1. md5 2.3.0 must be outside the observed control graph. No installation or upstream execution. The control is not an unmodified upstream project root; positive reachability for an actual upstream project manifest remains pending. CI execution and manifest SHA-256 pinning remain pending. Updated research, roadmap and README; architecture, getting-started, security and agent instructions reviewed with no contract changes. No production changes or added dependencies.

## CB-12 pnpm v9 snapshot traces

- CI #797 (47848423292) passed ten jobs, Node 24 197/197, original Discovery verdicts 61 PASS, 3 PARTIAL, 7 FAIL. The Berry controlled graph matched both traces (1665 supported records, 2923 edges, 115 unresolved requests and 456 unsupported records); the original override manifest was declined. Integrated `84bb5167` without force. Manifest SHA-256 pinned in `fc76ae1b`.
- `9a31a51f`, `9189fedc`, `983d1209`, `03943990`, `8973136c`, `5b62837d` add a restricted pnpm v9 graph reader: literal root manifest/importer specifier match, matching plain package and snapshot keys, exact dependency versions, shared bounded traversal and separate provenance. Peer-context, non-registry, conditional and ambiguous records are not traced. Overrides, patches, extension and pnpmfile checksum metadata decline the graph; package evidence remains partial. No installation paths, verified semver satisfaction or runtime reachability inferred. `5b6f2431`, `23de29bc` add synthetic tests. Upstream pnpm package reference explicitly requires graph rejection because the original lockfile contains override and patch metadata; positive real-project graph validation remains pending. Updated architecture, getting-started, security, research, roadmap and README. Agent instructions reviewed unchanged. No new dependency, comments or Runtime change; branch CI required before integration.

## Explicit Phase 1 acceptance and transition control

- The maintainer explicitly required development to remain in Phase 1 until he specifically authorizes Phase 2. Completion, a successful CI, release approval, publication or generic continuation instructions do not authorize the next phase. Recorded in the agent instructions, roadmap, documentation home and README; a documentation regression checks consistency of the rule. The acceptance gate requires individual dispositions for all 16 original findings, relevant reproducible evidence, completion of the documented JavaScript scope and explicit reporting of residual risks. This is a governance rule and documentation consistency check, not an automatic security audit or a technical prohibition on all possible code changes.
- CI #816 was pending when the gate branch was prepared. This branch descends from `2a76d2f3`; no integration or success is inferred. No Phase 2 or npm publication action taken. Further pnpm review identified two conservative tracing gaps: a matching non-range importer specifier could create a root edge, and simply quoted peer metadata could bypass exclusion. Restricted roots to supported numeric-range syntax and inspect metadata field names after scalar normalization (`996c02cd`); regression `26002cbf` covers unsupported protocols and quoted peer declarations. Architecture, security and research updated. These changes await CI validation.

## Publication approval and preview integrity

- CI #816 (47849520479) passed ten jobs, Node 24 200/200 and Node 22 198 passed, two skipped. The pnpm upstream override case correctly declined graph construction. Integrated `2a76d2f3`. CI #829 (47850590058) passed ten jobs and Node 24 202/202, including pnpm unsupported protocol and quoted peer metadata regressions and the Phase 2 documentation test. Integrated `f3d31f89` without force. Original Discovery verdicts remain 61 PASS, 3 PARTIAL, 7 FAIL. Main preview packaging after these integrations requires confirmation.
- Maintainer explicitly required a prior request and affirmative release-specific approval before every npm publication. `d0223e8e`, `91749a5a`, `c646a167`, `36526616` document the separate authorization and proposed evidence package. `89879654` checks private:true and absence of publishConfig in both packed preview manifests; `08328c80`, `cc927369` add documentation, workflow-pattern and generated runtime manifest regressions. The static workflow check is limited to known publish command and credential/permission patterns, not a comprehensive prevention mechanism or account permission audit. No registry access, credential changes, publication, new dependency or Phase 2 implementation. The archive check is main-only and requires a successful preview job after integration. Further pnpm positive upstream graph validation and Bun graph implementation remain pending. Updated research, roadmap, runtime and README; other technical contracts unchanged.

## CB-12 Bun flat exact-version traces

- Main CI #839 (47851696377) passed all eleven jobs, including packaging, after the pnpm and Phase 2 authorization integration. The publication safeguards branch CI #842 (47851962994) was pending when this work began; the new branch descends from `9d0e80f6`.
- `69460ed8`, `47112d5b`, `5ba28840`, `936a2daf` retain Bun JSONC records and trace flat, unambiguous stable exact-version tuples only, requiring matching root manifest and single root workspace declarations. No range satisfaction, installed paths or nested placement inferred. Nested names, malformed tuples, peer/conditional metadata, overrides and unsupported root configuration prevent associated traces. Shared bounded traversal preserves partial coverage. `4c0eb91d` adds four synthetic graph regressions; `4677f9dd` requires graph rejection for the original upstream Bun lockfile containing overrides and multiple workspaces. Positive external graph validation remains pending. No added dependency or Runtime change. Updated architecture, getting-started, security, research, roadmap and README; agent rules reviewed unchanged. Branch CI is required before integration. No release or Phase 2 action taken.

## CB-12 positive upstream pnpm reference

- CI #856 (47852732681) passed all ten validation jobs: Node 24 207/207, Node 22 205 passed and two skipped, zero failures. Original Discovery verdicts remain 61 PASS, 3 PARTIAL, 7 FAIL. The joint revision `9f6b25dc` includes the publication authorization regressions and Bun traces and was integrated by fast-forward. CI #842 was still in progress when integration was performed; the later descendant CI #856 covered the same changes. Main-only archive verification still requires its own CI result.
- `cef7837a`, `1134c2b2` add positive pnpm graph reference checks with original Unstorage 1.16.0 manifest and lockfile at 94e0e10fad266fe373e996df5385a26e0662d5cf, Git blobs 288a81454a21663d57f180bd17a51558beac1679 and 314d9969f4863d3b746f90ab463f12fdf9641643. Seven expected package pairs and one selected root-to-record path (@upstash/redis 1.34.8 -> crypto-js 4.2.0) inspected directly. jsonwebtoken and node-forge must retain package indicators but be excluded from graph traces due to engines metadata. CI comparison and SHA-256 pinning remain pending. No upstream execution, production code change, new dependency, release or Phase 2 work. Research, roadmap, README and CB-12 summary updated; architecture, security, quick start and agent rules remain applicable. Positive external Bun graph reference and broader resolution remain open.

## CB-02 / CB-11 literal RSA generation parameters

- CI #864 (47853561558) passed all ten validation jobs and Node 24 207/207. The Unstorage positive reference matched seven package pairs and the selected trace (351 supported records, 244 edges, 104 unresolved requests, 719 unsupported records). Integrated `f78da175` by fast-forward. Input SHA-256 values pinned in `8c00dfd9`. Original Discovery verdicts remained 61 PASS, 3 PARTIAL, 7 FAIL.
- `a2518a08`, `19927785`, `78b32980` retain bounded literal RSA modulusLength for selected direct Node and Web Crypto key-generation calls using plain inline options, and expose the configured length as a distinct CBOM grouping and custom component property. No actual key identity, validity, strength, parameter defaults, dynamic options or wrapper inference is claimed. `6033b41b` adds positive, adversarial and JSON/XML grouping regressions. Expanded the external schema fixture with two RSA generation configurations. Architecture, security, research, roadmap and README updated; quick start and agent rules reviewed unchanged. Branch CI and main packaging must pass before acceptance. Bun positive upstream graph validation remains open; prioritized CB-02/11 over further graph expansion. No runtime modification, new dependency, npm publication or Phase 2 work.

## CB-03 local JOSE signing builders

- CI #878 (47854922508) passed ten validation jobs, including the expanded CBOM schema fixture and all three RSA parameter regressions. Node 24 210/210; Node 22 208 passed and two skipped, zero failures. Original Discovery verdicts remain 61 PASS, 3 PARTIAL, 7 FAIL. Integrated `7065cb69` by fast-forward; main packaging requires confirmation.
- `a5b7ad91`, `be9214d1` recognize a bounded single-use unexported const JOSE signing builder within a direct statement of its declaration block in a module. Earlier headers require an unambiguous inline record with literal alg; dynamic or ambiguous earlier headers retain unresolved operation evidence. Additional references, aliases, mutations, captures, repeated header setters and unsupported chains are declined. Combined traversal limited to eight steps. `e2aa15a4` adds three positive and adversarial regression tests. This is not general mutable builder state tracking or token validation. Updated architecture, security, research, roadmap and README. No added dependencies or Runtime changes. Branch CI required before integration. Positive upstream Bun graph validation remains open; no publication or Phase 2 work.

## CB-07 escaped literal lexical evidence

- CI #889 (47856045158) passed ten validation jobs: Node 24 213/213; Node 22 211 passed and two skipped, no failures. Integrated `3846f108` by fast-forward. Original Discovery verdicts remain 61 PASS, 3 PARTIAL, 7 FAIL; main-only packaging requires confirmation.
- Original residual OK-20 expects both semantic and lexical MD5 evidence from a Unicode-escaped string. `77f992cd`, `322911c4`, `a30c5df0` add bounded supplemental exact-literal evidence from the existing AST, with cooked string text, no source execution, no comment decoding, no tagged-template or JSX attribute recovery, no parse-error recovery, and no repeated family match when raw evidence exists in the literal. Per-file and scan-wide raw and supplemental evidence share ceilings. `27bdf486` adds three regression tests. Original probes unchanged. Other residuals include distinct DES/3DES expectations (FN-06/FN-36), intentional contextual lexical evidence (FP-01/02/04/05), dead-code static evidence (FP-03), unsupported extensionless ESM resolution (OK-24), and invalid-source lexical-only coverage (OK-28). Do not treat design differences as passed original probes. Architecture, security, research, roadmap and README updated. No new dependency, Runtime change, npm publication or Phase 2 work. New CI required before integration.

## CB-07 literal unreachable expression arms

- CI #901 (47857372256) passed ten validation jobs: Node 24 216/216, Node 22 214 passed and two skipped, zero failures. Original OK-20 now PASS; overall 62 PASS, 2 PARTIAL, 7 FAIL. Integrated `160cfe67` by fast-forward; main-only packaging requires confirmation.
- `e09fa327` filters only syntactically unselected literal true/false if arms containing a single expression statement or a block of at most 128 expression statements; up to eight enclosing parentheses are supported. Full AST binding analysis and lexical evidence are retained. Unknown conditions, declarations, loops and complex flow remain conservative. `0cebf77b` adds three regression tests targeting original FP-03, including a public scanner fixture. Original probes unchanged. Branch CI required before integration; no revised verdict count claimed. Architecture, security, research, roadmap and README updated; agent instructions reviewed unchanged. No added dependency, Runtime change, publication or Phase 2 work.

## CB-04 / CB-07 lexical evidence correlation

- CI #911 (47862745212) passed all ten validation jobs, Node 24 219/219, Node 22 217 passed and two skipped, no failures. Original FP-03 now PASS; overall 63 PASS, 2 PARTIAL, 6 FAIL. Integrated `6a73bd0c` by fast-forward. Main packaging requires confirmation.
- `b1ca38cc`, `e054dd08`, `1146d97b` share file/line/definite static-family correlation between Guardian and migration worklists. The prior migration family-wide suppression could hide independent lexical indicators. Comments and declaration-file indicators remain unmatched even on a correlated line; missing locations, uncertain candidates and non-static evidence do not establish a match. No policy relaxation or removal of raw evidence. Line-level correlation is still a heuristic, not token-level attribution. `d1836bc8` updates an existing synthetic migration fixture with a valid static-call confidence and source position rather than assuming a missing location is correlated. `c6b2be4e` adds three regressions including the public check and plan commands. Original review probes unchanged; FP-01/02/04/05 no-lexical expectations remain residual design differences requiring disposition. Architecture, security, research, roadmap and README updated. No new dependency, Runtime change, release or Phase 2 work. Branch CI required before integration.

## CB-04 / CB-07 CLI integration regression

- CI #924 (47873444319) failed six validation jobs, including Node 22/24 and Windows/macOS filesystem-platform jobs. Node 24 reported 203 passed, 19 failed, 222 total. The CLI integration placed an import before the shebang, preventing the executable from parsing. The defective revision `4340bd02` was not integrated. `2accb59b` restores the shebang to the first line. `90d46055` adds a preliminary `node --check` step and `f4cc55d6` tests both first-line placement and syntax. No test expectations relaxed. Research and roadmap updated. Corrected revision requires full CI before integration. Extensionless resolution deferred until the gate is stable. No publication or Phase 2 work.

## CB-04 / CB-07 integrated correlation diagnostic

- CI #930 (47875679042) passed eight of ten validation jobs, including all four Windows/macOS jobs; Node 24 reported 222 passed and one failed out of 223. The interpreter directive regression passed. The integrated test reported an assertion of 3 versus 2. This was initially misinterpreted as an unmatched-indicator count; the subsequent CI #934 investigation established that it was the CLI exit code (see correction below). An isolated local reproduction of the lexical classification using TypeScript 5.8.3 classified the two a.mjs MD5 occurrences as string and comment respectively; it was not a full checkout test. `b617e4db`, `de95a712` add explicit synthetic fixture assertions of scanner and CLI operation locations, lexical contexts and correlation results, with projected diagnostic output on mismatch. The original expectation of two unmatched indicators is unchanged. No policy or production-code changes in this diagnostic batch. Do not integrate until full CI passes; extensionless resolution remains deferred. No npm publication or Phase 2 work.

## CB-04 / CB-07 explicit-policy fixture correction

- CI #934 (47895199091) passed eight validation jobs, including all four platform jobs; Node 24 passed 222 of 223 tests. The direct scanner operations, lexical positions and contexts, and direct correlation assertions in the integrated fixture all passed before line 73 failed. That line checks the subprocess exit code, not the lexical count. The fixture omitted the mandatory --policy argument to check, which correctly returned 3. The earlier count-discrepancy interpretation was incorrect; no evidence of three unmatched indicators was produced by the CLI.
- `9405f9d3` supplies an identical explicit policy (empty family overrides) to check and plan, retains the expected exit code 2 and two unmatched indicators, verifies no blocked operations and compares policy identity. No change to production CLI, base policy or original Claude probes. Research and roadmap corrected; architecture, README and agent instructions reviewed without further contract changes. Full CI required before integration; the main branch remains at `6a73bd0c`. No publication or Phase 2 work.

## CB-04 / CB-06 / CB-07 combined integration

- CI #948 (47941717722) passed all ten validation jobs and Node 24 221/221, including the original OK-24 native ESM comparison and the TypeScript named re-export substitution tests. Integrated `0f9ff6e5` by fast-forward. Native Node rejected the extensionless synthetic import and accepted its explicit-extension variant; the scanner left the former unresolved. Original OK-24 remains unchanged and its mismatch requires maintainer disposition. The two original implementation commits are `9e47805b` and `d1fb80cf`; native comparison `7f42207f`. Bundler-specific resolution remains pending.
- CI #938 (47940991471) passed all ten validation jobs and Node 24 223/223; the integrated Guardian and migration regression passed with an explicit policy. Both runs preserved original Discovery verdicts of 63 PASS, 2 PARTIAL, 6 FAIL. The two branches diverged from `6a73bd0c`. The integration branch carries the exact non-overlapping code, workflow and test files from `725d1c1b` onto `0f9ff6e5`, with reconciled architecture, research, roadmap, README and review records. Original branches remain intact; the combined revision is not a two-parent merge commit. Fresh combined CI is required before fast-forward integration. Main-only packaging for the TypeScript revision must also be checked. No publication, Phase 2 work, new dependencies or Runtime modification.

## Validation update

CI #366 (47730487406) completed the Node 22/24, CBOM schema and PQ reference jobs successfully. Packaging was skipped because the branch is not main. The subsequent license changes require their own validation. No finding is considered independently revalidated yet.

## License decision

On 2026-12-06 the maintainer explicitly authorized Apache-2.0, including commercial use. LICENSE and NOTICE preserve the standard legal text and project attribution. The first npm publication is planned at the end of Phase 1 after acceptance and explicit authorization; the manifests remain private. Phase 2 begins with Python. Licensing and publication are separate decisions. Third-party provenance review and final archive validation remain necessary.


## CB-02 generated-key integration

CI #972 (47943246363) passed all ten validation jobs for `5bbaf2c`. Packaging was skipped. The scanner and test blobs are carried unchanged onto `239c9ea`; documentation preserves the combined revision's existing text. Fresh combined CI and main packaging are required. No new probe verdicts, release or Phase 2 work are claimed.



## CB-02 single-use key aliases

CI #974 passed ten validation jobs and `87ad49f` was integrated without force. Main packaging remains to be checked. The next revision supports one local single-use const alias of a generated key member, using the existing scope and reference checks. Positive and adversarial tests cover role mismatch, escape, export, capture and alias chains. New CI is required; no revised original probe score is claimed.



## CB-02 single-member key destructuring

CI #975 and #976 were in progress when this descendant was prepared. The scanner now recognizes one non-exported const object binding directly initialized by a supported literal synchronous key generation call. The bound identifier must have one use in the same lexical block. Defaults, rest, computed names, multiple members, captures and escapes remain unresolved. Added positive and negative regressions. Combined CI is required before integration; no new probe verdicts or publication claimed.



## CB-02 / CB-11 ML-DSA operation attribution

CI #975 passed eleven jobs including preview packaging; #976 and #977 each passed ten validation jobs. Integrated `9875a4e` without force. The new revision extends bounded null-digest sign/verify attribution to ML-DSA-44, 65 and 87, retaining parameter sets and existing ownership restrictions. Positive and negative regressions cover inline, alias and destructured keys, wrong roles and cross-family calls. This is static evidence, not native operation validation. Fresh CI and packaging for the integrated revision remain required.



## CB-02 paired key destructuring

CI #978 and #979 were still running when this descendant was prepared. The bounded object binding recognizer accepts both distinct key roles in one declaration, with each attributed identifier independently subject to the existing single-use and scope checks. Defaults, rest, duplicate roles and unknown properties remain excluded. Added signature and KEM regressions. Combined CI remains required.



## CB-02 local pair destructuring

CI #978 passed eleven jobs including packaging; #979 passed ten validation jobs. Integrated `5ddf0b7` without force. CI #980 was running. The next revision recognizes destructuring from a single-use local constant generated pair, retaining existing scope and reference restrictions. Mutable, escaped and chained pairs remain unresolved. Added positive and negative regressions; combined validation remains required.



## CB-02 bounded public key derivation

CI #980 and #982 passed ten jobs each; #981 passed eleven including packaging. Integrated `297f5dc` without force. The new revision follows one recognized Node createPublicKey call from a bounded generated private key, including a single-use result alias. Unknown imports, nested conversions and incompatible roles remain unresolved. Added positive and adversarial regressions; fresh CI required.



## CB-02 / CB-11 signature key options

CI #983 passed eleven jobs including packaging; #984 passed ten validation jobs. Integrated `0ec4bff` without force. The next revision recognizes an explicit single-property key options object in null-digest signature calls, directly or through a bounded local constant. Other properties, spreads, getters, computed names and escaped options remain unresolved. Added positive and adversarial regressions. Fresh CI required.



## CB-02 shorthand signature options

CI #985 passed eleven jobs including packaging; #986 passed ten validation jobs. Integrated `65d4edc` without force. The next revision resolves shorthand key properties using the TypeScript checker value symbol, retaining single-use and scope checks for aliases and destructured keys. Added positive and negative regressions; fresh CI required.



## CB-02 transparent parenthesized key arguments

CI #987 passed eleven jobs including packaging; #988 passed ten validation jobs. Integrated `e54412e` without force. The next revision unwraps up to eight parenthesized key argument expressions without relaxing ownership or role checks. Added positive and negative regressions, including the depth boundary. Fresh CI required.



## CB-02 TypeScript erased key wrappers

CI #989 passed eleven jobs including packaging; #990 passed ten validation jobs. Integrated `31131f8` without force. The next revision extends the existing eight-wrapper limit to TypeScript assertions, non-null expressions and satisfies expressions. Annotations do not supply algorithm evidence. Added positive and negative TypeScript regressions; fresh CI required.



## CB-02 / CB-11 wrapped signature options

CI #991 passed eleven jobs including packaging; #992 passed ten validation jobs. Integrated `22599f2` without force. The next revision shares bounded expression normalization with signature options, including single-use local option initializers. Existing property, ownership and role restrictions remain. Added positive and negative regressions; fresh CI required.



## CB-02 / CB-11 conditional key evidence

CI #993 passed eleven jobs including packaging; #994 passed ten validation jobs. Integrated `ed144fa` without force. The next revision recognizes one conditional expression, directly or through a bounded local constant, only when both alternatives resolve to the same exact generated-key type and required role. Different parameter sets, unknown alternatives, nested conditionals and derivation composition remain unresolved. Added positive and negative regressions; fresh CI required.



## CB-02 / CB-11 nested conditional key evidence

CI #995 and #996 were still running when this revision was prepared; main remains at the preceding validated revision. This extension supersedes the single-conditional restriction with a maximum of three conditional levels and eight terminal alternatives per key attribution. Every alternative must establish the same exact generated type and role. Unknown leaves, parameter disagreement, deeper trees and composition with derivation remain unresolved. Added boundary and adversarial regressions. Both revisions require successful CI before integration.



## CB-02 / CB-11 exhaustive local if/else assignments

CI #997 passed ten validation jobs; integrated `6d20f12` without force. CI #998 was running at preparation. This revision attributes a local uninitialized let binding only when an adjacent exhaustive if/else assigns it exactly once in each alternative and the immediately following statement consumes its sole remaining reference. Both assignments must resolve the same exact type and role. Additional statements, references, incomplete branches, nested assignment flow and derivation remain unresolved. Added positive and negative regressions; fresh CI required.



## CB-02 / CB-11 nested exhaustive statement branches

CI #998 was partially cancelled (eight successful, three cancelled jobs); #999 passed all eleven jobs including packaging and #1000 passed ten validation jobs. Integrated `283278b` without force. This extension follows exhaustive nested if/else and else-if statements to a maximum of three conditional levels and eight assignment leaves. Every leaf must assign the same binding exactly once and resolve the same exact key type and role. Reference counts are checked against the actual number of leaves. Missing branches, extra statements, references, divergent types and deeper trees remain unresolved. Fresh CI required.



## CB-02 / CB-11 conditional public key composition

CI #1001 passed eleven jobs including packaging; #1002 passed ten validation jobs. Integrated `0c5c6d8` without force. The next revision combines direct and derived public-key evidence in conditional expressions and exhaustive local statement branches. A leaf can contain one recognized public-key derivation, with no conditional analysis inside its input. The conditional depth and exact-type consensus requirements remain. Wrapped local derivation initializers are also recognized. Added positive and adversarial regressions; fresh CI required.



## CB-02 / CB-11 parameter-set continuity across report consumers

CI #1003 passed eleven jobs including packaging; #1004 passed ten validation jobs. Integrated `b8adb59` without force. Review found that migration worklists grouped different ML-KEM and ML-DSA parameter sets together even when discovery and CBOM distinguished them. This revision retains allowlisted static parameter-set evidence in worklist items and separates groups by that evidence, without exporting arbitrary parameter values. Added cross-module regressions for policy evaluation, CBOM JSON/XML and migration, including unknown keys and invalid parameter values. Fresh CI required.



## CB-11 parameter identity across report comparison and migration

CI #1005 passed eleven jobs including packaging; #1006 passed ten validation jobs. Integrated `831f84b` without force. Review found that report comparisons ignored parameter-only changes and migration retained only PQ sets. This revision shares a bounded static parameter projection across CBOM, migration and report comparison, retaining recognized AES sizes, ML-KEM and ML-DSA sets, and explicit RSA generation lengths. Invalid and non-static values remain omitted. Report comparison declarations include optional parameters; lexical comparisons and location-insensitive counting remain unchanged. Added integration and negative regressions; fresh CI required.



## CB-11 allowlist role continuity

CI #1007 passed eleven jobs including packaging; #1008 passed ten validation jobs. Integrated `22288e3` without force. Migration and report comparison previously omitted the algorithm allowlist role that CBOM already distinguishes. This revision retains the recognized static role, separates counts and worklist groups, and adds contextual migration guidance without claiming actual algorithm use. Updated comparison declarations and added positive and negative cross-consumer regressions. Fresh CI required.



## CB-07 / CB-11 lexical comparison context and coverage

CI #1009 passed eleven jobs including packaging; #1010 passed ten validation jobs. Integrated `09068af` without force. Report comparison now separates recognized lexical contexts and file roles, warns when scanner versions differ, and includes lexical skips, unsupported sources and non-infrastructure exclusions in coverage warnings. Unknown metadata is omitted rather than exported. Line moves remain ignored. Added positive and adversarial regressions; fresh CI required.



## CB-07 / CB-11 comparison configuration scope regression

CI #1011 passed eleven jobs including packaging. CI #1012 failed six jobs; the CLI integration test expected exit zero for identical reports but received two after configuration files were treated as incomplete source coverage. The failed revision was not integrated. This follow-up separates configuration-only semantic limitations into scopeWarnings, retaining warnings and exit two for unsupported source formats, lexical/semantic failures and other existing comparability limitations. Added regression coverage for configuration-only and mixed scope reports, and the real CLI exit codes. Fresh CI required for the combined revisions.



## CB-07 / CB-11 shared coverage classification

The configuration advisory correction (CI #1013) was still running when this revision was prepared. Shared coverage classification now separates read/analysis failures from excluded or unsupported scope and configuration-only limitations across Guardian, CBOM, Migration and report comparison. Migration keeps its conservative incomplete flag and adds analysisIncomplete and scopeLimited. The existing Guardian missing-root-manifest exception and explicit exclusion semantics remain. CBOM now accounts for lexical skips. Added cross-consumer regressions. Integration requires successful CI for the combined revisions.



## CB-02 local key factory returns

The shared-coverage revision and its preceding main packaging run were still pending at preparation. This extension starts key-return provenance across a bounded local function boundary: a single-use const synchronous arrow factory, no parameters or arguments, and a direct expression or sole return statement. The returned key must independently satisfy generated-key role and exact-type evidence. Recursive factories, nested calls, effects, shared references and unknown returns remain unresolved. Added twelve positive and fourteen adversarial scenarios. Combined revisions require successful CI before integration.



## CB-02 bounded literal factory parameters

CI #1016 passed ten validation jobs and `999a28a` was integrated without force; #1017 was still running at preparation. Local synchronous single-use arrow key factories now accept one literal algorithm argument when the corresponding simple parameter has precisely one reference and that reference is the recognized key generation argument. Dynamic, default, rest, destructured, repeated, mutated or composed parameters remain unresolved. Added twelve positive and fourteen adversarial scenarios. Fresh CI required.



## CB-02 direct imported key factory provenance

CI #1018 passed eleven jobs including packaging; #1019 passed ten validation jobs. Integrated `579573c` without force. Direct named relative imports now support bounded synchronous const arrow key factories in scanned modules, using the existing resolver and target-file symbol checker. A single local reference is required; zero or one literal algorithm argument is supported. Resolved evidence carries the contributing source path. Unsupported reexports, mutable exports, dynamic arguments, missing modules and unknown returns remain unresolved. Fresh CI required.



## CB-02 named key factory reexports

CI #1020 passed eleven jobs including packaging; #1021 passed ten validation jobs. Integrated `73e054b` without force. The bounded key factory resolver now follows explicit named relative reexports, including renamed bindings and TypeScript extension mapping. The existing limit of eight module entries and cycle detection remain in force. Only the key factory consumer opts into non-literal arrow reexports; other resolver consumers retain their preceding behavior. The complete contributing module path set is retained in valueSources. Star exports, ambiguous edges, missing modules and excessive depth remain unresolved. Added positive, boundary and adversarial regressions. Fresh CI required.



## CB-02 directly exported generated keys

CI #1022 passed eleven jobs including packaging. CI #1023 was still running at preparation. Direct named imports of exported const generated-key members now retain exact supported type and source provenance when the origin has no additional local key references, the consumer has a single imported reference, and generation uses a checked named node:crypto binding. Mutable exports, exported pair objects, namespace generators, additional references, unknown origins and key reexports remain unresolved. This is static origin evidence, not proof of runtime key integrity or whole-project reference isolation. Added twelve positive and fourteen adversarial scenarios. Combined revisions require successful CI before integration.



## CB-02 named generated-key reexports

CI #1024 passed ten validation jobs and `d20bc8a` was integrated without force. CI #1025 was still running at preparation. The key resolver now follows explicit named relative reexports of generated-key members, including renamed bindings and TypeScript extension mapping. The resolver uses distinct opt-in modes for literal, factory and key reexports; other consumers keep their previous behavior. Origin and consumer reference checks remain, and intermediary modules with unbounded reference analysis are rejected. Provenance includes the contributing module paths, within the existing eight-entry and cycle limits. Added nine positive and twelve adversarial scenarios. Fresh CI required.



## CB-02 native key import declarations

CI #1026 passed eleven jobs including packaging; #1027 passed ten validation jobs. Integrated `905b183` without force. Native createPublicKey, createPrivateKey and createSecretKey calls now appear as key-import evidence, including unresolved calls. Explicit JWK metadata for supported RSA, EC and OKP types and selected raw-format type declarations are recognized without decoding or exporting key components. Raw format combinations follow Node.js 24 documentation (https://nodejs.org/download/release/v24.22.1/docs/api/crypto.html); recognition does not establish runtime version support or successful import. Opaque PEM/DER, dynamic options, invalid combinations and ambiguous declarations remain unknown. Added positive, negative and output privacy regressions. Fresh CI required.



## CB-02 bounded imported-key consumer attribution

CI #1028 passed eleven jobs including packaging; #1029 passed ten validation jobs. Integrated `01ae3b2` without force. Supported declared native import metadata now propagates to null-digest sign/verify and encapsulate/decapsulate through direct constructors or single-use local aliases. Constructor binding and key roles must match; opaque formats, mutable aliases, extra references and conditional imported-key composition remain unresolved. Migration adds purpose-specific KEM guidance. This is declared static evidence, not validation of key bytes or successful execution. Added 24 positive and 17 adversarial scenarios plus a cross-consumer privacy regression. Fresh CI required.



## CB-02 conditional imported and generated key composition

CI #1030 passed eleven jobs including packaging; #1031 passed ten validation jobs. Integrated `388fa79` without force. Signature and KEM key attribution now evaluates declared native key constructors at the existing bounded conditional leaves, alongside generated and intermodule key evidence. Every path must agree on exact type and role; conflicting or unknown leaves remain unresolved without source provenance. Depth and reference limits remain unchanged; factory returns and derivation inputs do not gain declared import resolution. Added positive, boundary, adversarial, module-provenance and cross-consumer regressions. Fresh CI required.



## CB-02 bounded literal public SPKI metadata

CI #1032 passed eleven jobs including packaging; #1033 passed ten validation jobs. Integrated `92f9f40` without force. Literal public SPKI PEM and explicit DER Buffer.from hex/base64 imports now use Node's native public-key parser, with canonical DER round-trip checks. The initial supported metadata set is RSA, Ed25519, X25519 and the three catalogued NIST EC curves. Only public SPKI is considered: no private-key parser, external reads, source execution or material in evidence. At most 8 KiB decoded and 64 literal parse attempts per cached source context; larger, malformed, opaque and unsupported cases remain unknown. Added positive, adversarial and budget regressions. Fresh CI required.



## CB-02 native post-quantum public SPKI evidence

CI #1034 passed eleven jobs including packaging; #1035 passed ten validation jobs. Integrated `3a7f48d` without force. The public SPKI classifier now recognizes all six supported ML-KEM and ML-DSA key types when returned by the native parser after canonical DER round-trip validation. Existing size and attempt budgets remain. Positive native PQ generation is mandatory on the Node 24 test lane and explicitly skipped on older runtimes; unsupported provider inputs remain unresolved. Added 24 constructor/consumer combinations, six malformed trailing-byte cases, a conflicting declaration regression and JSON/XML CBOM and migration checks. Fresh CI required.



## CB-02 / CB-08 public SPKI resource regression

CI #1036 passed eleven jobs including packaging; #1037 passed ten validation jobs. Integrated `aad0cf9` without force. Added three reproducible full-scanner workloads to the existing discovery-resources script: opaque, valid literal and malformed literal public-key imports. Each uses 24 source files with 72 operations per file, checking operation completeness, the 64-attempt context budget, expected unresolved evidence and report size. The existing isolated child-process measurement records elapsed time, peak RSS and report size. No new latency threshold or performance result is claimed before measurement. Private key parsing remains deferred pending separate threat-model review. Fresh CI required.



## CB-08 scan-wide public SPKI budget

CI #1038 passed eleven jobs including packaging; #1039 passed ten validation jobs. Integrated `a1fedc7` without force. On the Node v24.22.3 Linux x64 lane, 1,728 operations in each of the opaque, literal and malformed SPKI workloads took 99.92, 156.16 and 107.68 ms respectively, with peak RSS of 137308, 135204 and 136424 KiB. Valid literals resolved 1,536 operations; the other workloads resolved none. These are single CI observations, not isolated parser timing or dedicated-host benchmarks. Added a scan-wide budget of 4,096 literal parsing attempts, independent of the existing 64-entry context limit and cache eviction. Resolver statistics expose attempts and both limit-hit counts; denied operations remain inventoried as unknown, not silently discarded. Added a cross-context exhaustion regression and benchmark assertions. Private key content parsing remains deferred. Fresh CI required.



## CB-08 bounded scan-local SPKI memoization

CI #1040 passed eleven jobs including packaging; #1041 passed ten validation jobs. Integrated `a241690` without force. The new scan-local memo avoids repeated SPKI classification for identical encoded literals, including unknown results. It uses a SHA-256 digest over the encoding and exact UTF-16 code units, retains only the digest and classified type, and caps entries at 256 with FIFO eviction. The 64-context and 4,096-scan admission limits remain unchanged and apply before memo lookup; no cross-scan reuse or material in statistics. Added parser invocation and memo hit counters, regression tests for eviction, encoding separation and unknown results, and workload assertions. The identical 1,536 admitted literals in each benchmark are expected to require one classifier invocation rather than 1,536. Actual elapsed-time and RSS improvements remain unmeasured until CI runs. Fresh CI required.



## CB-08 / CB-11 SPKI budget coverage propagation

CI #1042 passed eleven jobs including packaging; #1043 passed ten validation jobs. Integrated `0ab3354` without force. CI #1043 confirmed one classifier invocation and 1,535 memo hits for each repeated-literal workload. Valid literals took 143.53 ms and malformed literals 141.39 ms; CI #1041 recorded 266.49 and 190.30 ms respectively. Different shared runners preclude attributing the entire timing difference to memoization. Exhausted SPKI attribution budgets now make shared coverage incomplete, including in investigative Guardian mode. CBOM exports a fixed analysis-limit property and diff emits a specific warning. Existing absent or zero counters remain compatible; invalid present counters are treated conservatively. Operation counts and scan truncation semantics remain unchanged. Added cross-consumer and CLI regressions. Fresh CI required.



## CB-08 / CB-11 SPKI coverage test correction

CI #1044 passed eleven jobs, including packaging. CI #1045 passed eight validation jobs and failed the Node 22 and Node 24 test lanes. The observed assertion expected investigative mode while invoking the default strict mode. Corrected the test to exercise both modes explicitly, plus scan and plan, and added a non-exhausted boundary control at 64 admissions. No production policy behavior was changed by the correction. The combined coverage changes remain outside main until fresh CI succeeds.



## Original Discovery evidence disposition gate

CI #1046 passed ten validation jobs after correcting the Guardian mode fixture, and `24bbe08` was integrated without force. Original Discovery results in CI #1046 remain 63 PASS, 2 PARTIAL, 6 FAIL. The eight residuals are FN-06/FN-36 (distinct DES and 3DES), FP-01/02/04/05 (retained contextual lexical and test evidence), OK-24 (native ESM extensionless import), and OK-28 (malformed source). The revalidation harness now checks exact original probe identities and the expected residual verdicts, operation summaries and lexical families, with parse-error evidence required for OK-28. Unexpected changes fail CI for review rather than silently modifying the baseline. The separately exported disposition artifact preserves historical verdicts and explicitly marks owner acceptance pending. This is not closure of all sixteen findings or certification. Fresh CI required.


## Consolidated remediation snapshot

CI #1047 (47968661383) passed eleven jobs, including archive and installed strict type checks. CI #1048 (47968819770) passed ten jobs, including 298/298 Node 24 tests and the new original evidence gate; all eight expected residual observations matched and historical scores remain 63 PASS, 2 PARTIAL, 6 FAIL. Integrated `9873741` without force. The register above reconciles all sixteen findings to the observed evidence; four have validated bounded remediation, twelve remain partial, and formal owner closure has not been recorded. This classification is not a percentage of overall phase completion. No production code or dependency changes in this snapshot. Fresh CI required for the documentation revision.


## CB-03 bounded verification configuration and flattened JWS

CI #1049 passed eleven jobs including packaging; #1050 passed ten validation jobs. Integrated `9cb4467` without force. JWT and JOSE verification allowlists now resolve a single-use local const options record and a single-use local const algorithms array using the existing reference and scope checks. Ambiguous records, shared or mutable inputs, captures and dynamic elements remain unresolved. FlattenedSign protected-header chains are recognized alongside CompactSign and SignJWT, with JWT-only claim setters rejected for non-JWT builders. Unprotected and general multi-signature header composition remain unsupported. Added 15 positive allowlist combinations, 24 adversarial configurations, mixed-array checks and flattened signing/report regressions. No new dependency or Runtime change. Fresh CI required.



## CB-03 context argument regression correction

CI #1051 passed eleven jobs including packaging. CI #1052 passed four validation jobs and failed six test/platform jobs; Node 24 recorded 279 passes and 22 failures out of 301 tests. Three internal callers of argumentsFor still used the former two-argument signature after the JOSE extension. Corrected both parent-call sites and the enum call site to pass the analysis context. All six call sites now pass context explicitly. Added a combined ordered-value, repeated record read and JOSE allowlist regression. Existing failing assertions and original probes remain unchanged. The combined branch is not integrated until fresh CI succeeds.



## CB-03 initial JWE algorithm-domain evidence

CI #1053 passed ten validation jobs; Node 24 passed 302/302 tests and all eight historical residual checks. Integrated `6ead6de` without force. Initial JWE coverage recognizes protected-header CompactEncrypt, FlattenedEncrypt and EncryptJWT chains, and jwt/compact/flattened/general decrypt allowlists. The alg and enc domains are separate, with key-management purpose and existing encryption/decryption purposes. Exact RSA-OAEP variants, AES-KW/GCMKW and AES-GCM content names are mapped to families, with explicit AES sizes. Direct key use, compound CBC-HMAC/PBES2/ECDH, unknown algorithms and unprotected or multi-recipient header composition remain unresolved or unsupported. No token parsing or claim of actual negotiated algorithms. RFC 7518 sections 4.1 and 5.1: https://www.rfc-editor.org/rfc/rfc7518.html. Added scanner and CBOM regressions, custom policy purpose and Migration review guidance. Fresh CI required.



## CB-03 literal compound JWE suites

CI #1054 passed eleven jobs including packaging; #1055 passed ten validation jobs. Integrated `9874396` without force. Exact literal CBC-HMAC and PBES2 JWA suites now expand into their standardized component evidence, retaining the original suite identifier and domain. The component map follows RFC 7518 sections 4.8 and 5.2. AES component sizes are preserved; HMAC and digest evidence describe components of the declared construction, not independent application calls. Shared parameter validation retains the suite only for matching JOSE component, purpose and size; CBOM adds a fixed custom property and suite-aware identity, Migration and report comparison retain the validated parameter. Nonliteral compound declarations, ECDH and unsupported suites remain unresolved. No inference of password quality, iteration count, key material, actual token algorithm or provider support. Added positive and negative integrated regressions. Fresh CI required.


## Follow-up after Codex remediation

CI #1069 (47984368350) completed the corrected functional replay: 40/40 comparisons on Node 22 and 40/40 on Node 24, with 314/314 conventional tests on Node 24 and 311 passes, three skips and no failures on Node 22. All ten branch jobs passed; commit 0945bcbe was fast-forwarded to main. This is a bounded replay of existing evidence, not a new independent assessment.

CB-06: The restricted Vue, Svelte and Astro extraction now accepts unique quoted class, id, title, role and aria-label attributes on the existing passive tag allowlist, with values limited to 512 characters and at most 16 attributes per tag. Vue accepts script setup before or after an explicit js/ts lang attribute; setup is not accepted on Svelte or HTML scripts. Directives, event handlers, interpolations, entity references, unknown attributes, duplicate attributes and ambiguous script boundaries remain unsupported. Source positions are preserved and all framework files still report partial coverage. CI #1072 passed all ten validation jobs, with 317/317 tests on Node 24, 314 passes and three skips on Node 22, and 40/40 Codex replay comparisons on each version. Integrated commit 9a85cda without force. The original Claude and Codex evidence is unchanged. Tests cover positive static attribute extraction, adversarial boundaries, and preserved incomplete coverage; all passed in CI #1072.

## CB-06 trailing style boundaries

CI #1072 passed all ten validation jobs, with 317/317 tests on Node 24, 314 passes and three skips on Node 22, and 40/40 Codex replay comparisons on each version. Integrated commit 9a85cda without force.

CB-06: Discovery can retain one supported Vue or Svelte script beside a single trailing style block with unadorned style tags or Vue's literal scoped attribute. The style body is opaque, not parsed as CSS, and limited to 65,536 code units without angle brackets or NUL. External styles, preprocessors, module styles, additional style blocks, ambiguous nesting and dynamic templates remain outside the subset. Source offsets and lexical observations remain intact. Guardian still treats these files as incomplete in both modes; definite blocked operations take precedence. CI #1075 passed all ten validation jobs: 320/320 Node 24 tests, 317 Node 22 passes with three skips, and 40/40 Codex replay comparisons on both versions. Integrated c9d2d53 without force. The prior synthetic Svelte plain-style rejection is superseded by the explicitly supported subset; the old negative control now uses a preprocessor attribute. Original Claude and Codex review scripts and scores are unchanged. No runtime code or dependency changes.

## CB-02 bounded local class dispatch

CI #1075 passed all ten validation jobs: 320/320 Node 24 tests, 317 Node 22 passes with three skips, and 40/40 Codex replay comparisons on both versions. Integrated c9d2d53 without force.

Discovery now attempts bounded class dispatch for a Node createHash call whose sole argument is this.method() in a zero-parameter method returning that call. The non-exported module-local class must have exactly one direct top-level invocation on a fresh zero-argument instance. Other methods must return bounded string literals; one non-exported local base class with literal methods may supply or be overridden by the selected method. Constructors, fields, accessors, computed names, additional references, exports, mutations, eval, escaped instances, other call sites and general inheritance remain unresolved. No execution or universal runtime dispatch guarantee is implied. The Codex classe fixture now expects SHA-512 in the current replay; original fixtures, observations and historical scores are unchanged. CI #1078 passed all ten validation jobs, including 323/323 Node 24 tests, 320 Node 22 passes with three skips and 40/40 Codex replay comparisons on each version. The original classe fixture resolved SHA-512. Integrated 5126b0e without force.


The bounded class resolver now supports up to 32 direct top-level invocations of the same operation method, including repeated calls on fresh instances or top-level single-declaration, non-exported const instances with no other references. It also follows up to four non-exported local ancestors, each referenced solely by its direct descendant, preserving the nearest literal override. All references must match the supported form; any escape, write, alias, unsupported use, additional descendant, constructor, field, accessor or exceeded budget keeps the operation unresolved. Evidence remains one record per static operation site, not one per call or a runtime execution count. The original review artifacts and existing replay expectations remain unchanged. CI #1081 passed all ten validation jobs: 326/326 Node 24 tests, 323 Node 22 passes with three skips and 40/40 Codex replay comparisons on both versions. Integrated c9859c5 without force.


The next class-flow subset follows one literal constructor argument into one explicitly declared public or native private instance field in a module-local class with no heritage. The constructor must contain only the assignment from its single required parameter; the hash method may read the field directly or through one zero-argument method returning that field. Existing closed instance/call limits apply. Identical constructor strings resolve a single value; up to two distinct literal strings produce candidate evidence rather than a definite algorithm. Unknown families retain incomplete candidate evidence; dynamic arguments, additional values, mutation, accessors, inheritance in this constructor subset, and other unsupported references remain unresolved. No runtime execution or compiler/transpiler semantics are assumed. CI #1084 passed all ten validation jobs: 329/329 Node 24 tests, 326 Node 22 passes with three skips and 40/40 Codex replay comparisons on each version. Integrated 253feee without force.


Constructor value analysis is separated into class-constructor.js; the shared closed class and instance checks remain in class-value.js. A constructor may now have up to eight required simple parameters and the same number of explicitly declared, uninitialized fields. Each field must be assigned exactly once from a different parameter, with no other statements; symbol identity determines the argument position, independent of assignment order. All supplied arguments must be bounded literal strings or primitive numeric, boolean or null literals; the selected digest argument must be a string. Two different digest strings still produce candidate evidence. Unused parameters, repeated writes, arbitrary expressions, dynamic arguments, escapes, inherited constructors and exceeded budgets remain unresolved. Existing evidence and replay expectations are unchanged. CI #1087 passed all ten validation jobs: 332/332 Node 24 tests, 329 Node 22 passes with three skips and 40/40 Codex replay comparisons on each version. Integrated e99e50f without force. CI #1085 also passed all eleven jobs including packaging; Runtime archive size remained 11,888 bytes with no installed dependencies.


Constructor arguments can now refer to top-level const strings, including up to eight ordered identifier steps, or named relative imports of directly exported string literals and supported named re-exports. Imported paths are retained in valueSources for the selected digest; sources are committed only after every closed instance is resolved. Other constructor arguments still require primitive literals or supported string constants. The existing call, parameter, string and evaluation budgets remain in effect. Mutable bindings, forward references, computed initializers, calls, unsupported imports and unresolved candidates are declined. This is source-level attribution, not an evaluation of module initialization or proof of runtime execution. CI #1090 passed all ten validation jobs: 335/335 Node 24 tests, 332 Node 22 passes with three skips and 40/40 Codex replay comparisons per version. Integrated 8b71d0b without force. CI #1088 passed all eleven jobs, including package preview; the Runtime archive remained 11,888 bytes with zero installed dependencies.


The constructor resolver follows a closed local hierarchy of up to four ancestors. The root class declares and initializes all fields using the existing one-to-one parameter assignment rule. Descendants may inherit the constructor implicitly or use a single super call that forwards each required parameter exactly once, including a different order. A leaf hash method can read a public root field directly, or call a simple method returning a root field; native private fields must be read in their declaring class. The same bounds on constructor arity, calls, values and source provenance apply. Additional descendants, exported classes, overlapping member names, fields declared in descendants, transformed super arguments, side effects and unsupported constructor bodies remain unresolved. This does not model general inheritance or runtime behavior. CI #1093 passed all ten validation jobs: 338/338 Node 24 tests, 335 Node 22 passes with three skips and 40/40 Codex replay comparisons per version. Integrated 21c435b without force.


Closed instance analysis now follows a non-exported module-level const binding into other single-declaration const bindings initialized directly from it. Every reference to the original instance and its aliases must be an ordered alias declaration or a direct top-level invocation of the same operation method. The analysis accepts up to eight alias steps in a chain and 32 aliases across the class, alongside the existing limit of 32 invocations. Each branch must lead to at least one supported call. Mutation, escape, computed aliases, destructuring, type references to the class, exported bindings and unsupported calls remain unresolved. Constructor values, source attribution and operation-site identity are preserved. CI #1096 passed all ten validation jobs: 341/341 Node 24 tests, 338 Node 22 passes with three skips and 40/40 Codex replay comparisons per version. Integrated 6d9b83e without force.


A closed class method can now receive its digest through one of up to eight required named parameters. The method must return a recognized Node createHash call with that parameter as its sole argument. Its class and local ancestors must have only simple methods, without custom constructors or fields. All call sites are checked using the existing closed receiver and alias rules; other arguments must be supported primitive literals or bounded string constants. The shared argument evidence helper preserves imported sources and up to two distinct string candidates for both constructor and method flows. Dynamic values, indirect calls, open receivers, additional statements and exhausted budgets remain unresolved. CI #1099 passed all ten validation jobs: 344/344 Node 24 tests, 341 Node 22 passes with three skips and 40/40 Codex replay comparisons per version. Integrated 685f703 without force.


Method argument analysis also recognizes string concatenation, parentheses and template expressions composed solely of literal strings and the method's required parameters. It builds a bounded sequence of fragments, then resolves each call's complete argument tuple before combining strings. This avoids combining values from unrelated calls. The shared argument evidence helper retains sources and at most two distinct final strings, preserving the existing constructor behavior. Each expression is limited to 16 fragments, 32 visited nodes, eight levels of nesting and 128 UTF-16 code units per result. Parameters used in the expression must resolve to strings; coercion, arbitrary calls, dynamic references and open receivers remain unsupported. CI #1102 passed all ten validation jobs: 347/347 Node 24 tests, 344 Node 22 passes with three skips and 40/40 Codex replay comparisons per version. Integrated 3ed232a without force. CI #1100 passed all eleven jobs, including the Runtime preview (11,888 archive bytes, zero dependencies).


The method resolver follows up to four forwarding steps within a single local class. Each forwarding method must return a direct this.method call, pass each of its required parameters exactly once and supply any remaining arguments as bounded string literals. Argument order may change. Only one entry path is accepted, and every external instance reference must lead to that entry method. The resolver substitutes argument positions before computing each original call's composed digest, retaining correlated candidates and source attribution. Additional entry points, dynamic transformations, optional calls, computed members, recursive or unrelated nonliteral methods, cross-class forwarding and exhausted budgets remain unresolved. CI #1105 passed all ten validation jobs: 350/350 Node 24 tests, 347 Node 22 passes with three skips and 40/40 Codex replay comparisons per version. Integrated 5dbd1be without force. CI #1103 passed all eleven jobs; the Runtime preview remained 11,888 archive bytes with no installed dependencies.


Discovery recognizes a bounded form of constructor injection: a local consumer stores one fresh zero-argument provider instance in one declared field, then returns createHash with the result of a direct zero-argument provider method. The provider is a local class containing only simple literal-return methods. All references to each provider class must be the instantiations supplied to verified consumer instances. Distinct provider classes may produce up to two string candidates; unsupported or additional references leave the operation unresolved. This subset excludes previously constructed providers, factories, imported providers, custom provider constructors, inherited providers, dynamic dispatch and framework dependency injection containers. The analysis does not establish general runtime immutability or prototype integrity. CI #1108 recorded 353/353 Node 24 tests, 350 Node 22 passes with three skips and 40/40 Codex replay comparisons per version. Nine validation jobs passed; the macOS Node 22 job was still queued when this extension began. CI #1106 passed all eleven jobs; the Runtime preview measured 11,888 archive bytes with no installed dependencies.


Local constructor injection also accepts fresh providers whose selected zero-argument method directly returns a declared field initialized by a bounded constructor. The provider uses the same one-to-one field assignment checks as the existing constructor resolver, with up to eight required parameters. The selected value must resolve to a string; other arguments must be supported primitive literals or bounded string constants. Named relative imports and local string aliases retain their source attribution. Each provider instance is resolved separately before aggregation, with at most two distinct final strings. Sources are committed only after all provider and consumer references pass validation. Shared provider instances, inherited providers, factories, arbitrary constructors and dynamic values remain unsupported. CI #1110 passed all ten validation jobs: 356/356 Node 24 tests, 353 Node 22 passes with three skips and 40/40 Codex replay comparisons per version. Integrated eb7e547 without force. CI #1108 subsequently passed its remaining macOS job; CI #1111 passed all eleven jobs on the prior main revision, including the Runtime preview (11,888 archive bytes, zero installed dependencies).


An injected provider can now be created in a non-exported module-level const binding and reused by verified instances of the same consumer class. Ordered single-declaration const aliases are also supported. The resolver traces each injection back to its original allocation, then checks the complete set of references to every provider binding and alias before resolving any digest. Every reference must belong to a verified injection or an alias on such a path. It accepts at most eight alias steps and 32 alias bindings across the operation, in addition to the existing 32 consumer invocation limit. Shared allocations are resolved once; configured providers retain imported source attribution. Mutation, unused aliases, exported bindings, unrelated calls or consumers, factories and open references remain unresolved. CI #1114 passed all ten validation jobs: 359/359 Node 24 tests, 356 Node 22 passes with three skips and 40/40 Codex replay comparisons per version. Integrated 9e42100 without force. CI #1112 passed all eleven jobs, including the Runtime preview (11,888 archive bytes, zero installed dependencies).


Zero-argument local providers may now inherit literal-return methods across a closed hierarchy of up to four ancestors. Dispatch follows the nearest overriding method of the concrete allocated class. Multiple branches and direct allocations of a base class are accepted only when every class reference belongs to a verified provider allocation or a heritage edge in the same analysis. The resolver checks every member in the hierarchy, limits the graph to 64 classes, and retains at most two distinct final strings. It does not report an overridden base value unless an actual verified allocation selects it. Configured providers without inheritance remain supported and may coexist with literal hierarchies. Inherited constructors, fields, dynamic overrides, accessors, exported classes and unaccounted descendants remain unresolved. CI #1117 passed all ten validation jobs.


Configured local providers now support inherited constructors and explicit super calls that forward each required argument exactly once, including reordered arguments. The selected reader may be inherited or declared in the concrete class; a native private field must be read in its declaring class. The provider graph uses the same complete reference accounting as literal hierarchies, while field and constructor validation reuse the existing constructor resolver. Up to four ancestors, eight constructor parameters, 64 graph classes and two final string candidates remain supported. Duplicate member names across configured hierarchies, derived fields, arbitrary constructor bodies, dynamic values and unaccounted class references remain unresolved. CI is pending for this extension.


## CLI and Bridge evidence reconciliation — 8 December 2026

Revision ed4abcf08133f2e351a2acaf979b1aa461398a7d, CI #1121: the Node 24 log reproduces 63 Discovery passes, two partial results and six historical failures, with all eight residual evidence comparisons matching. Both adapted CLI/Bridge runs emitted the 23 original identifiers. Nine validation jobs completed successfully; macOS Node 24 and main packaging were not complete when inspected. The CLI/Bridge replay formerly checked the row count without checking every outcome. The new comparator requires 23 matching results per mode and writes per-mode comparison artifacts. Fresh CI is required. B-06 now isolates constructor rejection from subsequent operations. Original reports, probes and scores remain unchanged.

| Finding | Current evidence and residual disposition |
|---|---|
| CB-01 | Bounded receiver and class-flow evidence; original Discovery replay unchanged. Dynamic receivers and open references remain unresolved. |
| CB-02 | Native operations, key provenance and static parameter evidence expanded; unsupported APIs, formats and private material handling remain open. |
| CB-03 | Exact JOSE identity, compound-suite components and allowlist roles now survive reporting; broader JOSE and dynamic builders remain open. |
| CB-04 | G-05 distinguishes strict exit 2 from investigative exit 0; G-06 is inconclusive in both. Incomplete coverage remains conservative. |
| CB-05 | G-00–04 and G-07–11 verify current blocked precedence and diagnostic codes; G-11 is a non-gate scan failure. |
| CB-06 | Restricted component extraction and explicit re-export resolution expanded; framework-specific resolution and dynamic templates remain open. |
| CB-07 | Lexical roles, escaped literals and correlation retained; eight historical discrepancies require owner disposition, not score rewriting. |
| CB-08 | Bounded scan, SPKI admission accounting and subprocess limits; hard OS memory isolation and comparable performance studies remain open. |
| CB-09 | Gated provider contract, encoding and context probes; B-01 is not a same-signature low-S experiment. Browser providers, key lifecycle and protocol trust remain open. |
| CB-10 | G-12/G-13 verify policy expressibility and override behavior; G-12 does not test an actual DES operation. Broader rules remain open. |
| CB-11 | CBOM retains static parameters, suite identity and role; unknown values and target component identity are not invented. |
| CB-12 | Manifest evidence and partial lockfile graphs retained; full peer/workspace and additional format resolution remain open. |
| CB-13 | Windows/macOS focused filesystem matrix and sanitized G-11; portable traversal remains non-atomic, isolated snapshots pending. |
| CB-14 | Pinned reference vectors, original probes and outcome regression checks; coverage-guided fuzzing and wider operation coverage remain open. |
| CB-15 | Pinned schema validation and locked validator; broader external consumer interoperability remains open. |
| CB-16 | Apache-2.0 and private preview archives; final provenance review and explicit publication authorization remain outstanding. |

This reconciliation updates the evidence context, not the four validated-within-scope and twelve partial historical classifications. No finding is marked finally closed. The new 46 comparisons are planned acceptance checks, not a reported CI result.


## Web Crypto signature experiment (CB-09)

CI #1122 passed all ten branch validation jobs, including 23/23 Claude CLI/Bridge comparisons in both modes; commit `0c4a1b8c7db22fcd5f6c48eed93f4a9dcbfe9779` was fast-forwarded to main without force. The original Discovery score is unchanged. The asynchronous Web Crypto bridge now provides a separate signature-only entry point with explicit Ed25519 and ECDSA P-256/SHA-256 allowlists, native non-extractable generated private keys and IEEE-P1363 signatures. Five isolated Node 22.16.0 tests and a local strict TypeScript 5.8.3 declaration check passed. Real browser validation, installed-package validation on the new revision, low-S support, general asynchronous provider contracts, key lifecycle and protocol trust remain open. Non-extractability does not establish secure hardware or zeroization. The existing synchronous Node bridge and runtime archive sources remain unchanged. Fresh CI is required; CB-09 remains partial.


## Real browser reference matrix (CB-09, CB-14)

CI #1124 passed all ten validation jobs for the Web Crypto bridge; Node 22 reported 370 passes and three skips, with 23/23 Claude CLI/Bridge comparisons in each mode. Integrated 12ce3ce6 without force. The new Chromium, Firefox and WebKit matrix requires bidirectional native signature checks, non-extractability and negative tests. Only WebKit Ed25519 generation NotSupportedError is an allowed unsupported result; it is not a successful signature test. The automation package is isolated and integrity-locked. A local Chromium 144 navigation was blocked by administrator policy, so actual browser results await CI. Browser binaries are not independently digest-pinned by CryptoBridge. Preview packaging requires the matrix. CB-09 and CB-14 remain partial; no independent audit or universal browser compatibility claim is made.


## Web Crypto capability evidence (CB-09, CB-14)

CI #1125 approved all eleven jobs with the Runtime preview unchanged (11,888 archive bytes, 35,674 unpacked bytes, 14 files, zero installed dependencies). CI #1126 recorded successful Ed25519 and ECDSA P-256 signature interoperability on Firefox 142.0.1 and WebKit 26.0; Chromium remained in progress at preparation time. The capability extension distinguishes per-operation availability, explicit unavailability and unknown evidence, using passive enumeration by default and opt-in ephemeral probes. Seven isolated Node 22.16.0 tests and strict local TypeScript 5.8.3 compilation passed. The new browser checks require both suites on all pinned engines and retain passive/active capability reports. Fresh CI is required. CB-09 and CB-14 remain partial; key lifecycle, additional operations, protocol trust and independent validation are not closed.


## Public SPKI exchange and Chromium infrastructure (CB-09, CB-14)

CI #1126 recorded twelve successful validation jobs and a cancelled Chromium job during apt installation, before browser checks. CI #1127 passed both suites and capability operations on Firefox 142.0.1 and WebKit 26.0; Node 22 reported 377 passes, zero failures and three skips. Chromium was still running when this revision was prepared. Neither browser branch was integrated at that point. The new Chromium job installs only the pinned headless shell, relies on runner libraries and retains mandatory cryptographic validation. The Web Crypto bridge now supports canonical binary public SPKI exchange, with explicit authorization, verify-only imported keys, role and curve checks, and bounded copied input. Private-key transfer and public-key authenticity are not implemented. Six new Node tests, updated DOM type fixtures and browser checks require fresh CI. CB-09 and CB-14 remain partial.


## Browser consolidation and migration review checkpoint

CI #1127 passed all thirteen jobs, including both suites on Chromium 141.0.7390.37, Firefox 142.0.1 and WebKit 26.0. Revision 45f02c06 was integrated without force. CI #1128 passed Chromium using the headless shell, Node 22 recorded 383 passes and three skips, and Node 24 passed its job with both 23/23 CLI/Bridge comparisons. Firefox and WebKit were pending at preparation time. The migration worklist now adds a versioned conservative review contract and operation-specific requirements without changing existing priorities or enabling execution. Seven new tests and updated strict declarations await CI. No key changes, replacements, approval or rollback execution are provided. Browser and broader original review dispositions remain subject to reconciliation; independent audit is not claimed.


## Migration evidence binding checkpoint

CI #1128 cancelled WebKit during apt dependency installation; CI #1130 passed all thirteen required jobs on the cumulative SPKI and migration review revision, including both suites on Chromium 141.0.7390.37, Firefox 142.0.1 and WebKit 26.0. Node 24 passed 393/393, Node 22 passed 390 with three skips, and both original Claude CLI/Bridge modes passed 23/23 on Node 24. Integrated fa0aafe5 without force. The new snapshot API and CLI output bind selected report evidence and recomputed worklist by versioned native SHA-256 digests, retain incomplete provenance and mark oversized bindings unavailable. The digest is not an authenticated approval, immutable source snapshot or proof of policy integrity. Seven new tests, an integrated CLI round trip and updated strict declarations await CI. No change to original finding dispositions or authorization for migration is implied.


## Migration decision record checkpoint

CI #1131 cancelled WebKit during Ubuntu package installation; CI #1132 passed thirteen required validation jobs, including all three browser engines, 400/400 Node 24 tests, 397 Node 22 passes with three skips, and 23/23 original Claude CLI/Bridge comparisons in each mode on Node 24. Integrated 67763f29 without force. The decision API adds bounded caller-declared reviewer, timestamp and artifact references, binds the record to a verified snapshot and detects stale or invalid records. It never authenticates a person or artifact, approves execution, reads referenced files or proves live source consistency. Seven targeted tests and updated strict declarations await CI. No original review finding is closed solely by this addition.


## Migration summary checkpoint

CI #1134 had twelve successful validation jobs at preparation time, with Firefox pending; Node 24 passed 407/407, Node 22 passed 404 with three skips, and Node 24 replayed 23/23 original Claude CLI/Bridge comparisons in each mode. CI #1133 was still in progress. The minimized summary adds a fixed-field, opt-in projection of a verified worklist and optional decision assessment, omits raw report strings and digests, and caps compact JSON output at 4 KiB. It does not guarantee anonymity, authenticity or bounded input processing. Six new tests and strict declarations await fresh CI. No original finding disposition is closed by this addition.


## Registered report workspace checkpoint (CB-13, CB-14)

CI #1135 passed all thirteen required validation jobs on the cumulative decision and minimized-summary revision: 413/413 Node 24 tests, 410 Node 22 passes with three skips, and 23/23 original Claude CLI/Bridge comparisons in each mode on Node 24. Integrated 8f18fe98 without force. The new read-only workspace registers report IDs and paths at creation, retains root identity, rejects traversal and symbolic/hard-linked report files, caps input at 1 MiB and returns minimized verified summaries or fixed unavailable metadata. Seven new tests are included in the Linux and focused Windows/macOS lanes. Fresh CI is required. Portable file identity checks are non-atomic; OS isolation, worker budgets and transport validation remain open. No original finding is closed by this change alone.


## Bounded report execution checkpoint (CB-13, CB-14)

CI #1137 had twelve successful validation jobs at preparation time, with Firefox pending; Node 24 passed 420/420, Node 22 passed 417 with three skips, and both original Claude CLI/Bridge modes passed 23/23 on Node 24. Four focused Windows/macOS filesystem jobs passed. CI #1136 remained in progress. The fixed report executor adds one active worker per instance, no queue, a termination deadline, V8 resource settings and a bounded response check, retaining the original scope identity. Seven tests await CI. Worker threads are not an operating-system sandbox or total-memory limit; transport and hostile concurrent filesystem isolation remain open. No original finding is closed by this change alone.


## Initial local MCP transport checkpoint (CB-13, CB-14)

CI #1136 passed thirteen validation jobs and package preview, retaining 11,888 archive bytes, 35,674 unpacked bytes, fourteen files and zero installed Runtime dependencies. CI #1138 had twelve successful jobs at preparation time, Firefox pending, Node 24 427/427 and Node 22 424 passes with three skips; Node 24 replayed both Claude CLI/Bridge modes 23/23. The initial local stdio adapter exposes only capabilities and registered minimized migration summaries, with bounded UTF-8 frames, sequential dispatch, fixed errors and handshake revisions 2025-11-25 and 2025-06-18. Six tests await CI. No independent client interoperability, modern protocol revision, OS sandbox, cancellation or wider tool coverage is claimed. No original finding is closed solely by this addition.


## Independent MCP SDK reference checkpoint (CB-14)

CI #1138 had twelve successful jobs with Firefox pending; CI #1139 had eleven successful jobs, with Firefox and macOS Node 24 pending. Node 24 passed 433/433, Node 22 passed 430 with three skips, and both original Claude CLI/Bridge modes passed 23/23 on Node 24. Added the official SDK 1.25.3 isolated client reference and mandatory preview gate. Its transitive dependency lock is captured as an artifact but is not yet committed. Local npm registry resolution failed with EAI_AGAIN; fresh CI is required. This is not validation with final coding-agent clients or an independent security audit. No original finding disposition is closed by this addition.


## MCP transport lifecycle checkpoint (CB-14)

CI #1139 passed thirteen required validation jobs and the initial MCP revision 2be96595 was integrated without force. CI #1141's official SDK 1.25.3 job passed all nine checks on Node v24.22.3; Firefox remained pending. Artifact 16192239212 from run 48115920545 was downloaded and its ZIP SHA-256 verified against the job log. Lock SHA-256 fdbccafbc03a063bf9ea93ff86bf03d87a249002c6b2bbbe2a58f4592f37eea7; 94 resolved packages have integrity fields and npm registry URLs. This is structural review, not a security audit; lock incorporation is pending. CI #1140 cancelled Firefox during apt installation. The transport adds cancellation of active or queued migration requests, a sixteen-frame queue, idle and overall deadlines, and abortable worker termination. Six new tests await CI. No broader client compatibility or finding closure is implied.


## Locked SDK reference checkpoint (CB-14)

CI #1144 passed fourteen required jobs, 439/439 Node 24 tests, 436 Node 22 passes with three skips, all four Windows/macOS filesystem jobs and 23/23 original Claude CLI/Bridge comparisons in each mode on Node 24. The official SDK passed nine checks. Integrated 8e943840 without force. Preserved the original artifact lock byte-for-byte as Git blob 519d108371a488a7a8884fce1dd9eabf1b92d394, SHA-256 fdbccafbc03a063bf9ea93ff86bf03d87a249002c6b2bbbe2a58f4592f37eea7. CI switches to npm ci, checks the reference manifest and lock digest, and retains the lock identity in reference results. Two new tests await fresh CI. Structural checks of 94 package entries do not establish dependency security or close any original finding.


## Locked dual-era MCP checkpoint (CB-13, CB-14)

CI #1158 passed all fifteen required jobs, 454/454 Node 24 tests, 451 Node 22 passes with three skips, both fixed official SDK references (nine and 27 checks). Integrated revision 9d1da928 without force. The new internal comparison projection minimizes the existing report diff; four tests require CI before workspace and worker integration. No original finding is closed by this checkpoint; real coding-agent validation, OS isolation and broader tool coverage remain open.


## Guardian MCP checkpoint (CB-13, CB-14)

CI #1166 passed fifteen required jobs, 476/476 Node 24 tests, 473 Node 22 passes with three skips and 68 official SDK checks. Integrated 0f662de3 without force. Registered policy checks use a startup-selected validated policy and remain inconclusive without definite blocked evidence. Registration does not authenticate reports. The next CBOM projection requires explicit operator opt-in before exposure, and schema validation is pending. No original finding is closed by this checkpoint; real coding-agent validation and OS-level isolation remain open.


## Conditional CBOM MCP checkpoint (CB-13, CB-14)

CI #1170 passed fifteen required jobs, 488/488 Node 24 tests, 485 Node 22 passes with three skips and 92 official SDK checks. Integrated 7cfac9f6 without force. CBOM export requires separate per-report startup grants. The internal restricted scanner profile adds bounded source reads and root identity checks; fresh CI is required. No original finding is closed by this checkpoint. Real coding-agent compatibility, OS isolation, separate source grants and minimized scan output remain open.


## Restricted project registry checkpoint (CB-13, CB-14)

CI #1172 passed all fifteen required jobs; revision cfcb7c6a was integrated without force. CI #1173 passed all sixteen jobs including main preview packaging. Separate internal project grants fix directory identity and reject invalid paths and overlapping registrations. Six regressions await fresh CI. No scanner execution or MCP exposure is added by this checkpoint, and no original finding is closed. Non-atomic filesystem checks, OS isolation, minimized output and real client validation remain open.


## Minimized restricted source projection (CB-13, CB-14)

The internal scan projection returns fixed aggregate counts and coverage indicators within 4 KiB, without raw evidence, paths or algorithm names. Six additional tests require fresh CI, including actual restricted scanner integration. The preceding registry CI was pending at preparation time. Counts remain potentially sensitive, the outcome is inconclusive, and no policy evaluation or authenticated source snapshot is claimed. Worker and transport integration remain open; no original finding is closed.


## Registered source executor checkpoint (CB-13, CB-14)

CI #1193 passed all fifteen required jobs; revision 4520023b was integrated without force. The internal executor prepares registered source scanning with a dedicated worker, shared active slot, original workspace and project identity checks, cancellation and separate provisional V8 limits. Six new regressions and strict type checks require fresh CI. No transport exposure, RSS guarantee, resource measurement or original finding closure is claimed. Real client validation and OS isolation remain open.


## Source worker resource reference (CB-13, CB-14)

CI #1203 passed all sixteen jobs including main packaging; Runtime footprint remains unchanged. A checkout-only resource reference prepares four deterministic source fixtures, executes the actual registered scanner in fresh processes, checks bounded complete control results and records elapsed time and process peak RSS on Node 22 and 24. Measurements require CI; process peak RSS is not a worker-only measurement or hard limit. No original finding is closed by this checkpoint.


## Conditional source MCP checkpoint (CB-13, CB-14)

CI #1209 passed all fifteen required jobs; Node 22 passed 508 tests with three skips and zero failures. Revision 7f7c2092 was integrated without force. Conditional stdio source scanning uses explicit startup project grants, an ID-only schema, shared cancellation and a minimized result. Three transport regressions and five additional SDK checks per mode require fresh CI, including the resource reference. No original finding is closed. Real client validation, OS isolation, non-atomic filesystem checks and assisted installation remain open.


## Source-only authorization checkpoint (CB-13, CB-14)

CI #1218 passed all fifteen required jobs and eight synthetic resource controls; revision dae9ac5b was integrated without force. Peak process RSS ranged from 131891200 to 170053632 bytes and elapsed time from 274.477696 to 514.633522 ms; provisional V8 budgets are retained. The new source-only session removes unnecessary report grants and hides and rejects report tools. Two tests require fresh CI. CI #1231 was in progress at preparation time. No original finding is closed; OS isolation and final client validation remain open.


CI #1231 passed thirteen required jobs but both official MCP SDK references failed when scanning returned unavailable. The reference jobs did not install the checkout's locked TypeScript parser dependency. Both now run root npm ci with lifecycle scripts disabled while keeping the SDK installations isolated. This addresses the observed setup gap; fresh CI must confirm the cause and correction. The SDK scan controls now exercise source-only sessions and reject report calls, adding one more check per mode (116 total planned checks). No original finding is closed by this correction.


## Assisted local setup checkpoint (CB-13, CB-14)

CI #1254 passed both official SDK references, 116 checks total, after the scanner dependency setup correction. Remaining CI jobs were still running at preparation time. The checkout-only setup guide and agent brief require operator review and explicit consent, a fixed approved revision, least-privilege local grants, verification and reversible configuration. Two documentation-linked tests require fresh CI. No installer, network service, actual client validation or original finding closure is claimed.


## MCP source response boundary review (CB-13, CB-14)

CI #1254 passed all fifteen required jobs and 116 official SDK checks. Revision bb5307e2 was integrated without force. The source worker response is now checked again in the parent executor. The validator requires the exact count-only schema, bounded integers, boolean coverage flags, consistent count relationships and the inconclusive outcome. Extra fields, missing fields and inconsistent coverage are reduced to fixed unavailable metadata. This is defense in depth against malformed worker output, not protection against arbitrary code execution or covert channels. Report response validators are unchanged and require separate review. Two additional regression tests require fresh CI. No original finding is closed by this checkpoint.

## Comparison and Guardian response validation (CB-13, CB-14)

CI #1279 and #1280 passed all fifteen required branch validations; packaging was intentionally skipped outside main. CI #1280 Node 22 passed 517 tests with three skips and zero failures. Revision 90c37268 was integrated into main without force. The parent executor now validates comparison and Guardian responses against operation-specific exact schemas. It rejects unexpected fields, non-boolean coverage flags, out-of-range or inconsistent counts, and unsupported provenance or authority assertions. Guardian policy identity must match the built-in or startup-selected policy held by the parent, and the outcome must agree with the blocked count. The wire format and grants are unchanged. This does not independently verify report contents or prevent arbitrary code execution or covert channels. Migration and CBOM response validation remain separate work. Two worker-boundary regressions require fresh CI. No original finding is closed by this checkpoint.

## Migration response validation (CB-13, CB-14)

CI #1281 passed sixteen jobs including main packaging; Runtime remained at 11,888 archive bytes, 35,674 unpacked bytes, fourteen files and zero dependencies. CI #1283 passed all fifteen required jobs, with 519 Node 22 passes, three skips and zero failures. Revision 572532b7 was integrated without force. The parent executor now checks the exact migration summary contract, including fixed decision and provenance states, canonical reason codes, count relationships and coverage consistency. Migration counts are bounded by the existing one-MiB registered report input limit rather than the separate comparison evidence budget. Unrecognized fields, inconsistent totals and unsupported authorization assertions return fixed unavailable metadata. This check does not authenticate a reviewer, source snapshot or migration decision. Two worker regressions require fresh CI. CBOM response validation remains open. No original finding is closed by this checkpoint.

## Restricted CBOM response validation (CB-13, CB-14)

CI #1286 passed all fifteen required branch jobs, with 521 Node 22 passes, three skips and zero failures. The macOS Node 22 Yarn policy-gate test passed in 1.47 seconds; CI #1284 had timed out on the prior revision and its rerun was accepted, with outcome pending at preparation time. The parent executor validates the restricted CycloneDX 1.6 response before disclosure. It accepts only the fixed document and tool metadata, recognized algorithm families, canonical asset identities reconstructed using the existing CBOM exporter, allowed property names and bounded consistent evidence counts. Source locations, timestamps, serial numbers, report identifiers, duplicate assets and unexpected metadata are rejected. Unknown worker operations return unavailable. This is a restricted application contract, not a general CycloneDX validator, report authentication or OS isolation. Two regressions require fresh CI; the standalone CLI exporter and grant requirements are unchanged. No original finding is closed by this checkpoint.

## Worker lifecycle enforcement (CB-13, CB-14)

CI #1288 passed all fifteen required branch jobs, with 523 Node 22 passes, three skips and zero failures. CI #1289 had fourteen successful validation jobs with macOS Node 24 still queued at preparation time. The executor now requests worker termination on malformed, oversized, repeated or contract-invalid messages, message decoding errors, worker errors and exceptions in response validation. A canonical unavailable response may exit normally; an available response is released only after exactly one message and a clean exit within the deadline. Unknown internal report operations do not start a worker. The active slot is released only after exit. This is a cooperative worker boundary: structured-clone allocation occurs before message validation, native memory is not bounded by V8 heap limits, and operating-system isolation is still absent. Two lifecycle regressions use shared markers to distinguish termination from normal completion without relying on elapsed-time assertions. Fresh CI is required. No original finding is closed by this checkpoint.

## Transport output lifecycle and acceptance scope (CB-13, CB-14)

The local transport now treats a closed or already ended output stream as terminal, even when no error event is emitted. It aborts active work, discards queued requests, interrupts a pending write, and closes input. Abort and close listeners are removed when their work ends. Normal input EOF still drains complete queued frames; no protocol or permission changes are introduced. This does not guarantee operating-system isolation or termination of arbitrary noncooperative dispatch functions. Three transport regressions require fresh CI. The seven Codex findings CX-001 through CX-007 have bounded remediations recorded in the original register and validated in CI #1063/#1065, with the focused historical replay passing 40/40 comparisons per Node version in CI #1069. Both original reviews (16 Claude findings and seven Codex findings) now form the Phase 1 acceptance register. Reconcile each against current pinned evidence and regression results, record residual limitations and distinguish engineering validation from new independent acceptance. Historical observations remain unchanged. No original finding is closed by this checkpoint.

## Cancellation identity and output finish (CB-13, CB-14)

CI #1291 and #1294 passed all fifteen required branch jobs; CI #1294 reported 528 Node 22 passes, three skips and zero failures. CI #1292 passed all sixteen jobs including package preview, with Runtime at 11,888 archive bytes, 35,674 unpacked bytes, fourteen files and zero installed dependencies. Revision b02f402f was integrated without force. Cancellation now targets only the first structurally valid request admitted for an ID in a session. Duplicate IDs remain subject to the dispatcher rejection and cannot have that error suppressed by a cancellation notification. Numeric and string IDs remain distinct; malformed envelopes do not reserve an ID. The admission set is bounded by the existing 256-frame session limit. The transport also handles the output finish event, including streams without automatic destruction. No change to grants, protocol versions or request budgets is introduced. Three regressions require fresh CI. No original finding is closed by this checkpoint.

## Cancellation validation boundary (CB-13, CB-14)

CI #1295 passed all sixteen jobs including preview packaging; CI #1297 passed all fifteen required branch jobs. Revision c6fa0cfe was integrated without force. CI #1298 was in progress at preparation time. Cancellation no longer bypasses protocol-era, initialization, tool availability or argument validation. A cancelled queued request still receives its fixed protocol error if rejected; a valid cancelled worker request does not invoke the executor or return a result. A valid modern request follows the usual era selection even if cancelled before execution. Cancellation cannot grant access, and output already in flight may still race with cancellation. Two transport regressions require fresh CI. No original finding is closed by this checkpoint.

## Bounded frame assembly (CB-08, CB-13, CB-14)

CI #1298 passed sixteen jobs including preview packaging; CI #1300 passed all fifteen required branch jobs. Revision cad7d874 was integrated without force. CI #1301 was in progress at preparation time. The stdio reader assembles each frame in a reusable 16 KiB buffer. It copies each input fragment once and decodes only the occupied bytes after a newline. The frame, queue and session limits are unchanged; split UTF-8 sequences remain subject to fatal decoding. This removes repeated copying of previously received frame bytes, not allocations made by streams, JSON decoding or workers. Two regression tests cover bytewise fragmentation, exact limits, overflow, incomplete tails and buffer reuse. Fresh CI is required; no end-to-end performance measurement is claimed. No original finding is closed by this checkpoint.

## Replay evidence at CI #1303

CI #1303 (run 48170432566), revision 223e5591b6d4e6f9398603d342c86595c0f05869, passed all fifteen required jobs. Node 22 passed 535 tests with three skips and Node 24 passed 538 tests, with no failures. The original Codex replay passed 40/40 comparisons on each version. On Node 24 the Claude replay retained 63 passes, two partial results and six failures, verified all eight documented residual dispositions, and passed 23/23 adapted CLI/Bridge comparisons in each mode. The unchanged original CLI/Bridge script exited 1 because the B-06 incomplete provider is now rejected. The eight residual dispositions still require maintainer acceptance. Revision 223e5591 was integrated without force; CI #1301 passed all sixteen jobs. The Codex reconciliation is recorded separately. No original Claude finding is closed by this checkpoint.

## Browser reference diagnostic (CB-14)

Main CI #1304 (run 48182902785) passed fourteen jobs but failed the WebKit 26.0 active capability comparison; preview packaging was skipped. The original error did not identify the suite or operation. A failed-job rerun was requested without changing the acceptance criteria. The browser reference now includes the suite identifier and observed operation states in a mismatch diagnostic. No provider behavior, timeout or acceptance condition changed. The cause remains unconfirmed. Fresh CI is required; a passing rerun alone does not establish the original cause.

## Individual reconciliation at CI #1307

CI #1307 (run 48183395581) confirmed 535 Node 22 passes with three skips and 538 Node 24 passes, no test failures, and 41/41 Codex comparisons on both versions. Claude's original Discovery replay retained 63 passes, two partial results and six failures; eight residual dispositions matched and both adapted CLI/Bridge modes passed 23/23. Main CI #1304 passed all sixteen jobs on rerun, but #1307 failed the WebKit job with a native DataError; its other fourteen required jobs passed and preview packaging was skipped on the branch. The original #1304 mismatch and subsequent DataError do not establish a common cause.

| Finding | Disposition | Evidence | Residual limitation |
|---|---|---|---|
| CB-01 | Validated within original scope | FN-01–05 and FN-16–19 pass; G-03 and receiver, mutation and shadowing regressions pass in the current replay or suite. | General dynamic dispatch remains unresolved. |
| CB-02 | Partial; remediation validated in scope | FN-07–15, FN-37 and the cipher, KDF, digest and key-dependent operation regressions pass. FN-06 and FN-36 preserve 3DES rather than conflating it with DES. | Two original discrepancies require disposition; self-inventory and broader dynamic key provenance need additional evidence. |
| CB-03 | Partial; remediation validated in scope | FN-23–27 and JWT defaults, unsigned JWT, allowlists and selected JOSE chain regressions pass; the Codex replay also checks protocol identity. | Open or dynamically mutated JOSE builders and unsupported APIs remain unresolved. |
| CB-04 | Partial; strict gate validated | The adapted original gate comparisons pass in both modes, including unknown and lexical evidence; strict is the default and incomplete coverage remains inconclusive. | Unsupported source can still escape detection; no successful exit proves safety. |
| CB-05 | Validated within original scope | The adapted CLI comparisons and simultaneous definite/possible block regression pass; definite block takes precedence and configuration failures have a distinct code. | Non-gate scan errors retain documented exit 2; clients must interpret command-specific codes. |
| CB-06 | Partial; remediation validated in scope | FN-30–34 pass; explicit exclusions, nested source, mts/cts and unsupported markup regressions pass. OK-24 and OK-28 remain pinned. | Bundler-specific extensionless resolution, richer framework semantics and malformed code remain limited. |
| CB-07 | Partial; remediation validated in scope | FN-35 and FN-38 pass; repeated lexical matches and contextual evidence regressions pass. FP-01/02/04/05 remain pinned. | Comments, strings, declarations and default test-source evidence are retained by design; maintainer disposition and representative precision/recall work remain open. |
| CB-08 | Partial; bounded resource controls validated | Current regressions cover cache eviction, deadlines, source limits and fragmented transport; restricted worker resource references run in the Node jobs. | No hard RSS ceiling or comprehensive comparable performance study; original heavy probes were not rerun by the focused replay. |
| CB-09 | Partial; browser stability open | Explicit DER/P1363, low-S, provider contract and native interoperability regressions pass; adapted B-06 rejects the incomplete provider. Browser tests include non-extractable private keys and SPKI exchange. | WebKit failed twice in distinct runs, including a native DataError in #1307. Trust, rotation, hybrid protocols and artifact negotiation remain outside the validated subset. |
| CB-10 | Validated within original scope | Contextual weak-signature policy, declared families, uncertainty and deterministic overrides pass; adapted G-12/G-13 comparisons pass. | Operator policies remain trusted; rule breadth and application-specific risk decisions are separate. |
| CB-11 | Partial; remediation validated in scope | Current CBOM tests cover cipher sizes, PQ parameter sets, curves, RSA purpose and optional locations; CycloneDX schema job passes. | Unknown parameters, target component identity and broader consumer interoperability remain limited; schema validation is not semantic completeness. |
| CB-12 | Partial; remediation validated in scope | All fourteen named libraries, workspace declarations and unsupported package-manager reporting regressions pass. Historical upstream Bun package-pair and pnpm positive graph comparisons are recorded. | Positive upstream Bun and Modern graph coverage, complete workspace/peer resolution and unsupported formats remain open. |
| CB-13 | Partial; platform controls validated | Filesystem identity and link regressions pass, with focused Windows/macOS lanes and sanitized G-11. MCP registration, cancellation and bounded framing extend the same boundary. | Portable checks are not atomic; concurrent changes, mount aliases and OS isolation remain residual risks. |
| CB-14 | Partial; validation coverage expanded | Current seeded corpus, resource-limit tests, original replays, signature/PQ references, CBOM and official MCP SDK jobs pass. | Coverage-guided fuzzing, broader vectors and real MCP client trials remain open. WebKit recurrence prevents browser acceptance. |
| CB-15 | Validated within original scope | Historical pinned CycloneDX digests and isolated Ajv lockfile address the original concerns; current schema job passes. | Supply-chain controls are not a dependency or workflow security audit. |
| CB-16 | Original license omission corrected; release evidence pending | Apache-2.0 and NOTICE are present; main #1304 rerun passed preview packaging. Private manifests preserve the release gate. | Third-party provenance review and release-specific maintainer authorization remain outstanding. |

The browser reference now records the suite and last operation group on an unexpected failure, with the previously observed active capability states when available. It does not alter provider behavior, accept additional error types, retry operations or weaken assertions. Fresh browser CI is required. No original finding has independent acceptance or final maintainer closure.

## Fixed-width browser reference (CB-09, CB-14)

CI #1308 passed all fifteen required jobs, including WebKit, and the individual reconciliation documentation test. Node 22 passed 536 tests with three skips; Node 24 passed 539 tests, and both passed 41/41 Codex comparisons. Revision 587f6bb4 was integrated without force. The earlier WebKit failures remain unexplained. The browser reference now checks four fixed public Ed25519 vectors, with a control and zero octets at the first byte of the public key, R or S. Node generates the synthetic reference keys from SHA-256 of cryptobridge-browser-fixture-v1: followed by the documented decimal index, then uses native Ed25519 signing; these public test fixtures must never be used as operational keys. Each vector is verified by Node and exercised through native browser SPKI import, export, valid and changed-message verification, and the Bridge separately. The Node fixture test reproduces the public vectors. The browser matrix also runs sixteen independent full samples on WebKit and four on each other engine, preserving failures and requiring every sample and vector to pass. These are bounded diagnostic samples, not retries that discard failures, statistical guarantees or a provider fix. Fresh CI is required. No original finding is closed by this change.

## Native Ed25519 public key import investigation (CB-09, CB-14)

CI #1309 (run 48196972687) passed all sixteen jobs including preview packaging on revision 587f6bb4. CI #1311 (run 48197292571) passed fourteen of fifteen required jobs; WebKit 26.0 failed. Node 22 passed 537 tests with three skips, Node 24 passed 540 tests, and both passed 41/41 Codex comparisons. The fixed public-leading-zero Ed25519 vector was rejected with DataError during SPKI import by both native Web Crypto and the Bridge on WebKit. The other three fixed vectors passed both paths, as did all four vectors on Chromium 141.0.7390.37 and Firefox 142.0.1. Full sample results were 4/4 Chromium, 4/4 Firefox and 15/16 WebKit; sample index 7 failed at Node public key import for Ed25519. These observations establish a reproducible native incompatibility for the tested vector, not that every leading-zero key fails or that all previous failures share a cause. The next diagnostic compares native raw and JWK import for the same public keys, verifies raw and canonical SPKI re-export, and checks valid and changed-message signatures. Node independently derives the raw and JWK representations from the verified SPKI. Alternate-format observations are diagnostic only: the existing required native SPKI, Bridge and full-sample gates remain unchanged. No production workaround, key substitution, algorithm fallback or new dependency is introduced. Generation/signing/verification capability observations do not establish public-key import/export availability. Fresh CI is required. No original finding is closed by this checkpoint.

## Canonical Ed25519 import correction (CB-09, CB-14)

CI #1312 (run 48197946414) reproduced the WebKit 26.0 native SPKI DataError on the fixed leading-zero Ed25519 public key. Native raw and JWK passed all four vectors on all three engines, including byte-preserving raw and SPKI re-export, valid signatures and changed-message rejection. All 24 random full samples passed, but the native SPKI failure still blocked the workflow. Node 22 passed 537 tests with three skips, Node 24 passed 540 tests, and both passed 41/41 Codex comparisons. The proposed Bridge correction accepts only the exact 44-byte Ed25519 SPKI envelope (RFC 8410, OID 1.3.101.112, absent parameters, zero unused bits) and delegates the unchanged 32 public bytes to native raw import. Native SPKI re-export must match exactly. ECDSA P-256 retains native SPKI import. There is no exception-triggered fallback, provider selection, key substitution, signature change or custom cryptographic primitive. Native errors remain errors. The reference retains the original native failure as a distinct known limitation only for the fixed vector, WebKit 26.0, import stage and DataError; native success is also accepted. All Bridge checks, all raw/JWK fixed checks, all full samples and every unexpected native failure remain required. This is an explicit change to the reference gate to distinguish a provider defect from product behavior, not a claim that WebKit itself has been fixed. Fresh CI is required; prior capability mismatch causes remain unconfirmed. Regression coverage includes malformed envelope fields, wrong length, alternate encodings, unchanged bytes, native rejection without retry, changed re-export and exact reference limitation classification. No independent finding closure is implied.

## Packaged Runtime self-inventory baseline (CB-02)

CI #1313 (run 48198573312) passed all fifteen required branch jobs at revision 195efdb18cd30d3226d1196f629da09a6b10e155. Node 22 passed 541 tests with three skips; Node 24 passed 544 tests, with no failures. All four fixed Bridge, raw and JWK vectors passed on each browser engine; the exact known native WebKit 26.0 SPKI DataError remained visible. All 24 full browser samples passed. The revision was integrated without force; main CI #1314 requires separate verification. The next regression builds the private Runtime preview and scans its packaged source, asserting the seven native Node provider call sites, their purposes and unresolved dynamic algorithm evidence, separately from lexical indicators. No runtime dependencies, provider behavior or policy acceptance changes. Fresh CI is required. CB-02 remains partial; this establishes a bounded reference for subsequent dynamic suite attribution work.

## Closed literal suite map evidence (CB-02)

CI #1316 (run 48199493398) passed all fifteen required jobs, including the self-inventory baseline; Node 22 passed 542 tests with three skips, Node 24 passed 545 with no failures or skips. Revision 08992e0e was integrated without force; main CI #1317 requires verification. The new resolver supports a non-exported local const Map with up to sixteen literal entries, one adjacent direct top-level use, and a literal or two-way literal selector. It rejects additional references, duplicate keys, shadowed constructors, unsupported shapes and open selectors. Missing candidate keys retain incomplete evidence. Ordinary built-in behavior is assumed; dynamic helper returns, actual Runtime suite attribution and key provenance remain unresolved. No provider or policy changes. Fresh CI is required.

## Active capability probe diagnostics (CB-09, CB-14)

CI #1319 (run 48201225089) passed all fifteen required jobs at revision b31ae2e79023687dd09f8ee2abada8b9fd36239b. Node 22 passed 545 tests with three skips; Node 24 passed 548 tests with no skips or failures. The literal map regressions passed in both versions. The earlier main CI #1317 failed WebKit 26.0 at sample 6: generation, signing and verification were unknown during the active Ed25519 probe, while the later full suite operation passed. All four fixed Bridge vectors passed; fifteen of sixteen full samples passed. Packaging was skipped. CI #1319 passed all sixteen WebKit samples, which does not establish the earlier cause. Revision b31ae2e was integrated without force.

The optional includeProbeDiagnostics flag adds a probeFailure record only after a failed active probe. It identifies the operation, separates native key generation from Bridge key-contract rejection, and reports a bounded error category or verification mismatch. Unrecognized names become OtherError; messages, stacks and key material are never included. Passive enumeration, default result shape, operation status, provider selection, retry behavior and acceptance criteria remain unchanged. The browser reference enables the flag to retain evidence from the same probe, not from a replacement attempt. Fresh CI is required. No original finding is closed by this checkpoint.

## Native generation investigation (CB-09, CB-14)

Main CI #1320 (run 48201645035) passed all sixteen jobs including preview packaging at revision b31ae2e. CI #1322 (run 48201785787) passed fourteen of fifteen required jobs at revision ab8f8c78. Node 22 passed 548 tests with three skips; Node 24 passed 551 with no failures or skips. All three new probe diagnostic tests passed. WebKit 26.0 passed all four fixed Bridge vectors but failed full sample index 5 during Ed25519 key generation with OperationError, after the active probe had reported all operations available. Fifteen of sixteen full samples passed. This is not the fixed SPKI import failure; a common cause with the earlier capability mismatch is not established. The reference now adds an independent, interleaved native generation experiment after the existing full samples. It calls SubtleCrypto.generateKey directly with non-extractable private keys, 128 observations per suite on WebKit and 16 on each other engine, with ECDSA P-256 as a control. It records every native rejection or returned-key contract mismatch, with bounded error categories and no messages, key material or retry. This is a separate diagnostic dataset, not an acceptance substitute or statistical guarantee. Existing fixed-vector and full-sample gates remain unchanged. A native rejection here can establish a provider-side failure without the Bridge, but does not establish the underlying engine defect. Fresh CI is required.

## Browser generation provenance (CB-09, CB-14)

CI #1323 (run 48203768052) passed all fifteen required jobs at revision 93ba17a13da37ab8eee42817055d6e29322de403. Node 22 passed 551 tests with three skips, Node 24 passed 554 without skips or failures. All 320 native generation observations passed (128 per suite on WebKit and 16 per suite on Chromium and Firefox). All 24 full samples and all fixed Bridge vectors passed. The known WebKit native SPKI DataError remained visible. Native generation failure was not reproduced in this experiment; this does not establish stability or a shared cause. The revision was integrated without force; main CI #1324 requires separate verification. The next reference preserves the installed Playwright package version, declared browser build revision and version from its metadata, observed browser version, CPU architecture and kernel release. The declared revision is not a binary digest or proof of the actual platform-specific executable. WebKit also runs a separate 128-per-suite native generation dataset in a fresh browser context after the existing samples, without claiming a fresh OS process. The original dataset, fixed vectors and full-sample gate are retained. No change to provider code, browser dependencies or acceptance criteria is made. A public WebKit GCrypt source snapshot (1cf1dc67232dca71fe7a7a71a2f6a5ee10d7d47e) contains several generation rejection paths, including exact 32-byte key material checks. Its correspondence to the installed browser is unverified; a width-related defect is a hypothesis, not an established cause. Fresh CI is required.

## Closed helper evidence and native generation reproduction (CB-02, CB-09, CB-14)

Main CI #1324 (run 48204051687) passed all sixteen jobs, including packaging. Its independent native WebKit experiment recorded Ed25519 OperationError at indices 46 and 68 (126/128 successful), while P-256 passed 128/128 and all sixteen full samples passed. This directly reproduces generation rejection without the Bridge; the internal cause remains unknown. The diagnostic observations are separate from the required full-sample gate. CI #1326 (run 48204210754) passed all fifteen required jobs at b6fb40a2: Node 22 passed 553 tests with three skips, Node 24 passed 556 without failures or skips. All 576 native observations passed, including both WebKit contexts, and all full samples passed. WebKit declared revision 2215, version 26.0, Playwright 1.56.1, x64. Revision b6fb40a2 was integrated without force. The closed map resolver now also accepts one adjacent non-exported synchronous function declaration with a single simple parameter and a single return expression that reads the map with that parameter. The call may return a scalar or select one literal record field before or after the helper call. The map, helper and parameter must each have exactly their declaration and one supported use. The existing literal and two-way selectors preserve candidate and missing-key evidence; escapes, mutations, additional statements, optional calls and unknown selectors stay unresolved. This deliberately does not infer the actual Runtime's guarded helper return or method-level key provenance. No provider, policy, dependency or browser gate change. Fresh CI is required.

## Guarded suite helper evidence (CB-02, CB-09, CB-14)

Main CI #1327 (run 48204481967) passed all sixteen jobs including packaging. CI #1329 (run 48204742500) passed fifteen required jobs at a34dc1a0: Node 22 passed 556 tests with three skips; Node 24 passed 559 without skips or failures. All three closed helper test groups passed. Native WebKit Ed25519 generation recorded three OperationError rejections in CI #1327 (two in the used context, one in the fresh context) and one in CI #1329 (used context). Across these two runs Ed25519 passed 508/512 and P-256 passed 512/512 in the WebKit diagnostic datasets. All full browser samples passed. A new context does not eliminate the defect. The internal cause remains unknown. Revision a34dc1a0 was integrated without force. A closed helper can now bind one map lookup to a local const, reject a falsy result with a single throw new Error containing a literal message, and return the same binding or one literal field. Symbol references must exactly match the binding, guard and return; additional statements, alternative returns, custom Error bindings and escaping or mutated values are rejected. Empty scalar values are not attributed in this guarded pattern. Literal missing keys remain unresolved and conditional missing keys retain incomplete evidence. This is a bounded control-flow recognition, not general path feasibility or proof of successful execution. The actual Runtime's purpose-filtered helper and open method selectors remain unresolved. No provider, policy, dependency or browser acceptance change. Fresh CI is required.

## Purpose-filtered suite evidence (CB-02, CB-09, CB-14)

Main CI #1330 (run 48205717871) failed WebKit full samples 0 and 13: both capability comparisons retained the original generate/native/OperationError diagnostic, with unknown downstream states. The independent native experiments passed 249/256 Ed25519 and 256/256 P-256 observations. All fixed Bridge vectors passed; packaging was skipped. CI #1332 (run 48205835045) passed fifteen required jobs at 83d08ab8: Node 22 passed 559 tests with three skips and Node 24 passed 562 without failures or skips. All three guarded helper groups passed. WebKit passed all sixteen full samples, with two separately recorded native Ed25519 rejections (254/256). The revision was integrated without force. The internal provider cause remains unknown. Discovery recognizes a closed two-parameter helper with the exact rejecting condition !suite || (purpose && suite.purpose !== purpose), one local const lookup and a literal nonempty purpose argument. All relevant symbols must match the lookup, guard and return. Flat records may contain null in non-selected fields. A rejected purpose or missing key is retained as unknown; two-way selectors preserve incomplete candidate evidence. Open purposes, altered guards, computed values and missing selected fields remain unresolved. This is not a proof of execution or general control-flow analysis. The actual Runtime method selectors, key provenance and guarded helper reuse remain outside this bounded case. No provider, policy, dependency or browser gate change. Fresh CI is required.

## Closed method suite candidates (CB-02, CB-09, CB-14)

Main CI #1333 (run 48206262174) passed all sixteen jobs including packaging. CI #1335 (run 48206415834) passed all fifteen required jobs at 61810bbd: Node 22 passed 562 tests with three skips and Node 24 passed 565 without skips or failures. All three purpose-filtered helper groups passed. WebKit passed all sixteen full samples and recorded one independent native Ed25519 OperationError (255/256 successful); P-256 passed 256/256. Revision 61810bbd was integrated without force. The internal provider cause remains unknown. The next bounded case recognizes a single synchronous method in a top-level const object (plain or unshadowed Object.freeze), immediately after the closed map and guarded helper. The method has one simple parameter, one local const helper result and one direct return call using a single field of that result as its first argument. The parameter and local result must not escape or be reused. A literal purpose may filter records; omitting the optional purpose argument preserves all eligible records. An open method selector yields only candidate families and always retains incomplete evidence, even for one candidate. Extra statements, multi-method objects, mutation and unknown purposes are rejected. This is not yet the actual Runtime provider, whose shared helper, multi-method object and key checks require additional analysis. No provider, policy, dependency or browser gate change. Fresh CI is required.

## Shared suite method candidates (CB-02, CB-09, CB-14)

Main CI #1336 (run 48207979604) passed all sixteen jobs including packaging. CI #1338 (run 48208216732) passed all fifteen required jobs at c58a743e: Node 22 passed 565 tests with three skips and Node 24 passed 568 without skips or failures. All three closed-method test groups passed. Across these two WebKit runs, independent Ed25519 generation passed 505/512 observations and P-256 passed 512/512. All full samples passed. The seven native OperationError rejections remain recorded. Revision c58a743e was integrated without force. The closed method resolver now accepts up to sixteen uniquely named synchronous methods in one plain or frozen const object. Every method must independently satisfy the two-statement pattern, preserve its parameter and local result without escape, and call the same closed guarded helper. All helper references must correspond exactly to those method initializers and its declaration; the map itself retains the single-use restriction. Each method keeps its own literal or omitted purpose and incomplete candidate set. An unsupported sibling, computed or duplicate name, extra helper reference or mutation rejects the shared group. This is still a bounded synthetic provider pattern, not the actual Runtime: its metadata properties, additional statements, shared key checks and native curve options remain unresolved. No provider, policy, dependency or browser gate change. Fresh CI is required.

## Bounded provider metadata and method parameters (CB-02)

Main CI #1342 (run 48210446409) passed all sixteen jobs including preview packaging. The closed provider pattern now permits literal string metadata alongside the existing methods, within the same sixteen-member limit. It also permits up to eight distinct required named parameters per method, with the selector first and every additional parameter used exactly once as a direct non-selector call argument. Computed metadata, accessors, spreads, duplicate or reserved names, defaults, rest parameters and indirect or repeated argument uses remain unsupported. Candidate sets remain incomplete; this does not resolve the actual Runtime provider's computed metadata, intermediate statements, curve options or key provenance. No Runtime, dependency, policy or browser acceptance change. Fresh CI is required.

## Frozen suite metadata projection (CB-02)

CI #1343 (run 48210962197) passed all fifteen required jobs; revision d470c196 was integrated without force. The closed provider resolver now accepts one bounded suites metadata projection: an unshadowed Object.freeze around a single spread of the same closed map followed by map with a synchronous two-binding arrow callback returning a frozen object containing only the entry id and the record purpose. The map references must correspond exactly to the guarded helper and the projection; callback bindings cannot escape or be reused. Alternate receivers, arbitrary callbacks, extra fields, mutation and unsupported projection shapes remain unresolved. This models a read-only metadata pattern under ordinary built-in behavior, not arbitrary JavaScript execution or the complete Runtime provider. The actual provider's intervening helpers, intermediate statements, curve options and key provenance remain unresolved. Candidate evidence remains incomplete. No Runtime, policy, dependency or browser acceptance change. Fresh CI is required.

## Projection fixture correction (CB-02)

Main CI #1344 (run 48211291904) passed all sixteen jobs including preview packaging. Branch CI #1345 (run 48211410717) passed thirteen of fifteen required jobs; both Node test jobs failed in the new metadata projection fixtures with parse-error instead of parsed, and packaging was skipped. The positive fixture lacked a closing parenthesis, and the unfrozen object negative fixture needed parentheses around its arrow expression. Both are corrected without changing the resolver or expected candidate evidence. A local TypeScript 5.8.3 syntax check accepted thirteen projection expressions in a minimal provider wrapper; this is not the repository test suite. Fresh CI remains required.

## Intervening declarations and immutable field aliases (CB-02)

CI #1346 (run 48211817689) passed all fifteen required jobs after the projection fixture correction; ea271566 was integrated without force. The closed provider pattern now permits up to sixteen intervening non-exported synchronous function declarations or single const declarations initialized with bounded primitive literals between the guarded helper and provider. Existing exact map and helper reference checks still apply, including inside intervening functions. A method may also bind its selected field to one local const identifier used exactly once as the first returned call argument. Other statements, executable initializers, mutable bindings, indirect reads and additional references remain unsupported. The actual provider still requires bigint expressions, curve options and validation-flow analysis. No Runtime, dependency, policy or browser gate change. Fresh CI is required.

## Correlated native curve options (CB-02)

Main CI #1347 (run 48212447982) passed all sixteen jobs including packaging. CI #1348 (run 48212629604) passed all fifteen required jobs; e46b2ce9 was integrated without force. The bounded method resolver now recognizes a local const curve options object selected by the same suite record, in the exact form suite.curve ? { namedCurve: suite.curve } : {}, passed once to a recognized native Node key generation call. Only known curve names from the same record as the ec type contribute P-256, P-384 or P-521 family candidates; missing, unsupported or incompatible curve values remain uncertain. This preserves the correlation between record fields and never asserts an exact algorithm for an open selector. The new regression groups include JS and TS source, unknown curves and rejected option shapes. The actual Runtime still needs intervening bigint expressions and key-validation flow support. No Runtime, policy, dependency or browser acceptance change. Fresh CI is required.

## Bounded BigInt declarations and native generation types (CB-02, CB-09, CB-14)

Main CI #1349 (run 48213062037) passed all sixteen jobs including packaging. Branch CI #1350 (run 48213257783) recorded a native WebKit Ed25519 OperationError during full sample key generation at index 9; the independent dataset recorded 255/256 Ed25519 and 256/256 P-256 successes. Fixed Bridge vectors passed. Node 22 passed; Node 24 was still running when these observations were recorded. The revision was not integrated. The closed provider declaration check now admits a bounded BigInt right shift of a previously accepted local const BigInt binding by a literal decimal count from zero to sixty-four. It recognizes the syntax and binding without evaluating the arithmetic; other operations, coercion, forward references and effects remain excluded. Curve-option attribution also rejects non-ec types outside the supported native generation type set instead of interpreting a curve name as a key type. These changes narrow the remaining gap to the real provider but do not establish key provenance or full Runtime self-inventory. No Runtime, dependency, policy or browser gate change. Fresh CI is required.

## Bounded native KEM key guards (CB-02)

CI #1350 completed fourteen of fifteen required jobs: both Node versions passed, WebKit failed and preview packaging was skipped. CI #1351 (run 48213580563) passed all fifteen required jobs; revision 7fe06f69 was integrated without force. The closed suite resolver now recognizes a bounded native KEM method with a single explicit key-validation helper preceding the returned native call. The helper must reject a non-KeyObject, wrong role or mismatched asymmetric key type, optionally including the exact curve comparison, by throwing a built-in Error. Symbol checks track the selected record, key, role, helper uses and native namespace binding. Only supported ML-KEM types from the selected KEM records contribute incomplete family candidates; this does not establish key generation, import provenance, actual validation of a supplied key or runtime success. The full provider still includes additional byte checks, availability guards and signature branches. No provider, policy, dependency or browser acceptance change. Fresh CI is required.

## Runtime record confinement and KEM availability (CB-02)

CI #1353 (run 48214238546) passed all fifteen required jobs; revision 1d385199 was integrated without force. The bounded KEM method recognizer now permits an exact native availability guard and, for decapsulation, an exact local byte-validation helper. A signature sibling is accepted solely for record confinement when its selected suite is used only by the checked key helper, a literal EC branch comparison, native digest arguments and a local context helper whose record parameter is read only in a single rejecting ML-DSA type comparison. This sibling does not contribute signature candidates or prove key provenance. The packaged Runtime regression now expects incomplete candidate families for its actual generation, encapsulation and decapsulation sites, while all four signature sites remain unresolved. The actual result is pending fresh CI; no provider, dependency, policy or browser acceptance change. Assumptions about ordinary built-in behavior remain in force.

## Bounded native signature branches (CB-02)

CI #1354 (run 48214525154) passed all sixteen main jobs. CI #1355 (run 48214773823) passed fourteen of fifteen required jobs, including both Node versions and the real packaged Runtime regression for generation and KEM; WebKit failed its active Ed25519 capability comparison at full-sample index 3 after a native OperationError. The diagnostic recorded 255/256 Ed25519 and 256/256 P-256 successes. Packaging was skipped and the branch was not integrated. The new bounded signature resolver separates the exact EC branch from its terminal non-EC path. It checks the selected record, key role and curve guard, native call argument identities, byte-validation calls, key reference confinement and the identity-preserving local context helper. For EC, only known curves with supported literal digest fields contribute family candidates; for non-EC, only Ed25519 and supported ML-DSA types with null digest contribute candidates. These are key-family candidates, not digest identities or proof of key provenance, and remain incomplete. The actual packaged Runtime regression now expects candidates at all seven native call sites; this expectation is pending fresh CI. No provider, dependency, policy or browser acceptance change.

## Runtime candidate evidence across modules (CB-02, CB-04, CB-11)

CI #1356 (run 48215511800) passed all fifteen required jobs on revision 819448c6, including both Node versions and the real packaged Runtime regression: all seven native sites retain their expected incomplete candidate family sets. The revision was integrated without force. A new cross-module regression uses the actual packaged provider evidence, with an explicitly scoped report and a test policy that blocks P-256 signatures and ML-KEM decapsulation. It checks that candidate-only blocks do not become definitive blocks, CBOM JSON and XML count the seven unresolved operations without inventing cryptographic assets, Migration retains distinct candidate sets and requires investigation without execution authority, and candidate removal invalidates the bound review and produces a report difference. A separate strict and investigative CLI check uses an unchanged copy of the real provider source and expects inconclusive exit code 2 with two possible blocks. This is an engineering regression, not independent consumer validation or complete key provenance. The new cross-module tests require fresh CI.

## Validated Runtime evidence and unfiltered curve selectors (CB-02, CB-04, CB-11)

CI #1357 (run 48215796170) passed all sixteen main jobs including packaging. CI #1358 (run 48216034241) passed all fifteen required jobs on revision cca3a27b; the integrated Runtime evidence regression confirmed conservative candidate handling in Guardian, CBOM JSON/XML, Migration, review binding, report comparison and both CLI check modes. No candidate was promoted to a definitive cryptographic asset or policy violation. A follow-up review found that the curve-option resolver used correlated record fields only when the selector also had a purpose guard. The resolver now applies the same bounded record and native type/curve checks to single-parameter guarded selectors without a purpose filter. Tests cover JavaScript and TypeScript, invalid combinations, record escapes and mutations. The new correction requires fresh CI; the earlier integration evidence is already validated. No Runtime, dependency, policy or browser acceptance change.

## Grouped candidate evidence in CBOM (CB-11)

CI #1359 (run 48216277553) passed all sixteen main jobs including packaging; CI #1360 (run 48216438781) passed all fifteen required jobs on revision 906a2759, confirming the unfiltered curve correction before integration without force. CBOM now preserves distinct sets of unresolved candidate families grouped by purpose, operation or allowlist role, and incompleteness flag. The additive cryptobridge:candidate-groups property contains deterministic JSON entries with counts, not cryptographic assets, and is shared by JSON and XML export. Default exports reveal no source locations through these groups. Detail is omitted in full with an explicit marker if more than 256 groups or 32 distinct families per group are encountered; existing aggregate counts remain available. New tests exercise real Runtime evidence, group separation, deduplication, order independence, and bounded omission. Fresh CI is required. No Runtime or policy change.

## CBOM detail and agent disclosure boundary (CB-11)

CI #1361 (run 48216794198) passed all sixteen main jobs, including packaging. CI #1362 (run 48216930790) passed nine of fifteen required jobs; both Node test jobs and all four Windows/macOS filesystem jobs failed. Linux Node 24 and Windows Node 22 logs identify the same CBOM executor regression: the new candidate-groups property was rejected by the parent worker response allowlist. Schema and all browser jobs passed; packaging was skipped. The branch was not integrated. The explicitly authorized local MCP CBOM export now removes both new candidate-detail properties from its minimized projection; the ordinary library and CLI JSON/XML exports retain them. Aggregate unresolved and candidate counts remain available through MCP. The parent allowlist, 4096-byte response limit, permissions, and worker isolation are unchanged. Regression tests require successful legitimate export and reject injection of either new property at the parent boundary. This corrects the compatibility regression without expanding the agent disclosure contract. Fresh CI is required.

## Bounded candidate occurrence evidence (CB-11)

CI #1363 (run 48217292638) passed all fifteen required jobs and revision 2da871e1 was integrated without force. Main CI #1364 (run 48217626131) passed all sixteen jobs including preview packaging. The local CBOM now extends candidate groups with optional relative file and line occurrences only when includeLocations is true (the existing CLI location option). It deduplicates locations within each group and preserves separate counts for operations and allowlists. At most 256 distinct group-location pairs are retained across the export; exceeding this limit omits all candidate locations with the cryptobridge:candidate-location-detail marker while preserving groups and counts. Unsafe path shapes are omitted using the same rules as resolved asset occurrences; absent or invalid lines are not invented. These locations are static evidence, not proof of execution, key provenance, or source authenticity. Default exports and minimized MCP responses do not expose these locations. No Runtime, policy or dependency change. Fresh CI is required.

## Candidate location coverage and WebKit evidence (CB-11, CB-14)

Branch CI #1365 (run 48218374215) failed the required WebKit 26.0 browser gate at full-sample index zero: native Ed25519 generation returned OperationError during the active capability comparison. Both independent 128-sample native Ed25519 datasets and both P-256 datasets passed, and all fixed Bridge vectors passed; the full sample result was 15/16. This does not establish the root cause or resolve the previously documented native limitations. The branch was not integrated. The follow-up local CBOM change now includes per-group locationCoverage counts (withLine, fileOnly and omitted) when locations are requested and the detail budget is not exceeded. These counts describe input evidence rows, not unique sites, and sum to the group count even when distinct occurrences are deduplicated. Invalid paths never appear in the output, and an invalid or missing line does not become a fabricated line number. If the global location limit is exceeded, all location details and coverage counts are omitted with the existing marker; default exports and minimized MCP outputs remain unchanged. The coverage counts do not measure scanner recall, source authenticity or runtime execution. Fresh CI is required. No browser gate, retry behavior, Runtime, dependency or policy change.

## Candidate evidence in the CycloneDX interoperability fixture (CB-11)

CI #1366 (run 48218712120) passed all fifteen required jobs, including the WebKit gate; revision 58af6079 was integrated without force. The prior native Ed25519 failure remains unresolved. Main CI #1367 (run 48218982800) was started and its packaging result is pending. The existing pinned CycloneDX schema and CLI job used a fixture without candidate groups. Its native XML projection passed, but the external CLI again produced invalid executionEnvironment xsi:nil elements, so external end-to-end conversion remains unsupported. The expanded fixture now contains six candidate evidence rows across signature, verification allowlist and encapsulation groups, including duplicate locations, missing lines, an omitted unsafe path, an ampersand in a relative path, and both completeness states. It is used by the existing locked schema, CLI validation and independent native XML projection steps without changing their gates. The added regression requires the exact aggregate and grouped evidence, checks escaping and verifies that the projection comparator rejects altered or removed candidate detail. This is a synthetic interoperability fixture, not independent consumer interpretation of the custom properties. No product API, Runtime, dependencies or browser gate change. Fresh CI is required.

## Directional external CBOM conversion validation (CB-11, CB-14)

Main CI #1367 (run 48218982800) passed fourteen of fifteen required jobs; WebKit failed and packaging was skipped. Its shared-context native Ed25519 diagnostic passed 126/128, fresh-context diagnostic 125/128, and P-256 passed 256/256. Full samples passed 15/16 and all fixed Bridge vectors passed. Native Ed25519 generation failed with OperationError; the root cause remains open. Branch CI #1368 (run 48219088344) passed all fifteen required jobs. Its expanded synthetic CBOM fixture passed pinned schema validation, external CLI validation of native JSON and XML, and independent XML projection with 22 components, 75 component properties and seven document properties. The external JSON-to-XML converter still emitted invalid executionEnvironment xsi:nil elements. Revision 31c42c27 was integrated without force; main CI #1369 (run 48219572001) is pending. The next interoperability test adds a distinct native XML-to-JSON conversion using the same pinned external CLI. It validates the resulting JSON and requires exact equality of the existing CBOM semantic projection, including candidate detail. The original JSON-to-XML test and its known-defect reporting are unchanged. Additional negative comparator cases cover missing metadata, duplicated identities and altered algorithm properties. This tests conversion fidelity for a synthetic fixture, not independent interpretation of custom properties or general round-trip support. Fresh CI is required; no product API, Runtime, dependency or browser gate change.

## Pinned external converter loss diagnostic (CB-11, CB-14)

Main CI #1369 (run 48219572001) passed fourteen of fifteen required jobs; WebKit failed and packaging was skipped. Native Ed25519 diagnostics passed 125/128 in the shared context and 126/128 in fresh contexts; P-256 passed 256/256, complete samples 15/16 and all fixed Bridge vectors passed. Branch CI #1370 (run 48219695411) passed fourteen of fifteen required jobs, including WebKit and both Node test jobs, but failed the new external XML-to-JSON comparison. The converted document passed schema validation yet lost occurrence line numbers, added zero classicalSecurityLevel and nistQuantumSecurityLevel fields to previously unclassified algorithm properties, and changed the timestamp representation from fractional-zero seconds to whole seconds. The native JSON/XML projection remains strict and passed. The branch was not integrated. A test-only diagnostic now distinguishes exact conversion from the complete observed defect pattern of the pinned converter: it compares against an independently constructed expected defective projection, rejects any additional or missing differences and reports unsupported rather than passed for that pattern. The strict comparator remains unchanged and rejects the same converted document. Raw converted artifacts are retained, the old JSON-to-XML diagnostic still executes, and external conversion is not a supported workflow. This changes the new external conversion gate to a bounded known-defect diagnostic, not a product acceptance claim; native schema and semantic equivalence and all browser gates remain mandatory. Fresh CI is required.

## Isolated WebKit revision comparison (CB-14)

Branch CI #1371 (run 48220104483) passed all fifteen required jobs. Its external XML-to-JSON diagnostic reported unsupported with 22 removed occurrence lines, 38 added security-level fields and a timestamp format change; the native strict projection preserved 22 components, 75 component properties and seven document properties. The JSON-to-XML defect was also reproduced. Revision 0efa5e36 was integrated without force; main CI #1372 (run 48220397161) is pending. A separate branch-only research workflow compares the unchanged Web Crypto reference suite under Playwright 1.56.1/WebKit declared revision 2215 and Playwright 1.57.0/WebKit declared revision 2227. Both declare WebKit 26.0. The candidate package is isolated from product dependencies and has a pinned lockfile. Its SHA-512 integrity was cross-checked against published lockfiles and is checked against registry metadata before npm ci; the installed manifest and declared browser revision must match before execution. Both jobs use Ubuntu 24.04, Node 24 and the same test code, on separate runners; this is not a same-host controlled experiment. The experimental workflow does not replace the mandatory reference or enter preview packaging dependencies. Neither candidate success nor a single passing sample establishes a fix or authorizes changing the supported browser baseline. No product API, Runtime, production dependency or required CI gate change. Research results are pending.

## WebKit revision comparison results (CB-14)

Main CI #1372 (run 48220397161) passed all sixteen jobs including private preview packaging. Branch CI #1373 (run 48220543397) passed fifteen required jobs and the separate WebKit research run 48220543544 passed both jobs. The original revision 2215 produced 125/128 shared-context and 128/128 fresh-context Ed25519 generations; candidate revision 2227 produced 126/128 in each context. Totals were 253/256 and 252/256 respectively, all seven failures native OperationError. Both passed 256/256 P-256 generations, sixteen complete samples and four fixed Bridge vectors; both reproduced the native public-leading-zero SPKI DataError. Runners used different kernels, so this does not establish a comparative failure rate or a causal explanation. The candidate does not demonstrate a fix; the mandatory browser reference remains unchanged. A versioned transcription of the two job logs records counts, errors, reference identities and runner kernels, with a tested summary that separates required sample success from observed diagnostic failures. The source logs remain authoritative. No change to product APIs, Runtime, dependency budgets, browser acceptance or publication. Fresh CI is required for the evidence checkpoint.

## Runtime candidate location and browser evidence checkpoint (CB-11, CB-14)

Research run 48220928024 (second experiment) completed with one successful and one failed job. Revision 2215 passed 256/256 native Ed25519 generations and 16/16 complete samples. Revision 2227 passed 254/256 native Ed25519 generations and 15/16 complete samples; both native diagnostic failures and the complete sample failure were OperationError. Both passed 256/256 P-256 generations and four fixed Bridge vectors, and reproduced the native leading-zero SPKI DataError. Both runners reported the same kernel version but were separate hosts. Required branch CI #1374 (run 48220928015) also failed the current WebKit gate: 254/256 native Ed25519 diagnostic generations and 15/16 complete samples, with an active capability probe failure. Main remains the previously approved revision 0efa5e36 (CI #1372, sixteen jobs including packaging). The new checkpoint retains the second research log transcription and checks the candidate failure explicitly. It also extends the packaged Runtime self-inventory regression: all seven candidate operations must retain their exact source file and line in opt-in CBOM groups, with per-group location coverage, unchanged default privacy, deterministic ordering and equivalent JSON/XML output. The CLI test compares its default and opt-in JSON/XML exports of the real provider check report against the library exports. No candidate becomes a confirmed asset. No production API, Runtime, dependency or mandatory gate change. Fresh CI is required.

## Runtime CBOM export coverage regression (CB-11)

Branch CI #1375 (run 48221262861) passed thirteen of fifteen required jobs, including all three browsers, but both Node test jobs failed the same new Runtime self-inventory CLI assertion: CBOM returned exit 2 instead of 0. Node 22 recorded 601 passed, one failed and three skipped; Node 24 recorded 604 passed and one failed. Packaging was skipped. The fixture has no root package.json; the check command deliberately ignores that inventory notice for source-only analysis, while CBOM export preserves incomplete inventory coverage and returns 2 with its output. The regression now checks all four CLI export combinations against native library output both without a manifest (exit 2 and explicit incomplete coverage) and with a minimal dependency-free manifest (expected exit 0 for export only). Both policy modes must remain inconclusive with seven unresolved operations and the same two possible policy blocks in both scenarios. No product behavior, privacy default, Runtime, dependency or CI gate changes. Fresh CI is required; main remains at 0efa5e36.

## Runtime migration decision evidence (CB-11, CB-14)

Branch CI #1376 (run 48222320313) passed all fifteen required jobs. Node 22 passed 602 tests with three skips; Node 24 passed all 605 tests. The real Runtime inventory regression passed with both manifest conditions and all four CLI exports; the required browser jobs passed. WebKit revision 2215 still recorded one native Ed25519 OperationError (255/256), while P-256 passed 256/256, complete samples 16/16 and fixed Bridge vectors 4/4. The known leading-zero public SPKI DataError remains. Revision 78173e2 was integrated into main without force after verifying ancestry and the expected main revision. Main CI #1377 (run 48222598850) is pending, including packaging. The next regression extends the real CLI check report through Migration snapshot, decision and minimized summary APIs for both manifest conditions. It requires rejection of recommend-review even with all four reference kinds, a persisted non-authorizing deferral, seven investigation groups and two possible policy blocks, stale status after candidate evidence changes, invalid status after forged authorization, and an unavailable summary after worklist tampering. The 4096-byte summary must omit project paths, policy and scanner identifiers, reviewer metadata and artifact identifiers. This checks metadata handling only; artifact contents, reviewer identity, authentication, actual key migration and MCP transport are not validated by this test. No production API, Runtime, dependency or required gate changes. Fresh CI is required.

## Runtime evidence through local MCP (CB-11, CB-14)

Main CI #1377 (run 48222598850) passed all sixteen jobs including private preview packaging. Branch CI #1378 (run 48222743252) passed all fifteen required jobs: Node 22 passed 602 tests with three skips, Node 24 passed 605 tests, including real Runtime decision and summary evidence. WebKit native Ed25519 generation passed 252/256, P-256 256/256, complete samples 16/16 and fixed Bridge vectors 4/4; the known SPKI limitation remains. Revision 9df02a55 was integrated without force; main CI #1379 (run 48223365738) is pending. The next regression sends the real CLI check reports, with and without a manifest, through a separate local MCP stdio process using both the legacy 2025-11-25 and modern 2026-07-28 envelopes. It requires the minimized Migration summary to match the library, operator-policy re-evaluation to retain seven unresolved operations and two possible blocks, and explicitly granted CBOM export to preserve aggregate uncertainty and coverage without candidate groups or locations. A registered report without CBOM permission and an unknown report must remain unavailable. Worker response limits, non-authorizing flags and omission of project paths, reviewer identifiers and evidence digests are checked. These are transport regressions, not proof of source authenticity, artifact validity or independent client acceptance. No production API, Runtime, dependency or gate changes. Fresh CI is required.

## Native generation parameter research (CB-14)

Main CI #1379 (run 48223365738) passed all sixteen jobs including private preview packaging. Its mandatory WebKit reference passed 16/16 complete samples and four fixed Bridge vectors, despite one native Ed25519 generation error (255/256); P-256 passed 256/256. Branch CI #1380 (run 48223581297) passed fourteen of fifteen required jobs, including both Node suites (602 passes with three skips on Node 22, 605 passes on Node 24) and the real MCP transport regression. WebKit failed: native Ed25519 254/256, P-256 256/256, complete samples 15/16 and fixed Bridge vectors 4/4. The active capability probe reported unknown after a native OperationError. The branch was not integrated. A separate research step now compares four native generation conditions (Ed25519 and P-256, extractable false and true) on each pinned WebKit revision. In two new contexts per browser it interleaves 256 calls per condition, rotating the order across rounds. It checks the key contracts and records only counts, indices and bounded error categories; generated keys are ephemeral and never exported. Extractable true is a diagnostic control, not a product recommendation or change to private key handling. The research jobs run on separate hosts for each revision, so comparisons within a context are more controlled than cross-revision comparisons. Completion of observation does not establish supported operation or waive the mandatory browser suite. No retries, product changes, production dependencies or acceptance gate changes. Fresh CI and research evidence are required.

## Native generation parameter evidence (CB-14)

Branch CI #1381 (run 48224030653) passed all fifteen required jobs; Node 22 passed 603 tests with three skips, Node 24 passed 606 tests, including the real MCP regression and the parameter experiment unit test. WebKit required samples passed 16/16, fixed Bridge vectors 4/4 and both diagnostic algorithms 256/256; the native SPKI DataError remained. Revision 21ad3f0 was integrated without force; main CI #1382 (run 48224269310) has not yet been fully verified. Research run 48224030656 completed both jobs and all 4096 observations. Revision 2215 passed 508/512 non-extractable and 505/512 extractable Ed25519 generations; revision 2227 passed 510/512 and 509/512 respectively. All four P-256 conditions passed 512/512 each. All sixteen failures were native OperationError; none was a key-contract mismatch. The experiment rejects the hypothesis that failures occur only with non-extractable keys, but does not establish a causal effect of extractability or a comparative failure rate across separate hosts. No change to private key handling, reference identity, or acceptance gates. A versioned transcription retains the original log rows and job identifiers; a strict research-only summary checks context and condition completeness, counts, unique in-range failure indices and error categories. The source logs remain authoritative. Fresh CI is required.

## Consolidated Phase 1 dispositions

CI #1382 (run 48224269310) passed all sixteen main jobs, including private preview packaging and the integrated Runtime/MCP regressions. Runtime footprint was 16,404 compressed bytes, 49,296 unpacked bytes and zero installed external dependencies. CI #1383 (run 48224395999) passed fifteen required jobs: Node 24 608/608 and Node 22 605 passes, three skips, zero failures. The original Claude Discovery replay recorded 63 PASS, two PARTIAL and six FAIL; all eight historical residual dispositions matched. Adapted CLI/Bridge comparisons passed 23/23 in each mode on Node 24. Codex replay passed 41/41 on both Node versions. The mandatory WebKit suite passed 16/16 complete samples and four fixed Bridge vectors, but the diagnostic recorded one native Ed25519 OperationError (255/256) and the known SPKI limitation. Revision 545779a was integrated without force; main CI #1384 (run 48224763404) is pending verification. The consolidated register preserves all 23 original finding identifiers, the bounded evidence, residual risks and pending owner and independent acceptance; it does not assert final closure. A checkout-only regression checks completeness against the original reports. Original reports and probes are unchanged.

The current machine-readable register is [phase-1-dispositions.json](phase-1-dispositions.json). Public engineering dispositions are in the [research documentation](../doc/research.html#phase-1-dispositions).

## Package documentation link regression

CI #1384 (run 48224763404) passed all sixteen main jobs including packaging. Branch CI #1385 (run 48225107981) passed thirteen of fifteen required jobs, including all browser, schema, reference and platform jobs. Node 24 passed all 609 tests; Node 22 passed 606 tests with three skips. Both test jobs nevertheless failed the original Codex replay at CX-006:toolkit (40/41 comparisons each). The newly introduced README relative link points to reviews/phase-1-dispositions.json, which is deliberately outside the package files allowlist. The README now uses an explicit repository URL for the research-only record and retains the local HTML link to the individual dispositions. A focused regression checks the link and local anchor, and that research files remain outside the allowlist. The original package-file-list checker is unchanged; it uses npm pack dry-run, not an installed archive, and does not verify external URLs. CX-006 is temporarily partial pending fresh replay; the earlier eleven bounded dispositions were historical as of CI #1383. The branch was not integrated. WebKit passed 16/16 mandatory samples and four fixed Bridge vectors, with native Ed25519 252/256 and P-256 256/256; the native SPKI limitation remains. No production code or dependency changes.

## Key lifecycle reference requirement and CX-006 recovery

Branch CI #1386 (run 48225474976) passed all fifteen required jobs: Node 24 passed 610/610 tests, Node 22 passed 607 with three skips, and Codex replay passed 41/41 on each Node version. CX-006 recovered bounded engineering validation, including the package-file-list replay. Revision 470b444 was integrated without force. Main CI #1387 (run 48225807188) is pending verification, including packaging. The Migration worklist already requires key lifecycle review, but the recommendation gate previously required only three of the four supported artifact kinds. The tightened eligibility rule now requires all four for recommend-review. It rejects each omitted kind, including digest-consistent earlier records missing key lifecycle evidence at the same snapshot. Deferral and request-changes remain non-authorizing and may have empty references. The current snapshot and record schemas and hash domains are unchanged; this is an intentional tightening of recommendation eligibility, not proof of artifact contents, reviewer identity or execution authorization. Fresh CI is required. No Runtime, dependency or phase changes.

## Migration decision states through local MCP

Main CI #1387 (run 48225807188) passed all sixteen jobs including private preview packaging. Branch CI #1388 (run 48225999888) passed all fifteen required jobs: Node 24 611/611, Node 22 608 passes with three skips, and the stricter four-reference recommendation test passed on both versions. WebKit complete samples passed 16/16 and fixed Bridge vectors 4/4, while native Ed25519 generation passed 254/256 and P-256 256/256. The known native SPKI limitation remains. Revision 42200b4 was integrated without force; main CI #1389 (run 48226266787) awaits verification. A real stdio regression now prepares five registered reports with a current recommendation, a digest-consistent legacy recommendation lacking key lifecycle evidence, forged execution authority, stale evidence and no decision. All three supported protocol revisions must return the same minimized status as the library with no approval or execution authority and a 4096-byte limit. Source paths, reviewer metadata, artifact identifiers and hashes, and snapshot and record digests must not be exposed. This is a transport consistency test, not reviewer or artifact authentication, live source revalidation or independent client acceptance. No production API, Runtime, dependency or acceptance gate changes. Fresh CI is required.

## Explicit migration inventory evidence

Main CI #1389 (run 48226266787) passed all sixteen jobs including private preview packaging. Branch CI #1390 (run 48226363878) passed fourteen of fifteen required jobs. Node 24 passed 612/612 and Node 22 passed 609 with three skips, including the five-state MCP transport regression on three protocol revisions. WebKit failed the mandatory full-sample gate: 15/16 complete samples, four fixed Bridge vectors passed, native Ed25519 254/256 and P-256 256/256. The native OperationError at sample 15 left active capabilities unknown. The branch was not integrated. The worklist previously treated any truthy inventory as present, even when dependencies, resolved and warnings were absent. The review now requires all three own array fields; missing collections retain the existing missing-dependency-inventory reason and prevent recommend-review. Explicit empty arrays remain acceptable; this structural check does not prove inventory completeness, validate every entry, or authenticate the report. Tests cover missing and null collections, recommendation rejection, non-authorizing deferral, and a sixth real MCP fixture reporting investigation-required across all three revisions. No new reason codes, schema, Runtime, dependency or mandatory gate changes. Existing snapshots whose review state changes must be prepared again from the original evidence, with human review. Fresh CI is required.

## Upstream WebKit leading-zero correction candidate

Branch CI #1391 (run 48227241086) passed fourteen of fifteen required jobs. Node 24 passed 614/614, Node 22 passed 611 with three skips; the six-state MCP regression and explicit inventory collection tests passed. WebKit failed at full sample 2 during native key generation, after a successful capability probe. Native Ed25519 passed 252/256, P-256 256/256, complete samples 15/16 and fixed Bridge vectors 4/4. Main remains 42200b4. Source investigation identified WebKit bug 307095 and upstream commit e6eb9ebd41d6a54df8db2dc86603c3a8139abf5b (323215@main, 2026-10-09): the old GCrypt MPI conversion strips leading zero bytes, shortening generated and imported keys. The fix preserves 32-byte key material and checks SPKI length before padding. The old Playwright 1.56.1 base db897909f7c31d9b38793374c66427b6a4cb3dd3 contains the old conversion; so does the inspected 1.65.2 base 5b391e6d3b14d549908dad2c6695999291313f30 and its bootstrap patch does not mention the fix. The inspected WebKitGTK 2.54.3 tag contains the corrected conversion. Debian 13 distributes WebKitGTK and WebDriver version 2.54.3-1~deb13u1. A separate candidate workflow tests those exact packages using W3C WebDriver, reusing the existing browser checks and fixed vectors, requiring all 16 full samples, all four native and Bridge fixed vectors, and all 4096 native generation observations to pass. It uses no retries of cryptographic operations, no browser sandbox bypass, no private key export, and no changes to the mandatory Playwright gate. Package versions and the resolved Debian image digest are recorded; transitive system packages are not yet locked and container browser execution may be blocked by sandbox constraints. The source correspondence is strong evidence for the upstream cause, not yet a verified fix in our CI. Fresh candidate and required CI are needed before changing the reference.

Upstream: [WebKit bug 307095](https://bugs.webkit.org/show_bug.cgi?id=307095), [source correction](https://github.com/WebKit/WebKit/commit/e6eb9ebd41d6a54df8db2dc86603c3a8139abf5b), [Debian package](https://packages.debian.org/trixie/webkitgtk-webdriver).

## Patched WebKitGTK container identity preflight

CI #1392 (run 48227974406) passed all fifteen required jobs: Node 24 passed 615/615 tests, Node 22 passed 612 with three skips, both Codex replays passed 41/41, and the six-state MCP regression and strict patched-evidence gate unit test passed. The old WebKit reference passed 16/16 full samples and four fixed Bridge vectors, with native Ed25519 253/256, P-256 256/256 and the known leading-zero SPKI DataError. The separate Patched WebKitGTK research run 48227974551 successfully installed Debian packages webkitgtk-webdriver and libwebkit2gtk-4.1-0 at 2.54.3-1~deb13u1, but D-Bus failed before the browser started because numeric runner UID 1001 had no matching passwd entry. No candidate cryptographic observations were produced. The research image now creates a named non-root reference account with the runner UID/GID and a writable private home; the image defaults to that account. The base is pinned to the previously resolved Debian digest sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0. A preflight checks non-root identity, writable home and D-Bus startup. The build context is limited to reference/browser. Network isolation, dropped capabilities, no-new-privileges, read-only checkout mount and all cryptographic acceptance checks are unchanged. Transitive system packages remain recorded but not fully locked. The candidate uses Debian Node 20 for this isolated interoperability experiment, not as an expansion of supported production Node versions. Main remains 42200b4; the candidate infrastructure has not yet been validated.
