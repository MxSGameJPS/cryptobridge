# CryptoBridge

**Cryptographic agility and migration research framework for JavaScript and Node.js.**

![Status](https://img.shields.io/badge/status-research%20preview-orange)
![Version](https://img.shields.io/badge/version-0.1.0-blue)
![Node.js](https://img.shields.io/badge/Node.js-22%2B-green)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue)](LICENSE)

[Documentation](doc/index.html) · [Architecture](doc/architecture.html) · [Research](doc/research.html) · [Roadmap](doc/roadmap.html) · [Security](doc/security.html)

## Motivation

Cryptographic standards evolve. Software must be capable of responding to changes in algorithms, protocols and security requirements without unnecessary architectural disruption.

CryptoBridge is a research and engineering initiative to make cryptographic discovery, policy evaluation and migration planning more accessible, transparent and reproducible.

Its purpose is not to invent cryptographic primitives or claim that any particular standard has been broken. It explores how applications can prepare for cryptographic change using established standards and independently reviewed implementations.

## Current capabilities

| Module | Research preview |
| --- | --- |
| Scanner | Lexical indicators, selected ESM, CommonJS (including inline require), literal awaited imports, bounded receiver aliases and Web Crypto calls, and explicit local constant imports, bounded helpers, wrappers, configuration reads and limited string-assignment flow including simple if/else joins and direct local configuration field writes through bounded const alias groups and simple conditional joins across validated aliases and explicit possible-algorithm evidence with bounded string composition and helper propagation; selected Node cipher, KDF, signature, key-agreement and KEM calls with distinct legacy cipher families; JWT signing defaults, explicit unsigned configuration and selected jose signing/import/verification calls, including bounded single-use local signing builders |
| Inventory | 39 named package indicators, root/workspace declarations, supported npm lockfile links and shortest dependency traces; partial Yarn Classic, Yarn Modern v8, pnpm v9 and Bun text v1 package-version evidence; unsupported lockfiles reported |
| Policy | Versioned review classifications and explicit custom policies |
| Migration | Evidence-based review worklists; approval required |
| Providers | Runtime enumeration and experimental native cryptographic suites |
| Bridge | Explicit suite allowlist and separate signature/KEM operations |
| Laboratory | Local round trips, per-operation timing statistics and RFC 8032 tests |
| CLI | JSON reports, policy checks, report comparison and partial CycloneDX CBOM export in JSON and XML |

## Getting started

Requires Node.js 22 or newer. From the repository root:

```bash
npm ci --ignore-scripts
npm test
npm run scan -- scan .
npm run scan -- plan .
npm run scan -- capabilities
npm run scan -- lab 5
node packages/cli/index.js benchmark 100 20 3 1024 > benchmark.json
npm run scan -- check . --policy policies/example.json --strict
```

Replace the scan, plan or check target with your project directory. Use an explicit policy for check; example.json is illustrative, not a universal security policy. Reports are advisory and read-only. Findings are not confirmed vulnerabilities, and an empty report is not proof of security.

For the benchmark, use Node.js 24 with post-quantum support. Its raw samples and process metrics follow the [benchmark protocol](doc/research.html); the CI smoke workload is not a performance baseline.

## CBOM evidence

CycloneDX 1.6 exports distinguish known algorithm parameters, purposes and verification allowlists. Source locations are private by default (`--include-locations` opts in), and optional `--document-metadata` adds a UUID and export timestamp. Unknown operations are summarized separately. The default export remains deterministic; family-only references from earlier previews have changed.

## Contextual policy

Base policy 0.6.0 blocks MD5 and SHA-1 in recognized signature and verification contexts, and unsigned JOSE configuration. Generic hashes remain reviewable. Advisory family risk is separate from action. JSON policies can declare custom families explicitly and set contextual rules; an explicit family status replaces its inherited contextual rules, then custom rules take precedence. Policy extensions do not add scanner recognition.

## Experimental provider

ECDSA defaults to DER. Explicit `ieee-p1363` encoding is supported, with opt-in `lowS: true` for canonical signatures in that encoding. Bridge validates custom provider contracts and basic outputs without certifying provider trust. Native keys are exportable; key lifecycle and protocol authentication remain caller responsibilities.


The native provider exposes Ed25519, ECDSA P-256/SHA-256, ML-DSA-65 and ML-KEM-768. The post-quantum suites require a Node.js build that supports the corresponding operations; use Node.js 24.7 or newer within the Node 24 series for both. There is no automatic fallback. The laboratory performs local round trips. Separate tests use two RFC 8032 Ed25519 vectors and cross-API checks with Node Web Crypto; CI additionally checks pinned NIST ACVP key-generation samples across all six ML-DSA and ML-KEM parameter sets, comparing public keys on both backends, expanded private keys on Noble and native seed round trips. These additional parameter sets are laboratory-only. A separate harness checks interoperability in both directions. The expanded operation harness selects 195 cases across all six parameter sets: deterministic signature generation on Noble with native verification, signature verification and decapsulation on both backends, and deterministic encapsulation on Noble. Fifty cases overlap the earlier operation harness. The reference harness requires Node.js 24.15 or newer in the Node 24 series, subject to build support. Consult the individual workflow results; this is not ACVP certification. No application protocol, key storage or migration of existing keys is implemented.

## Vision

The proposed framework comprises Discovery (inventory and evidence), Guardian (versioned security policies), Bridge (reviewed provider abstraction and supervised transitions), and Laboratory (interoperability, test vectors and reproducible benchmarks).

Broader semantic analysis, broader dependency resolution, external CBOM interoperability, additional cryptographic adapters, broader known-answer tests, additional provider integrations and independent review remain future milestones. See the [roadmap](doc/roadmap.html).

## Discovery scope

Source reads verify canonical scope, directory identity and file metadata before and after bounded reads. CLI errors omit raw exception messages and absolute input paths. This mitigates filesystem races but is not a sandbox; use stable isolated snapshots for untrusted projects. Focused filesystem tests are configured on Windows and macOS in addition to Linux.

JavaScript and TypeScript source extensions include `.mts` and `.cts`. Nested source directories named `dist` or `coverage` are scanned; exclusions are listed by relative path. Markup has lexical coverage plus restricted semantic extraction of standalone scripts and a single script or frontmatter block beside passive Vue, Svelte or Astro markup. Dynamic templates, multiple scripts and broader framework semantics remain unsupported. The restricted Vue, Svelte and Astro extraction now accepts unique quoted class, id, title, role and aria-label attributes on the existing passive tag allowlist, with values limited to 512 characters and at most 16 attributes per tag. Vue accepts script setup before or after an explicit js/ts lang attribute; setup is not accepted on Svelte or HTML scripts. Directives, event handlers, interpolations, entity references, unknown attributes, duplicate attributes and ambiguous script boundaries remain unsupported. Source positions are preserved and all framework files still report partial coverage. CI #1072 passed all ten validation jobs, with 317/317 tests on Node 24, 314 passes and three skips on Node 22, and 40/40 Codex replay comparisons on each version. Integrated commit 9a85cda without force. CB-06: Discovery can retain one supported Vue or Svelte script beside a single trailing style block with unadorned style tags or Vue's literal scoped attribute. The style body is opaque, not parsed as CSS, and limited to 65,536 code units without angle brackets or NUL. External styles, preprocessors, module styles, additional style blocks, ambiguous nesting and dynamic templates remain outside the subset. Source offsets and lexical observations remain intact. Guardian still treats these files as incomplete in both modes; definite blocked operations take precedence. CI #1075 passed all ten validation jobs: 320/320 Node 24 tests, 317 Node 22 passes with three skips, and 40/40 Codex replay comparisons on both versions. Integrated c9d2d53 without force. Configuration formats have lexical-only coverage, and unreviewed source formats make `check` inconclusive. Use `--exclude relative/path` or `--no-include-tests` for a deliberate, reported scope reduction. Lexical occurrences are counted and classified by context and file role; they do not prove cryptographic execution. Successfully parsed JavaScript and TypeScript also receive bounded recovery of exact algorithm names in Unicode- or hexadecimal-escaped string literals and untagged no-substitution templates, under the same evidence limits. Semantic attribution omits unselected simple expression arms of literal-boolean if statements while retaining lexical evidence; other control flow remains conservative. Guardian and migration worklists correlate lexical indicators with definite static evidence by file, line and family; independent indicators, comments and declaration-file findings remain visible. This line-level heuristic is not token-level attribution.

Discovery also uses a cooperative, configurable time budget (`--max-duration-ms`, default 30000). Run `node scripts/discovery-resources.js` from a checkout for fresh-process resource measurements and deterministic cache/evidence assertions. The traversal entry ceiling defaults to 50,000 and can be lowered with `--max-entries` or `maxEntries` in the library API. An independent 50,000-entry directory enumeration ceiling (`--max-enumerated-entries` or `maxEnumeratedEntries`) limits buffered listings; incomplete directory listings are discarded to preserve deterministic processing. Exhaustion is reported explicitly and cannot pass the policy gate without a conclusive result. External process isolation is still necessary for hard memory and time limits.

## Adversarial validation

CI includes seeded semantic regressions, scanner boundary tests and pinned Wycheproof Ed25519 and P-256/SHA-256 DER verification vectors. CycloneDX schema inputs are pinned by revision and SHA-256; Ajv and its transitive dependencies are isolated in `reference/schema` with a committed lockfile. Independent CycloneDX CLI and XML readback checks remain required. These are research tests, not certification.

The original Claude Discovery and CLI/Bridge probes can be revalidated with `node scripts/revalidate-claude.js ./review-output`; CI records their results, including explicitly adapted strict mode and provider rejection handling. Selected crypto-js/node-forge calls and restricted embedded scripts are supported with incomplete framework coverage.

Guardian `check` now defaults to strict uncertainty handling. Use `--investigative` explicitly for the previous behavior. The checkout-only `scripts/isolated-check.js` adds subprocess time/output limits and a V8 heap ceiling (not a hard total memory limit). Named literal re-exports, restricted enums, unambiguous TypeScript extension substitution for named imports and re-exports, and npm shrinkwrap v2/v3 are supported within documented limits. Extensionless relative native ESM imports remain unresolved; bundler-specific resolution is not inferred. Yarn Classic v1, Yarn Modern lockfile v8, pnpm v9 and Bun text v1 extraction are limited to selected package-version evidence, separately reported from npm placement; coverage remains partial. Classic v1 and Modern v8 can additionally provide bounded root-manifest-to-lockfile selector traces in inventory.lockfileGraphs. Modern traces normalize supported npm root ranges and exclude peer, conditional and ambiguous records. These are not installed paths, verified semver resolution or complete dependency graphs. The pnpm package reader uses top-level packages keys; a separate partial graph follows plain exact-version snapshots matched to root importer and manifest declarations. Unsupported overrides, patches and hooks disable pnpm tracing. Bun text v1 can additionally trace flat unambiguous exact stable-version requests when the root workspace declarations match the root manifest; nested names, peer/conditional metadata and unsupported root configuration are excluded. All non-npm graphs remain partial. CI includes pinned upstream Yarn Classic, Yarn Modern, pnpm and Bun lockfile reference checks and a test against the committed Noble post-quantum npm lockfile. CI also compares Classic selector traces with the original manifests and lockfiles of Yarn 1.22.22 (override rejection) and Webpack 4.46.0 (four expected record paths). The Modern reference also checks override rejection with the original Berry manifest and a positive path using a synthetic control manifest against its unchanged lockfile. The positive pnpm reference uses original Unstorage 1.16.0 inputs and checks a selected transitive crypto-js path, preserving separate indicators for excluded records. See the research documentation for their scope and acceptance criteria. Discovery also retains explicitly declared literal RSA generation modulus lengths for selected Node and Web Crypto calls; CBOM separates those configurations without claiming key validity or security strength.

## Community and responsible research

Researchers, developers and security professionals are invited to examine the design, identify limitations and suggest improvements. See [contribution guidance](doc/contributing.html) and [responsible disclosure](doc/security.html). Contributions must comply with Apache-2.0 and preserve third-party notices. Contributors should disclose relevant AI assistance and confirm their authority to submit changes.

## Project status

**Experimental research preview. Not independently audited or production ready.** Automated tests run on GitHub Actions for Node.js 22 and 24. Consult the workflow results for the revision under review. The npm package is not published. The main-branch pipeline builds and smoke-tests a preview archive, then retains it as a GitHub Actions artifact only after all required jobs pass. The project is licensed under [Apache-2.0](LICENSE); see [NOTICE](NOTICE) for attribution. npm publication remains disabled by private package manifests. Before every npm publication, explicitly request Saulo Pavanello's approval for the exact package names, versions, tags, revision and preview archive digests; do not publish or remove private flags before that specific approval. See the [publication approval rule](doc/roadmap.html#npm-publication-approval). The first JavaScript release is planned after Phase 1 acceptance and explicit maintainer authorization, before Phase 2 starts with Python. Phase 2 requires separate explicit authorization from Saulo Pavanello; Phase 1 completion, npm release approval, publication and general continuation instructions do not authorize Phase 2. Until then, development remains in Phase 1. See the [Phase 1 acceptance gate](doc/roadmap.html#phase-one-acceptance). Licensing is not a security certification.

## Português

O CryptoBridge é uma iniciativa de pesquisa e engenharia voltada à agilidade criptográfica. Seu objetivo é facilitar a identificação de tecnologias criptográficas, a avaliação de políticas e o planejamento de transições seguras, sem substituir automaticamente algoritmos ou chaves.

A versão atual é experimental. A proposta de longo prazo inclui descoberta semântica, inventário padronizado, abstração de provedores e validação de interoperabilidade. Toda a documentação técnica oficial está organizada em [HTML na pasta /doc](doc/index.html).

## Founder and maintainer / Idealizador e mantenedor

**Saulo Pavanello**  
**Software Engineering student / Estudante de Engenharia de Software**  
[GitHub — MxSGameJPS](https://github.com/MxSGameJPS)

*Build software prepared for cryptographic change.*

Selected Ed25519 and ML-KEM operations now retain algorithm evidence from bounded literal synchronous key generation. Other key sources remain unresolved. Branch CI #972 passed; combined validation remains pending.

Selected generated-key operations also support one single-use local const key alias; ambiguous ownership and key roles remain unresolved.

A single-member const object destructuring directly initialized by supported literal synchronous key generation can also retain the key role and algorithm. Renamed bindings are supported; defaults, rest, computed names, multiple members and shared or captured bindings remain unresolved. This extension awaits combined CI validation.

Bounded generated-key attribution extends to ML-DSA-44, ML-DSA-65 and ML-DSA-87 for explicit null-digest Node signing and verification, preserving parameter sets. The existing key-role and ownership restrictions apply. This is static source evidence, not proof of execution or key validity. CI #975, #976 and #977 validated the preceding revisions; this extension awaits its own CI.

The bounded generated-key recognizer now accepts a destructuring declaration containing both distinct public and private key members. Each attributed identifier must independently satisfy the existing scope and single-use checks. Duplicate roles, defaults, rest and unknown properties remain excluded. This supersedes the earlier single-member restriction; combined CI is pending.

Generated-key destructuring also follows a bounded single-use local constant pair initialized by a supported literal synchronous generation call. Mutable, escaped and chained pair references remain unresolved. CI #978 and #979 validated preceding revisions; the new extension requires combined validation.

The scanner can follow one Node createPublicKey conversion from a supported, statically attributed generated private key to a public-key operation. A single-use local result alias is supported. External key material, createPrivateKey imports, nested conversions and incompatible roles remain unresolved. This is source attribution only; the new extension awaits CI.

Null-digest signature attribution now accepts an explicit single-property key options object, directly or through a bounded local constant. Additional properties, computed names, getters, spreads and escaped objects remain unresolved. This covers source evidence rather than execution validity. CI #983 and #984 validated preceding revisions; the new extension awaits CI.

Signature options now support the JavaScript shorthand form { key } when the underlying local value satisfies the existing bounded ownership and key-role checks. The checker resolves the value symbol rather than the property symbol. Mutable, shared and unknown values remain unresolved. The preceding revision passed CI #985 and #986; this extension awaits CI.

Generated-key attribution now treats up to eight nested parentheses around a key expression as transparent syntax, retaining the existing role and ownership checks. Deeper expressions remain unresolved. CI #987 and #988 validated the preceding revisions; the new extension awaits CI.

Generated-key attribution now recognizes TypeScript type assertions, non-null assertions and satisfies expressions within the existing eight-wrapper budget. Only the underlying expression supplies algorithm evidence; annotations cannot establish key provenance. CI #989 and #990 validated the preceding revisions; this extension awaits CI.

Signature options now reuse bounded expression normalization for the argument and single-use local initializer, covering parentheses and erased TypeScript wrappers around the options object. Existing property and ownership restrictions remain; the limit is eight wrappers per normalization. CI #991 and #992 validated preceding revisions; this extension awaits CI.

Generated-key attribution now considers both alternatives of one conditional expression, directly or through a single-use local constant. Both alternatives must establish the same exact key type and required role; differences in parameter sets or unknown provenance prevent attribution. Nested conditionals and composition with public-key derivation are not resolved. The condition itself is not evaluated. CI #993 and #994 validated preceding revisions; this extension awaits CI.

The conditional key analysis now supports up to three nested conditional levels (at most eight terminal alternatives). All alternatives must establish the same exact key type and role; an unknown or different leaf prevents attribution. This supersedes the earlier single-conditional restriction. Deeper trees and composition with key derivation remain unresolved. The conditional revisions await CI.

Key attribution now recognizes a restricted statement-level if/else pattern: an uninitialized local let declaration, an immediately following exhaustive conditional assigning the key once in each branch, and an immediately following sole use in the same scope. Both assignments must agree on the exact generated key type and role. Other writes, additional references, intervening statements, incomplete branches and nested assignment flow remain unresolved. CI #997 approved the preceding revision; this extension awaits CI.

The local statement-level key analysis now supports exhaustive nested if/else and else-if structures up to three conditional levels and eight assignment leaves, superseding the previous single-level restriction. Every leaf must assign the same binding once and agree on the exact key type and role. Additional references, incomplete branches, extra statements and deeper trees remain unresolved. CI #999 and #1000 passed for preceding revisions; this extension awaits CI.

Conditional key attribution can now combine direct public keys and public keys derived from bounded generated private keys. Each alternative must agree on the exact key type and role. A terminal derivation may follow one recognized createPublicKey call; conditional analysis inside that call remains disabled, and nested derivations remain unresolved. Wrapped local derivation initializers are also recognized. CI #1001 and #1002 approved preceding revisions; this extension awaits CI.

Migration worklists now distinguish recognized ML-KEM and ML-DSA parameter sets when static operation evidence establishes them. Unknown or invalid parameter values are not exported as parameter evidence. The worklist remains advisory and requires approval. Cross-module regressions cover discovery, policy, CBOM JSON/XML and migration; CI #1003 and #1004 approved preceding revisions, and the new extension awaits CI.

Report comparison now detects changes in recognized static parameter evidence, and migration retains the same AES sizes, ML-KEM and ML-DSA parameter sets and explicit RSA generation modulus lengths as CBOM. A shared internal projection omits unrecognized or non-static values. Parameter changes are evidence changes, not proof of security regressions; line moves remain ignored. CI #1005 and #1006 validated preceding revisions; this extension awaits CI.

Migration worklists and report comparisons now preserve the recognized static allowlist role separately from ordinary operation evidence, consistent with CBOM. An allowlist describes accepted algorithms, not necessarily the algorithm actually used. Worklists retain manual approval requirements and provide role-specific review guidance. CI #1007 and #1008 validated preceding revisions; this extension awaits CI.

Report comparison now distinguishes recognized lexical contexts and file roles, including comments and source versus test evidence. It also warns when scanner versions differ or when lexical skips, unsupported files or non-infrastructure exclusions limit coverage. Line moves alone remain ignored. These changes are evidence differences, not proof of a security regression. CI #1009 and #1010 validated preceding revisions; this extension awaits CI.

Configuration files without full semantic analysis are now disclosed separately in report comparison scopeWarnings. These advisories do not alone change the CLI exit code to two; unsupported source formats and actual read or analysis failures still do. This corrects a CLI regression detected by CI #1012. The preceding package preview #1011 passed; the combined correction awaits CI.

Coverage classification is shared across Guardian, CBOM, Migration and report comparison. It separates analysis failures from scope limitations, without equating limited static coverage with a complete inventory. Migration retains its conservative incomplete flag and adds analysisIncomplete and scopeLimited. CBOM includes lexical skips in its incomplete classification. Guardian preserves its existing explicit exclusion and missing-root-manifest handling. The combined revisions await CI.

Generated-key attribution now follows a restricted local function boundary through a single-use const synchronous arrow factory with no parameters or arguments. A direct expression or sole return statement must independently establish generated-key type and role. Nested factories, recursive calls, conditional returns inside the factory, side-effect statements and shared references are not resolved. The combined revisions await CI.

Local key-return analysis now also recognizes one literal algorithm argument passed to a single-use synchronous arrow factory. The simple parameter must have exactly one reference, directly in the recognized generation call. Dynamic, default, rest, destructured, repeated and composed parameter expressions remain unresolved. CI #1016 approved the preceding revision; this extension awaits CI.

Generated-key analysis now follows direct named relative imports to synchronous const arrow factories in scanned modules, with zero or one literal algorithm argument. It uses the existing source resolver and checks references in their respective files. Resolved evidence includes the contributing source path. Dynamic imports, reexported factories, mutable exports and unknown returns remain unresolved. CI #1018 and #1019 passed for preceding revisions; the new extension awaits CI.

Generated-key evidence now follows explicit named relative reexports of supported arrow factories, including renamed bindings and TypeScript extension mapping. The resolver retains the existing eight-module boundary and cycle checks. The contributing module paths are preserved in valueSources. Star exports, ambiguous edges and unresolved modules remain unknown. CI #1020 and #1021 validated preceding revisions; this extension awaits CI.

Direct named imports of exported const generated-key members now retain supported key types and contributing source paths under restricted reference checks. The origin must have no additional local key references and the consumer must have one imported reference. Generation must use a checked named crypto binding. Mutable exports, exported pair objects, namespace generators, key reexports and unknown origins remain unresolved. This is static origin evidence, not a guarantee of runtime integrity or whole-project reference isolation. CI #1022 passed; combined revisions await CI.

Generated-key imports now follow explicit named relative reexports with renamed bindings and TypeScript extension mapping. The resolver preserves contributing module paths and existing reference, cycle and eight-entry limits. Literal, factory and key reexports are handled through distinct internal modes. Ambiguous, mutable and unsupported origins remain unresolved. CI #1024 validated the preceding revision; this extension awaits CI.

Native key constructors now contribute key-import evidence. Selected literal JWK metadata and explicit raw-format key type declarations identify supported algorithm families and PQ parameter sets without decoding or exporting key material. Opaque PEM/DER, ambiguous declarations and unsupported format combinations remain unknown. Recognition is not proof of key validity, successful import or runtime version compatibility. Raw format combinations follow the Node.js 24 crypto documentation. CI #1026 and #1027 validated preceding revisions; the extension awaits CI.

Supported native key-import declarations now propagate through direct constructors and single-use local aliases into compatible null-digest signature and KEM operations. The analysis checks the constructor binding and key role without decoding material. Migration provides separate encapsulation and decapsulation review guidance. Opaque formats and ambiguous references remain unresolved. These are static declarations, not proof of key validity or successful execution. CI #1028 and #1029 validated preceding revisions; this extension awaits CI.

Conditional signature and KEM key attribution now combines supported declared imports with generated-key evidence. All branches must agree on the exact type and role; unknown or conflicting branches remain unresolved. Existing conditional depth, reference and module traversal limits remain unchanged. Declared metadata is not proof of key validity or successful execution. CI #1030 and #1031 approved preceding revisions; this extension awaits CI.

Literal public SPKI PEM and explicit DER Buffer.from hex/base64 imports can now be identified through Node's native public-key parser and a canonical DER round-trip check. Only RSA, Ed25519, X25519 and supported NIST EC curves are attributed in this initial extension. The scanner does not parse private key formats, read external key files or export key material. The decoded size is limited to 8 KiB and each cached source context to 64 attempts; unsupported inputs remain unresolved. CI #1032 and #1033 approved preceding revisions; this extension awaits CI.

Public SPKI metadata now includes the six supported ML-KEM and ML-DSA parameter sets when the native provider parses and canonically re-exports the key. The existing resource limits and public-only scope are unchanged. The Node 24 validation lane requires real PQ key generation and verifies import and consumer evidence, while older runtimes skip that positive native test. Unsupported provider inputs remain unresolved. CI #1034 and #1035 approved preceding revisions; this extension awaits CI.

The Discovery resource regression suite now includes matched opaque, valid literal and malformed public SPKI workloads. Each contains 24 files and 72 import operations per file, exercising the 64-attempt context limit and expected unresolved evidence. Isolated child measurements record scan time, peak RSS and report size; results depend on the execution environment and are not production performance guarantees. Private-key parsing remains deferred. CI #1036 and #1037 validated preceding revisions; the new workloads await CI.

Public SPKI analysis now has a scan-wide budget of 4,096 literal parse attempts in addition to the 64-entry cached-context limit. Resolver statistics expose attempts and context/scan limit hits. Operations beyond the budget remain inventoried with unknown algorithms. This limits native parser work across context eviction, not total process memory or execution time. CI #1039 measured 1,728 operations per workload on Node v24.22.3 Linux x64: opaque 99.92 ms, valid literal 156.16 ms, malformed literal 107.68 ms. The observations include the entire scanner and are not isolated parser timings. CI for the new budget is pending.

The scan-local SPKI memo caches classified types and unknown results using a SHA-256 digest of the encoding and exact literal code units, with 256 entries and FIFO eviction. It does not retain additional literal material or expose digests in reports. Existing per-context and scan-wide admission budgets still apply before memoization. Separate counters distinguish admitted inputs, classifier invocations and memo hits. CI #1040 and #1041 passed; the optimization awaits validation and measurement. This is not a hard memory or wall-clock bound.

SPKI admission budget exhaustion now makes shared report coverage incomplete even when all calls were inventoried and the scanner did not truncate its operation list. Guardian remains inconclusive in investigative and strict modes, Migration marks the analysis incomplete, and CBOM and report comparison identify the limitation. Missing counters in older reports and zero counters remain compatible; malformed present counters are conservative. CI #1043 validated memoization with one classification and 1,535 cache hits per repeated-literal workload. The new coverage propagation awaits CI.

CI #1045 exposed an incorrect test assumption about Guardian's default strict mode. The regression now exercises the default strict check and an explicit investigative check, together with scan, plan and a non-exhausted boundary control. The security default remains unchanged. CI #1044 passed packaging; the combined coverage revision awaits fresh validation.

The original Discovery revalidation at CI #1046 recorded 63 passes, two partial results and six failures. A separate automated disposition check now records the eight historical discrepancies, checks their expected evidence, and rejects unexpected changes without modifying the original probes or scores. Maintainer acceptance of residual design differences remains pending; this is not independent audit or Phase 1 completion. The new check awaits CI.

The remediation register has been reconciled to CI #1047 and #1048: four findings have validated bounded remediation and twelve retain explicit outstanding work. The original Discovery score remains 63 passes, two partial results and six failures; all eight residual evidence checks matched in #1048. Node 24 passed 298 of 298 tests. These categories are not final owner closure, independent certification or an overall phase-completion percentage. The documentation-only revision awaits CI.

JWT and JOSE verification now recognize bounded single-use local options and algorithm arrays. The evidence remains an allowlist, not a claim of the token's actual signature algorithm. FlattenedSign protected-header signing is recognized; non-JWT builders do not accept JWT claim setters. Mutable, shared, ambiguous and unsupported header compositions remain unresolved. CI #1049 and #1050 validated preceding revisions; this extension awaits CI.

CI #1052 exposed three stale internal calls after the JOSE context-argument change, affecting existing semantic resolution. The call sites now pass the context explicitly, and a mixed native/JOSE regression was added. Existing test expectations and policy behavior remain unchanged. CI #1051 passed packaging; the corrected combined revision requires fresh validation.

Initial JWE discovery distinguishes key-management from content encryption and decryption. Protected-header CompactEncrypt, FlattenedEncrypt and EncryptJWT chains and selected decryption allowlists recognize exact RSA-OAEP and AES key-wrap/GCM names with known AES sizes. The analysis does not decode tokens or assert negotiated algorithms. Direct key use, compound algorithm suites and unprotected or multi-recipient header composition remain unresolved or unsupported. Based on RFC 7518 sections 4.1 and 5.1. CI #1053 approved preceding changes; the JWE extension awaits CI.

Literal JWE CBC-HMAC and PBES2 suites now retain their exact RFC 7518 identifiers and separate standardized component evidence. The AES component size is recorded, while HMAC and hash components are not presented as separate application calls. CBOM, Migration and report comparison preserve validated suite identity. Dynamic compound declarations, ECDH and unsupported combinations remain unresolved. No token decoding, password evaluation or runtime success claim is made. CI #1054 and #1055 passed; this extension awaits CI.

Codex review CX-001–003: known JOSE identifiers are retained alongside family and purpose through Discovery, CBOM JSON/XML, migration and report comparison. Web Crypto wrapping and unwrapping have separate purposes; the imported key algorithm is recorded independently. Migration includes manifest declarations and lockfile resolutions with separate evidence sources and a library-level usage indicator, not a claim of resolved placement or actual installation. Regression validation is recorded in CI #1063. See reviews/codex-astra-remediation.md.

Codex review CX-005 and CX-006: native suite capabilities now include optional local round-trip probes with operation-level availability, without automatic fallback or startup probing. Runtime package navigation is generated for the offline archive, retaining local security guidance. The full toolkit portal remains unchanged. CI #1061 exposed a historical Yarn expectation inconsistent with preserving manifest declarations; the test now checks the declared evidence and absence of a fabricated resolution. CI #1063 validated the corrected regressions.

Codex CX-004 and CX-007: a bounded closed single top-level wrapper caller can explain an otherwise unresolved body record. The body remains visible; only the strict CLI redundant count excludes it, while the caller remains subject to policy. Open, escaped, exported and ambiguous patterns retain uncertainty. CLI reports now include a deterministic scanner build fingerprint over installed JavaScript sources, package manifest and TypeScript version, independent of Git. CBOM and report comparison preserve this identity. This is not a signature or attestation. CI #1065 approved all ten validation jobs for the final Codex remediation branch (314/314 tests on Node 24; 311 passed, three skipped on Node 22). The original functional probes are now wired into CI with revision-specific evidence and a separate historical comparison; CI #1066 passed all eleven jobs including packaging; the first replay on Node 24 stopped after 39 successful comparisons because its fixture lacked a root manifest. CI #1069 (47984368350) completed the corrected functional replay: 40/40 comparisons on Node 22 and 40/40 on Node 24, with 314/314 conventional tests on Node 24 and 311 passes, three skips and no failures on Node 22. All ten branch jobs passed; commit 0945bcbe was fast-forwarded to main. This is a bounded replay of existing evidence, not a new independent assessment. The original evidence and score are not rewritten.

Discovery now attempts bounded class dispatch for a Node createHash call whose sole argument is this.method() in a zero-parameter method returning that call. The non-exported module-local class must have exactly one direct top-level invocation on a fresh zero-argument instance. Other methods must return bounded string literals; one non-exported local base class with literal methods may supply or be overridden by the selected method. Constructors, fields, accessors, computed names, additional references, exports, mutations, eval, escaped instances, other call sites and general inheritance remain unresolved. No execution or universal runtime dispatch guarantee is implied. The Codex classe fixture now expects SHA-512 in the current replay; original fixtures, observations and historical scores are unchanged. CI #1078 passed all ten validation jobs, including 323/323 Node 24 tests, 320 Node 22 passes with three skips and 40/40 Codex replay comparisons on each version. The original classe fixture resolved SHA-512. Integrated 5126b0e without force.


The bounded class resolver now supports up to 32 direct top-level invocations of the same operation method, including repeated calls on fresh instances or top-level single-declaration, non-exported const instances with no other references. It also follows up to four non-exported local ancestors, each referenced solely by its direct descendant, preserving the nearest literal override. All references must match the supported form; any escape, write, alias, unsupported use, additional descendant, constructor, field, accessor or exceeded budget keeps the operation unresolved. Evidence remains one record per static operation site, not one per call or a runtime execution count. The original review artifacts and existing replay expectations remain unchanged. CI #1081 passed all ten validation jobs: 326/326 Node 24 tests, 323 Node 22 passes with three skips and 40/40 Codex replay comparisons on both versions. Integrated c9859c5 without force.


The next class-flow subset follows one literal constructor argument into one explicitly declared public or native private instance field in a module-local class with no heritage. The constructor must contain only the assignment from its single required parameter; the hash method may read the field directly or through one zero-argument method returning that field. Existing closed instance/call limits apply. Identical constructor strings resolve a single value; up to two distinct literal strings produce candidate evidence rather than a definite algorithm. Unknown families retain incomplete candidate evidence; dynamic arguments, additional values, mutation, accessors, inheritance in this constructor subset, and other unsupported references remain unresolved. No runtime execution or compiler/transpiler semantics are assumed. CI #1084 passed all ten validation jobs: 329/329 Node 24 tests, 326 Node 22 passes with three skips and 40/40 Codex replay comparisons on each version. Integrated 253feee without force.


Constructor value analysis is separated into class-constructor.js; the shared closed class and instance checks remain in class-value.js. A constructor may now have up to eight required simple parameters and the same number of explicitly declared, uninitialized fields. Each field must be assigned exactly once from a different parameter, with no other statements; symbol identity determines the argument position, independent of assignment order. All supplied arguments must be bounded literal strings or primitive numeric, boolean or null literals; the selected digest argument must be a string. Two different digest strings still produce candidate evidence. Unused parameters, repeated writes, arbitrary expressions, dynamic arguments, escapes, inherited constructors and exceeded budgets remain unresolved. Existing evidence and replay expectations are unchanged. CI pending for this extension.
