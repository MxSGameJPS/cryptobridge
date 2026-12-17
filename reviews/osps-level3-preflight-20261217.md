# Level 3 preflight — 2026-12-17

Base e20fc1a9496e25e5e7f40f6025a3ce4c113fd799; CI #1810 successful, frozen corrective candidate remains 715964e4444af4b32afa0cfe99262023a49653d9. This isolated research branch is not a release, merge, branch-protection change or compliance attestation.

GV-04.01: documented explicit pre-grant approval, identity/affiliation, least scope, expiration, MFA, private records. Maintainer adoption and no grant implied.
QA-02.02: generate separate SBOMs for the exact signed public npm archives and verified TypeScript dependency, no installation. Compiled deployed portal scope and delivery association remain unresolved; no claim of reconstruction of its actual production bytes.
VM-04.02: refresh draft VEX from exact archive inspection and link public notice #20; Toolkit residual risk stays in triage; Runtime absence of all three affected code paths requires exact allowlist. Schema validation and adoption pending.
VM-05.01/02: clear thresholds for all known vulnerabilities, reported malicious packages, unknown/incompatible/unfulfilled license obligations and release-specific review. License review not replaced by metadata.
VM-05.03: OSV batch queries complement npm audit, include npm and pinned Semgrep Python requirements. Query exact public dependency identities only; no credentials. Unknown responses, invalid sources and missing scope block. No suppressions, automatic dependency updates or permission changes. Other ecosystems, actions, native tools, container dependencies and newly introduced manifest types require a separate coverage review. Research workflow must not be counted as required main enforcement. Results pending.

OSPS: https://baseline.openssf.org/versions/2026-08-28.html
OSV API: https://google.github.io/osv.dev/post-v1-querybatch/
OpenSSF malicious package guidance: https://openssf.org/blog/2026/05/20/detecting-malicious-packages-using-the-osv-api/
Public security notice: https://github.com/MxSGameJPS/CryptoBridge/issues/20

AI-assisted preparation. No personal DCO attestation fabricated.

## First campaign and follow-up

[Run #1](https://github.com/MxSGameJPS/CryptoBridge/actions/runs/49965426813) verified both public archives, the enrolled signature, TypeScript archive integrity and exact Runtime file allowlist. Generated two public-package SBOMs and two refreshed VEX documents (three entries each); artifact 17076800270, GitHub-reported archive digest 742b375a9c4d58ae17c90a6ceeb42985b20f2f9e867e2226d550b842ad98c500. Formal schema validation still pending. OSV queried 234 exact distinct identities (167 npm, 67 PyPI) and blocked six advisory records, no MAL IDs returned: mcp 1.29.0 (GHSA-5h93-6whr-6q8j, GHSA-84m7-p3x7-pcfv, GHSA-qx49-fqc8-xw99, GHSA-rwrf-2pqf-9j8j, GHSA-w4fh-qvv9-3v23) and wcmatch 8.5.2 (GHSA-53pm-wgxf-c6qf). These are Semgrep tooling dependencies, not shipped npm package dependencies. npm audit remained clear and all three synthetic tests passed. No suppression or applicability assertion. A second upstream wcmatch advisory GHSA-5fhc-4v76-7q52 identifies version 13.0 as its fix; it was not returned by the first query. Probe compatible wheel metadata with existing Semgrep and an alternate allowed major-line candidate, using dry-run only. No candidate install, dependency update, or claim of remediation before full review and checks. The subsequent workflow also validates the exact generated documents using the existing pinned CycloneDX CLI. Results pending.


## Maintainer decision — 2026-12-17

Saulo Pavanello explicitly adopted OSPS-GV-04.01, OSPS-VM-05.01 and OSPS-VM-05.02 policies, effective immediately, and authorized their documentation and public decision record. The adopted policy governs future decisions independently of pending integration into main. No new access, npm publication, unreviewed merge, protection change or Phase 2 is authorized. Documentation prepared with ChatGPT assistance; this record is not a DCO declaration, cryptographic signature or independent review. The six known Semgrep dependency advisories, license review, scope gaps and required SCA enforcement remain open. VM-05.03 is not met; no release may proceed with unresolved policy violations. Historical research evidence above is retained unchanged.
