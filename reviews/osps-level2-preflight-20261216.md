# Level 2 closure preflight

Base frozen candidate: 715964e4444af4b32afa0cfe99262023a49653d9. This branch does not authorize a merge, new npm publication, disclosure/advisory, change of branch protection or compliance claim. No crypto package code is changed.

- BR-04.01: updated changelog and link to the original public release record; needs publication of official documentation.
- BR-06.01: exact public 0.1.0 archive retrieval and verification; manifest is unsigned until the maintainer signs it personally. No private key or signing credential is collected. A retrospective signature is not contemporaneous build provenance. Future releases must sign before distribution. Verify using the separately authenticated public-key fingerprint.
- DO-06.01: documented actual selection, retrieval and tracking procedures and distinguish staged Dependabot from active configuration.
- GV-01.01/GV-01.02: known human maintainer, roles and permission boundaries documented. Complete sensitive-access inventory must be confirmed, and documentation adopted.
- LE-01.01: PR #19 and existing verifier remain staged. No fabricated DCO sign-off. Complete transition, trusted-base installation, real signed/unsigned PR checks and required enforcement.
- SA-01.01: explicit matrix of system actors and actions.
- VM-04.01: no new vulnerability details or advisory published; separate maintainer review and coordinated public notice remain pending.

Review the eight criteria in https://baseline.openssf.org/versions/2026-08-28.html. All results pending on this new revision. AI-assisted preparation; human sign-off not fabricated.

## Maintainer confirmation and public archive evidence

On 2026-12-16 the maintainer confirmed sole human administrative/publication access to GitHub, npm and Vercel. The documented member register now records that declaration and distinguishes service identities. No permissions were changed. Public archive workflow [run #1](https://github.com/MxSGameJPS/CryptoBridge/actions/runs/49958828246) succeeded; ZIP SHA-256 from GitHub and separately recalculated: `748906cfea68bd19d8bdf6f45ffa545718559938f0986dc1ccfb886d5ec29b40`. Both exact public tarballs matched the historical record on independent local SHA-256 and SHA-512 checks. Unsigned manifest SHA-256: `7e106844944ade72910504793eaf4f55b0360fc01b2f16d615d1c4bb234eaa97`. Maintainer must review and sign these exact bytes with the existing enrolled key; no key or passphrase is collected. No retrospective signature is claimed until verified. Public disclosure and enforcement remain pending.

## Retrospective signature verification

The maintainer signed the original public-release manifest on December 16, 2026 using OpenSSL 3.5.7 on Windows. The signature SHA-256 is `4e09360e18b8602ddc0ef3f29d7f4a74f133e8e4fe507b4bbd772b8ea93fe61e`; manifest SHA-256 is `7e106844944ade72910504793eaf4f55b0360fc01b2f16d615d1c4bb234eaa97`. A separate Linux environment verified both exact tarballs from the downloaded workflow ZIP, the pinned public SPKI fingerprint, and the signature with OpenSSL and Node.js. Node rejected one-bit alterations to both manifest and signature. The record `reviews/public-release-signature-0.1.0.json` includes the public key and signature only. The public archive workflow now verifies the actual signature on fresh downloads, without accessing any private key. This is retrospective evidence, not build-time provenance or release authorization. CI #1808, Website #133, CodeQL #78, Semgrep #77 and WebKitGTK #5 passed the preceding revision `469c6327dd2638a687eb2e43c5c17f84cf95ded0`. Official integration, DCO enforcement and coordinated disclosure remain pending.

## CI #1809 documentation consolidation

Public signature [run #2](https://github.com/MxSGameJPS/CryptoBridge/actions/runs/49961115883) passed on fresh registry downloads, including synthetic positive/negative cases, Node and OpenSSL. However [CI #1809](https://github.com/MxSGameJPS/CryptoBridge/actions/runs/49961115853) Node 24 hit the existing 10,000-finding self-inventory ceiling (305 operations, truncated at website/scripts/check-webkitgtk.mjs); CI #1808 recorded 9,993 findings and frozen CI #1802 recorded 9,965. Consolidated duplicate signing procedures, digests and superseded progress statements in the two documentation pages, retaining all anchors and exact historical evidence links. Static raw lexical rule matches: 67 before, 26 after (delta -41); actual end-to-end scanner count pending. No exclusions, limits, scanner code, test expectations, signed bytes, history or package implementation changed. General scaling remains open; further growth requires reviewed design. No merge, official claim, advisory or publication authorized.
