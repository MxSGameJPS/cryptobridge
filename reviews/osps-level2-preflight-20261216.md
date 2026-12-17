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
