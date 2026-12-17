# Public 0.1.0 package evidence — research checkpoint

These four CycloneDX 1.6 documents were recovered from the explicitly delimited JSON in the successful public-sbom-vex job 154017466836 of [OSPS Level 3 evidence run #3](https://github.com/MxSGameJPS/CryptoBridge/actions/runs/49967512864), revision 0402b7689d264d4c88adcc744e0cffd7d1969b42. Each document parsed successfully, matched the expected public package SHA-256 and version, and retained the generated JSON formatting. The CI validated all four against the pinned CycloneDX CLI. The log-derived content is not an independent artifact ZIP digest verification.

- [Toolkit SBOM](toolkit.public.sbom.json) — npm archive and verified TypeScript 5.8.3.
- [Runtime SBOM](runtime.public.sbom.json) — npm archive, no npm dependencies.
- [Toolkit VEX draft](toolkit.public.vex.json) — two exploitable findings, one in triage.
- [Runtime VEX draft](runtime.public.vex.json) — three findings not applicable on the verified 16-file allowlist; code not present.

These are retrospectively generated package-scoped research records, not build-time SBOMs, signed VEX, or a new advisory. The VEX assessment status is unchanged (maintainer adoption pending). See the existing [public notice #20](https://github.com/MxSGameJPS/CryptoBridge/issues/20). The documents do not assert non-exploitability for unrelated vulnerabilities. Host dependencies, native providers, and compiled portal assets are outside this package scope. Official release association, compiled portal scope, VEX adoption and comprehensive advisory applicability review remain open. The 0.1.0 packages remain unchanged.

SCA follow-up: the new staged preflight checks known npm/PyPI identities and rejects unexpected recognized manifest paths, including missing expected manifests. Historical evidence fixtures are not installed and are explicitly excluded from this bounded manifest test; their content and any execution must be reviewed separately. Unrecognized formats, Actions, native tools, containers, arbitrary downloads and dependency/manifest consistency require further review. The new workflow is not required by main, executes PR-defined code with read-only contents permissions, and its definition and verifier require trusted non-author review before enforcement. No automatic suppression, publication, or protection change.

Upstream constraints: [Semgrep 1.189.0](https://pypi.org/project/semgrep/1.189.0/) and [upstream dependency declarations](https://github.com/semgrep/semgrep/blob/develop/cli/pyproject.toml) identify mcp==1.29.0 and wcmatch~=8.3; [wcmatch follow-up advisory](https://github.com/facelessuser/wcmatch/security/advisories/GHSA-5fhc-4v76-7q52) warrants review in addition to previously returned advisories. No compatible replacement has been established. No dependency installation or waiver is introduced here.

Prepared with ChatGPT assistance. Not an independent audit or DCO declaration.

## Subsequent official adoption — 2026-12-17

Historical statements above describe the original research checkpoint. The maintainer subsequently adopted the VEX in [notice #20](https://github.com/MxSGameJPS/CryptoBridge/issues/20#issuecomment-7794263303) and the original npm SBOMs in [SBOM-ADOPTION.md](SBOM-ADOPTION.md). The portal draft remains unadopted.
