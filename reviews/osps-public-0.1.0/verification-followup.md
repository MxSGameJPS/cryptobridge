# Release evidence verification — 2026-12-17

The [SCA preflight #2](https://github.com/MxSGameJPS/CryptoBridge/actions/runs/49968653012) passed five regression tests and blocked seven advisory IDs across 234 queried identities; eight npm audit reports were clear. The adopted policy still prohibits release with unresolved violations. No dependency upgrade or waiver is claimed.

The research workflow regenerates the four existing package-scoped CycloneDX documents from fresh public npm archives, verifies their signature and exact archive digests as before, validates the CycloneDX schema, and compares the generated files byte-for-byte with the preserved research records. VEX adoption remains pending. The published packages are not modified.

The second job retrieves bounded, known public portal paths without credentials or redirects and compares response SHA-1 values to the captured provider UIDs, then records SHA-256. SHA-1 is only a provider identity cross-check, not a release signature. The worker must also match the captured SHA-256 and byte count. The nonpublic Vercel configuration is not requested; any inaccessible or changed HTTP response remains unresolved. No claim of full component attribution, build provenance, or complete portal SBOM follows even if every public file matches. Portal files are not executed and no production changes are performed.

Results pending. Prepared with ChatGPT assistance. No independent audit, DCO attestation, release, advisory or change to protection.
