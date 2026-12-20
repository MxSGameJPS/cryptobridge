<!-- SPDX-FileCopyrightText: 2026 Saulo Pavanello
SPDX-License-Identifier: Apache-2.0 -->

# Community readiness follow-up

- Community invitation: Discussions #38–#41. The maintainer reported zero open code scanning, Dependabot and secret scanning alerts on 2026-12-20; the integration cannot independently read those administrative lists.
- Maintainer decision 2026-12-20: external code proposals may be submitted and reviewed through forks and pull requests. No integration before documented human review of the exact revision, confirmed provenance and license eligibility, all required checks passing, and Saulo Pavanello's explicit authorization. Project-wide licensing review remains pending; no DCO/CLA adoption or elevated access is implied.
- Corrective Toolkit 0.1.1 and exact deployed portal SBOMs require inventories from their verified distributed artifacts. Do not relabel the historical 0.1.0 SBOMs or claim completeness. Verify authorized archive hashes, enumerate shipped components and relationships, preserve unresolved identities, validate CycloneDX 1.6, record scope and exact deployment/registry identity, then obtain approval to associate the new SBOMs.
- GitHub Actions Node 20 migration plan: inventory warnings and exact pinned action revisions; review upstream Node 24-compatible releases, source and advisories. Update pinned SHAs in a separate reviewed PR, preserving permissions, check names, fail-closed behavior and all existing required tests. Validate every affected workflow; do not disable checks or change runtime support. No workflow update in this community PR.
- Maintainer reported completion of Social preview replacement and Community category change on 2026-12-20; the administrative settings were not independently verified. Keep official badge links, omit unauthorized trademark symbols and simulated seals.

## 2026-12-20 inventory candidates

- Toolkit candidate: SHA-256 de4202a5689c340f3732082213a798aae8e78b8157693708ee4ecc667dd1d8e1; based on the recorded public smoke install lock and verified historical archive digest, not a fresh registry download.
- Portal candidate: SHA-256 2c2fe104dfdef4de776337761c8dbeb2ffa2991bb43442d8015b35302e7d6f58; production deployment dpl_GL74mFZu5zxxuirs9qfw3exYFLF9, READY. Vercel returned 64/64 uploaded files (63 static and one config); their opaque UIDs are retained without claiming they are content hashes. File content retrieval was truncated. Library identity and bundle correlation remain incomplete. No source revision inferred from deployment metadata.
- Both candidates passed local CycloneDX 1.6 JSON Schema validation: schema SHA-256 3e92dddbc30cf7f6a02b80f0942b1a4cfd4fb1c26f1dfc4310afa9d613cafb93 (CycloneDX/specification 1.6, schema/bom-1.6.schema.json plus SPDX and JSF schemas). Schema validity does not verify composition or provenance. Neither draft is adopted; complete independent artifact and graph verification and maintainer approval are still required.

## First-party inventory metadata follow-up

CI on 0390b240 rejected adding the two newly generated SBOM records to the historical path annotation allowlist. Restore REUSE.toml exactly to main and use per-file SPDX .license sidecars for these newly authored inventory documents. Their schema validation and SHA-256 records above are retained; the metadata covers the inventory text, not third-party component rights. No historical annotation, test, or gate is changed; fresh CI required.
