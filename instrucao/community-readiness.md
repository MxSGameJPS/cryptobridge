<!-- SPDX-FileCopyrightText: 2026 Saulo Pavanello
SPDX-License-Identifier: Apache-2.0 -->

# Community readiness follow-up

- Community invitation: Discussions #38–#41. The maintainer reported zero open code scanning, Dependabot and secret scanning alerts on 2026-12-20; the integration cannot independently read those administrative lists.
- External code acceptance remains on hold pending the maintainer's license review. Review evidence, provenance and third-party obligations before deciding whether to adopt a DCO or other inbound contribution mechanism. No elevated permissions are granted.
- Corrective Toolkit 0.1.1 and exact deployed portal SBOMs require inventories from their verified distributed artifacts. Do not relabel the historical 0.1.0 SBOMs or claim completeness. Verify authorized archive hashes, enumerate shipped components and relationships, preserve unresolved identities, validate CycloneDX 1.6, record scope and exact deployment/registry identity, then obtain approval to associate the new SBOMs.
- GitHub Actions Node 20 migration plan: inventory warnings and exact pinned action revisions; review upstream Node 24-compatible releases, source and advisories. Update pinned SHAs in a separate reviewed PR, preserving permissions, check names, fail-closed behavior and all existing required tests. Validate every affected workflow; do not disable checks or change runtime support. No workflow update in this community PR.
- Social preview and Community category settings require maintainer action; do not falsely claim they changed. Keep official badge links, omit unauthorized trademark symbols and simulated seals.
