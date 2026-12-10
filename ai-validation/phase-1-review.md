# CryptoBridge — Phase 1 external AI evaluation brief

Historical candidate implementation revision: `5732df9ec46dab6f96f3d5e0d65b29b39e39aaed`.

This is a proposed external AI evaluation, not a professional security audit. Read `instrucao/AGENTS.md`, `README.md`, `doc/phase-1-readiness.html`, `doc/roadmap.html`, and the original Claude and Codex assessments and evidence under `reviews/`. Review the candidate register in `reviews/phase-1-dispositions.json`. Do not treat the proposed dispositions as accepted.

## Current verified evidence

Main CI #1522 passed all 16 jobs at 6f5ee2501a183ad4a6f405e898ef3da18965b3d4, including private preview packaging. The Linux Toolkit and Runtime SHA-512 integrity values match the four Windows/macOS results from CI #1521 at the same revision. Node 24 passed 705 tests; Node 22 passed 702 with three skips on each tested operating system. Installed files matched the Toolkit (113 files), Runtime (14 files) and pinned TypeScript (130 files) archives. CI #1523 passed all 15 required jobs for the documentation consolidation f7b8938ac871d73217bc0e67dfe0c9da0bc4325a, which was integrated by fast-forward. N-03 is validated within this matrix, not universally reproducible or independently accepted.

Before external evaluation, complete the remaining P1 remediation and verify the exact checkout. This section does not grant acceptance.

## Historical candidate evidence

CI #1510 (run 48460205575) passed all sixteen jobs, including private packaging and 87 installed MCP SDK checks. Runtime retained 16989 archive bytes, 51292 unpacked bytes, fourteen files, zero external dependencies and median import time 9.232741 ms. CI #1511 (run 48460383198) passed all fifteen applicable jobs: Node 24 passed 696 tests, Node 22 passed 693 with three skips and zero failures. The installed Toolkit (113 files, 1968334 bytes) and TypeScript (130 files, 22867703 bytes) matched their respective archives; Toolkit SHA-256 de1111f7e60af588c968761e0e3e413c773b69f83f1e276abefc48cebcbb9f81. The installed MCP reference passed 87 checks. Original Discovery replay remains 63 PASS, 2 PARTIAL, 6 FAIL; adapted CLI/Bridge comparisons passed 23/23 in both modes. Revision 5732df9ec46dab6f96f3d5e0d65b29b39e39aaed was integrated without force. Main CI #1512 (run 48460697888) requires separate verification, including the Runtime installed-file gate.

Before starting, confirm the exact revision being evaluated, its main CI result and artifact digests. If the final review-register commit changes documentation only, record both the implementation revision and the actual checkout SHA. Do not substitute an unverified revision. Record toolchain, OS, dependency locks and commands. Do not install or run anything without the operator's authorization. Use only synthetic data in an isolated workspace; never expose secrets or private keys.

## Required evaluation

- Reconcile each of the original 16 Claude and seven Codex findings individually against its original probe, current implementation and documented residual. Preserve original verdicts; distinguish deliberate taxonomy/scope disagreements from reproduced defects.
- Challenge strict policy gating, unresolved values, excluded and malformed sources, provider contracts, KEM rejection semantics, migration snapshot integrity, authorization, minimized MCP outputs, filesystem races, resource budgets, package integrity and dependency provenance.
- Verify native CycloneDX JSON/XML independently and reproduce or characterize the pinned external converter failures. Do not equate schema validation with complete inventory or lossless external conversion.
- Review Node 22/24, strict TypeScript, browser references, official MCP SDK evidence and real coding-agent limitations. Distinguish a passing reference from actual client acceptance. No remote MCP or Phase 2 implementation.
- Check the package artifacts and Runtime independence; do not publish, mutate repository files or change CI, policies or test expectations.

## Required result

For each finding, report ID, severity, exact reproduction command, expected and observed result, evidence, remaining limitation and disposition (resolved within documented scope, partially resolved, reproducible blocker, or not verifiable). Identify any new material blockers, including false confidence or overstated documentation. Provide separate conclusions for scoped Phase 1 engineering readiness, maintainer acceptance, external AI evaluation and professional audit status. Recommend acceptance, conditional acceptance or continued remediation with concrete reasons. Do not invent percentages, signatures, results or approval.

## Português brasileiro

Reavalie os 23 apontamentos originais, sem alterar os probes ou os critérios para favorecer o projeto. Informe quais falhas realmente impedem a conclusão do escopo JavaScript delimitado, quais são limitações documentadas e quais evidências ainda precisam de reprodução. Não publique pacotes, não implemente a Fase 2 e não apresente a avaliação de IA como auditoria profissional.
