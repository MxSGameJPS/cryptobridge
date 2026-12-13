# CryptoBridge

**Cryptographic agility and assisted migration research for JavaScript and Node.js.**

[Documentation](doc/index.html) · [Quick start](doc/getting-started.html) · [Architecture](doc/architecture.html) · [Security](doc/security.html) · [Roadmap](doc/roadmap.html) · [Phase 1 readiness](doc/phase-1-readiness.html)

CryptoBridge helps developers identify cryptographic dependencies and operations, evaluate explicit security policies, and prepare evidence-based migration reviews. It uses established cryptographic implementations rather than inventing primitives. Version **0.1.0 Research Preview**, licensed under [Apache-2.0](LICENSE), is experimental, unaudited and unpublished.

## Modules

| Module | Responsibility |
| --- | --- |
| Core and Discovery | Bounded source and dependency inventory; explicit unresolved evidence |
| Guardian | Versioned policies and conservative checks |
| CBOM | Native CycloneDX 1.6 JSON/XML exports; optional explicitly marked candidate components; incomplete inventory is disclosed |
| Bridge and Runtime | Explicit provider contracts, native signature and KEM operations; independent Node runtime |
| Migration | Evidence-bound review worklists and artifact verification; no execution authority |
| Laboratory | Reproducible reference tests and benchmarks |
| Local MCP | Optional, bounded read-only tools with operator-controlled workspace grants |

## Quick start

Requires Node.js 22 or 24. Use a stable isolated project snapshot for untrusted inputs.

```bash
npm ci --ignore-scripts
npm test
npm run scan -- scan .
npm run scan -- plan .
npm run scan -- capabilities
npm run scan -- check . --policy policies/example.json --strict
```

The example policy is illustrative. A check may return 1 for a definite block, 2 for inconclusive evidence and 3 for execution/configuration errors. Exit 0 is not proof of security. For installed previews, laboratory commands and TypeScript examples, see [getting started](doc/getting-started.html). Post-quantum support depends on the native Node build.

## Evidence and limits

The [fourth AI review](https://github.com/MxSGameJPS/CryptoBridge/blob/659edc19e4f4b57c5caef9717105efdd9477fdd3/reviews/claude-opus-fase1-r4.md) conditionally accepted Phase 1. Main [CI #1599](https://github.com/MxSGameJPS/CryptoBridge/actions/runs/48812751297) passed 16/16 after the review import, including private previews. [CI #1602](https://github.com/MxSGameJPS/CryptoBridge/actions/runs/49056571418) passed 15/15 (779 tests on Node 24; 776 passed and three expected skips on Node 22); R4-01 and R4-03 are integrated at 210bc93e5ada05b0d505ecc722c71d17c3fa9aa8. Main [#1603](https://github.com/MxSGameJPS/CryptoBridge/actions/runs/49056981931) passed 16/16. R4-04 comparisons [#1605](https://github.com/MxSGameJPS/CryptoBridge/actions/runs/49057133215) and [#1606](https://github.com/MxSGameJPS/CryptoBridge/actions/runs/49057979984) found no speedup; the second optimization is not integrated. Windows comparison [#1608](https://github.com/MxSGameJPS/CryptoBridge/actions/runs/49058550045) failed during archive extraction, before timing. [CI #1609](https://github.com/MxSGameJPS/CryptoBridge/actions/runs/49058880293) passed 15/15 and measured the candidate at +1.49% on Windows and +4.20% on Linux versus the R3 control; the reported approximately 25% slowdown was not reproduced. No speedup is claimed. Final acceptance remains pending. Firefox installation retries remain fail-closed. See [security](doc/security.html#crypto-acquisition). The reviewer independently confirmed private vulnerability reporting on 2026-12-11.

[Main CI #1563](https://github.com/MxSGameJPS/CryptoBridge/actions/runs/48690332490) and [CI #1564](https://github.com/MxSGameJPS/CryptoBridge/actions/runs/48694170855) passed 16/16 each, including private preview packaging. The [third AI review](https://github.com/MxSGameJPS/CryptoBridge/blob/5a625ccd1341a11fe2834c8159f975869f606c62/reviews/claude-opus-fase1-r3.md) gave conditional technical approval and identified a false favorable strict outcome for escaped cryptographic handles. R3-01 is being addressed by conservative incomplete-coverage evidence; [CI #1565](https://github.com/MxSGameJPS/CryptoBridge/actions/runs/48696139128) failed because the replay omitted the required explicit policy argument. The corrected harness retains the original assertions and adds definite-block precedence controls in both check modes; all four R3-01 test groups passed in [CI #1566](https://github.com/MxSGameJPS/CryptoBridge/actions/runs/48696830252), but its roadmap size assertion failed. [CI #1567](https://github.com/MxSGameJPS/CryptoBridge/actions/runs/48697403621) passed the Node test suites but failed the historical Codex toolkit link check (40/41): the relative review link targeted a file outside the distributed package. The pinned link restored all 41 Codex checks in [CI #1568](https://github.com/MxSGameJPS/CryptoBridge/actions/runs/48697761345). Both Linux jobs subsequently stopped at the full self-inventory (exit 2). The candidate CI gate now verifies the reported escape evidence, rejects other incompleteness causes, and checks incomplete CBOM and migration outputs without changing CLI exits. [CI #1569](https://github.com/MxSGameJPS/CryptoBridge/actions/runs/48698429656) passed all 15 required jobs and was integrated at 5867219eb53002f7e12b886bc269c9fe6537d525. Main [CI #1570](https://github.com/MxSGameJPS/CryptoBridge/actions/runs/48698833702) passed 16/16, including file equality for installed private previews. [CI #1572](https://github.com/MxSGameJPS/CryptoBridge/actions/runs/48699083419) passed 15/15 and integrated closed optional Web Crypto alias recovery at e9440f0f734b16a16968c2beab3e1469bfd91e0f; e4 is definitively blocked by the example SHA-1 policy, with escape uncertainty retained. Main [CI #1573](https://github.com/MxSGameJPS/CryptoBridge/actions/runs/48699536166) passed 16/16; installed-file equality was verified and the Runtime archive digest remained unchanged. The second R3-02 candidate recovers a direct Web Crypto receiver passed to a closed, singly invoked local function with a single returned operation. [CI #1575](https://github.com/MxSGameJPS/CryptoBridge/actions/runs/48699916549) failed all six test matrix jobs on a false positive involving a locally declared globalThis; the positive parameter fixture passed. The correction conservatively rejects globalThis resolution in a source containing a declaration of that name, including destructuring and imports. [CI #1576](https://github.com/MxSGameJPS/CryptoBridge/actions/runs/48700467319) passed 15/15 and was integrated at 64b9e3349ab07d048517637423d04c21f6b5e1ab; e1 is a definite SHA-1 block. Main [CI #1577](https://github.com/MxSGameJPS/CryptoBridge/actions/runs/48700911473) passed 16/16 with verified installed-file equality. [CI #1579](https://github.com/MxSGameJPS/CryptoBridge/actions/runs/48701427206) passed 15/15 and integrated four real Bridge call sites at fa91fd19ad7ae7ce69862f6a4e9260598f9fd89e; algorithms remain unknown and escape coverage remains incomplete. Main [CI #1580](https://github.com/MxSGameJPS/CryptoBridge/actions/runs/48702119380) passed 16/16. R3-03 passed [CI #1582](https://github.com/MxSGameJPS/CryptoBridge/actions/runs/48702403470) 15/15 and integrated at 94ff25b311ae51e356f20511e8a1b5eecbf324e2; its [main CI #1583](https://github.com/MxSGameJPS/CryptoBridge/actions/runs/48702839160) passed 16/16. Reviewed, integrated and packaged revisions remain distinct; later changes have no independent acceptance. R3-04 passed CI #1587. R3-08 and R3-10 passed [CI #1592](https://github.com/MxSGameJPS/CryptoBridge/actions/runs/48704995228) 15/15 and were integrated at 214533832b983b81312daaa8a8473cb08c6730d6; Node 24 762 passes, Node 22 759 passes and three skips. [Main CI #1593](https://github.com/MxSGameJPS/CryptoBridge/actions/runs/48705435318) passed 16/16 at the integrated revision, with verified installed-file equality. [Documentation CI #1595](https://github.com/MxSGameJPS/CryptoBridge/actions/runs/48705643903) failed six jobs on missing historical roadmap links; the correction awaits validation. See [parameter rules](doc/security.html#parameter-policy). Broader flows, key provenance and key-export inventory remain limited. See [security and limitations](doc/security.html#crypto-binding-escape) and the [readiness report](doc/phase-1-readiness.html).

The three editorial stages, platform reproducibility and N-05 candidate projection have bounded engineering validation. The [readiness report](doc/phase-1-readiness.html) records exact CI and archive evidence, original probe verdicts and remaining limitations. [Prior README checkpoint](https://github.com/MxSGameJPS/CryptoBridge/blob/8463b4ed2147c8564643dc1b1e7663afccb94ee7/README.md). The maintainer confirmed private vulnerability reporting enablement on 2026-12-10; independent verification remains pending; see the [security policy](doc/security.html).

Static analysis is incomplete, provider references are not independent audits, and external CycloneDX conversion is not established as lossless. Migration never authorizes automatic changes. See [security](doc/security.html), [compatibility](doc/compatibility.html), [local MCP setup](doc/mcp-setup.html) and [research](doc/research.html).

Review evidence: [phase-1-dispositions.json](https://github.com/MxSGameJPS/CryptoBridge/blob/main/reviews/phase-1-dispositions.json) and [research reconciliation](doc/research.html#phase-1-dispositions). Historical README and development notes remain available at the [pinned pre-reorganization revision](https://github.com/MxSGameJPS/CryptoBridge/blob/f7b8938ac871d73217bc0e67dfe0c9da0bc4325a/README.md).

## Governance

Phase 1 remains open. Phase 2 requires separate explicit authorization from Saulo Pavanello. Before every npm publication, explicitly request Saulo Pavanello's approval for the exact package names, versions, tags, revision, verified CI results, residual limitations and archive digests. Both package manifests remain private. See the [publication approval rule](doc/roadmap.html#npm-publication-approval).

## Português brasileiro

O CryptoBridge é um projeto experimental de agilidade criptográfica, descoberta, avaliação de políticas e migração assistida. A documentação técnica canônica está em HTML, com resumos em português. Não há auditoria independente, publicação no npm ou autorização para iniciar a Fase 2.

**Saulo Pavanello** — founder, maintainer and software engineering student / idealizador, mantenedor e estudante de Engenharia de Software.
