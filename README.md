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

[CI #1537](https://github.com/MxSGameJPS/CryptoBridge/actions/runs/48607008094) validated bounded CommonJS literal evidence and all 15 required jobs; the revision was integrated. [CI #1535](https://github.com/MxSGameJPS/CryptoBridge/actions/runs/48606533128) validated the N-05 preview (Runtime 12,494 compressed bytes and zero external dependencies). The N-10 signature digest alias stage awaits fresh CI.

[CI #1534](https://github.com/MxSGameJPS/CryptoBridge/actions/runs/48605781107) validated the opt-in candidate projection and all 15 required branch jobs; the revision was integrated without force. [CI #1530](https://github.com/MxSGameJPS/CryptoBridge/actions/runs/48603771008) verified the reduced preview archives (Runtime 12,394 compressed bytes, 37,290 unpacked bytes, zero external dependencies). See the readiness report for exact digests and pending evidence.

The three editorial stages passed their branch gates. [CI #1529](https://github.com/MxSGameJPS/CryptoBridge/actions/runs/48602595144) passed 15/15 required jobs at `2c980aa86ad18521826d105cb7dd4fa53ec93e06`, now integrated into main. Its [main preview CI #1530](https://github.com/MxSGameJPS/CryptoBridge/actions/runs/48603771008) was queued at this checkpoint. Private vulnerability reporting has not been verified; see the [security policy](doc/security.html).

The full test suites passed on Linux, Windows and macOS with Node 22 and 24 in [CI #1522](https://github.com/MxSGameJPS/CryptoBridge/actions/runs/48582839499). Private Toolkit and Runtime archive integrity matched the Windows/macOS results in [CI #1521](https://github.com/MxSGameJPS/CryptoBridge/actions/runs/48562845343) for the same revision. Runtime has zero external npm dependencies. The [readiness report](doc/phase-1-readiness.html) records the exact evidence, historical probe verdicts and unresolved review boundaries.

Static analysis is incomplete, provider references are not independent audits, and external CycloneDX conversion is not established as lossless. Migration never authorizes automatic changes. See [security](doc/security.html), [compatibility](doc/compatibility.html), [local MCP setup](doc/mcp-setup.html) and [research](doc/research.html).

Review evidence: [phase-1-dispositions.json](https://github.com/MxSGameJPS/CryptoBridge/blob/main/reviews/phase-1-dispositions.json) and [research reconciliation](doc/research.html#phase-1-dispositions). Historical README and development notes remain available at the [pinned pre-reorganization revision](https://github.com/MxSGameJPS/CryptoBridge/blob/f7b8938ac871d73217bc0e67dfe0c9da0bc4325a/README.md).

## Governance

Phase 1 remains open. Phase 2 requires separate explicit authorization from Saulo Pavanello. Before every npm publication, explicitly request Saulo Pavanello's approval for the exact package names, versions, tags, revision, verified CI results, residual limitations and archive digests. Both package manifests remain private. See the [publication approval rule](doc/roadmap.html#npm-publication-approval).

## Português brasileiro

O CryptoBridge é um projeto experimental de agilidade criptográfica, descoberta, avaliação de políticas e migração assistida. A documentação técnica canônica está em HTML, com resumos em português. Não há auditoria independente, publicação no npm ou autorização para iniciar a Fase 2.

**Saulo Pavanello** — founder, maintainer and software engineering student / idealizador, mantenedor e estudante de Engenharia de Software.
