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

[Main CI #1550](https://github.com/MxSGameJPS/CryptoBridge/actions/runs/48627445174) passed 16 jobs including installed-file equality. [CI #1552](https://github.com/MxSGameJPS/CryptoBridge/actions/runs/48627752401) passed 15 required jobs for bounded MCP frame recovery, including real stdio. N-11 was integrated and [main CI #1553](https://github.com/MxSGameJPS/CryptoBridge/actions/runs/48633389387) passed 16 jobs. [CI #1555](https://github.com/MxSGameJPS/CryptoBridge/actions/runs/48633812792) failed the packaged Runtime self-inventory test; the N-12 corrected candidate awaits validation. Runtime remained 12,494 compressed bytes and zero external dependencies at #1550. [Prior checkpoint](https://github.com/MxSGameJPS/CryptoBridge/blob/f29db5609cb3305b7c6e83fc425ded7309d84d66/README.md).

The three editorial stages, platform reproducibility and N-05 candidate projection have bounded engineering validation. The [readiness report](doc/phase-1-readiness.html) records exact CI and archive evidence, original probe verdicts and remaining limitations. [Prior README checkpoint](https://github.com/MxSGameJPS/CryptoBridge/blob/8463b4ed2147c8564643dc1b1e7663afccb94ee7/README.md). Private vulnerability reporting has not been verified; see the [security policy](doc/security.html).

Static analysis is incomplete, provider references are not independent audits, and external CycloneDX conversion is not established as lossless. Migration never authorizes automatic changes. See [security](doc/security.html), [compatibility](doc/compatibility.html), [local MCP setup](doc/mcp-setup.html) and [research](doc/research.html).

Review evidence: [phase-1-dispositions.json](https://github.com/MxSGameJPS/CryptoBridge/blob/main/reviews/phase-1-dispositions.json) and [research reconciliation](doc/research.html#phase-1-dispositions). Historical README and development notes remain available at the [pinned pre-reorganization revision](https://github.com/MxSGameJPS/CryptoBridge/blob/f7b8938ac871d73217bc0e67dfe0c9da0bc4325a/README.md).

## Governance

Phase 1 remains open. Phase 2 requires separate explicit authorization from Saulo Pavanello. Before every npm publication, explicitly request Saulo Pavanello's approval for the exact package names, versions, tags, revision, verified CI results, residual limitations and archive digests. Both package manifests remain private. See the [publication approval rule](doc/roadmap.html#npm-publication-approval).

## Português brasileiro

O CryptoBridge é um projeto experimental de agilidade criptográfica, descoberta, avaliação de políticas e migração assistida. A documentação técnica canônica está em HTML, com resumos em português. Não há auditoria independente, publicação no npm ou autorização para iniciar a Fase 2.

**Saulo Pavanello** — founder, maintainer and software engineering student / idealizador, mantenedor e estudante de Engenharia de Software.
