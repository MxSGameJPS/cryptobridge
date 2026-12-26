# CryptoBridge

**Cryptographic agility for JavaScript, TypeScript and Node.js.**

![JavaScript ESM](https://img.shields.io/badge/JavaScript-ESM-F7DF1E?logo=javascript&logoColor=black)
![TypeScript declarations](https://img.shields.io/badge/TypeScript-declarations-3178C6?logo=typescript&logoColor=white)
![Node.js](https://img.shields.io/badge/Node.js-22%20%7C%2024-339933?logo=nodedotjs&logoColor=white)
![Web Crypto](https://img.shields.io/badge/Web%20Crypto-tested-245D9C)
![CBOM](https://img.shields.io/badge/CBOM-CycloneDX%201.6-245D9C)
![MCP](https://img.shields.io/badge/MCP-local-555555)
[![CI](https://github.com/MxSGameJPS/CryptoBridge/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/MxSGameJPS/CryptoBridge/actions)
[![License](https://img.shields.io/badge/License-Apache--2.0-555555)](LICENSE)
![Published Toolkit](https://img.shields.io/badge/Toolkit-0.1.2%20Research%20Preview-9A5800)
![Published Runtime](https://img.shields.io/badge/Runtime-0.1.0%20Research%20Preview-555555)

[![OpenSSF Baseline](https://www.bestpractices.dev/projects/18199/baseline)](https://www.bestpractices.dev/en/projects/18199/baseline-3)
[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/18199/badge)](https://www.bestpractices.dev/en/projects/18199/passing)
[![REUSE status](https://api.reuse.software/badge/github.com/MxSGameJPS/cryptobridge)](https://api.reuse.software/info/github.com/MxSGameJPS/cryptobridge)

**OpenSSF (2026-12-19):** Baseline Level 3 and Passing (100% each); [Silver in progress](https://www.bestpractices.dev/en/projects/18199/silver). [Public self-assessment and limitations](doc/openssf-compliance.html#recognition-status).

CryptoBridge helps developers discover cryptographic operations and dependencies, evaluate versioned policies and prepare evidence-based migration reviews. Static analysis is separate from cryptographic execution, which relies on established native providers.

CryptoBridge is an experimental Research Preview. Both npm packages were published on 2026-12-14. The corrective `cryptobridge-research@0.1.1` was published on 2026-12-17 and passed a [public consumer smoke test](doc/contributing.html#public-toolkit-smoke-011). Source manifests and CI previews remain private. No professional human security audit or certification has been completed.

Toolkit 0.1.2 was published on 2026-12-22 under `research-preview`, with JWT/JWS discovery, CBOM coverage and UTF-8 BOM input fixes, explicit Guardian policy diagnostics and CLI help/version flags. Runtime remains at 0.1.0. [Changelog and publication evidence](doc/contributing.html#toolkit-012-release). Upgrade Toolkit 0.1.0 due to known availability issues. Use immutable snapshots and external resource limits for untrusted input.

See the [SBOMs (including 0.1.2 candidate) and supply chain policy](doc/openssf-supply-chain.html). The integrated SCA check also covers [dependencies bundled with the npm bootstrap](doc/openssf-supply-chain.html#npm-bootstrap-inventory).

**Official portal:** [cryptobridge.software](https://cryptobridge.software/) — [technical documentation](https://cryptobridge.software/docs/index.html), browser Playground and research evidence. During DNS propagation, the [existing Vercel address](https://cryptobridge001.vercel.app/) remains available as a fallback. Public access at the original address was verified on 2026-12-15; actual indexing of the new domain remains unverified.

**Review governance:** Saulo Pavanello is the sole human maintainer. Maintainer review, CI and AI assessments are not independent human approval. The OpenSSF entry records maintainer-reported verbal academic approval of SCA controls; written confirmation is pending. [Community review is invited](https://github.com/MxSGameJPS/cryptobridge/discussions/40); independent human review remains pending. [Current limitations](doc/contributing.html#single-maintainer-review).

**Consolidation checkpoint (2026-12-18):** main `c07182e` passed seven workflows; REUSE 3.3 verified 1,244/1,244 files; local Scorecard diagnostic 7.9/10 (not a public score); SCA #67 found zero blocking findings within scope. [Evidence and limitations](doc/contributing.html#supply-chain-recognition). [SCA negative tests](doc/openssf-supply-chain.html#required-sca-verification) verified fail-closed enforcement; subsequent [REUSE activation](doc/openssf-supply-chain.html#required-reuse-verification) records 18 required checks.

## Install from npm

Choose the full [Toolkit](https://www.npmjs.com/package/cryptobridge-research) or the dependency-free [Runtime](https://www.npmjs.com/package/cryptobridge-runtime-research) in a separate test project with Node.js 22 or newer.

```bash
npm install --save-exact --ignore-scripts cryptobridge-research@0.1.2
# Or, for native signature and KEM operations only:
npm install --save-exact --ignore-scripts cryptobridge-runtime-research@0.1.0
```

Verify with `npx --no-install cryptobridge --version` and `--help`. Pin exact versions; `research-preview` publication is recorded, but no current `latest` tag is asserted. [Release evidence](doc/contributing.html#toolkit-012-release) distinguishes registry observations from source CI. Installation is not production assurance.

## Quick start from source

Clone the repository and select a reviewed revision. Use an isolated snapshot for untrusted source.

```bash
git clone https://github.com/MxSGameJPS/CryptoBridge.git
cd CryptoBridge
npm ci --ignore-scripts
npm test
npm run scan -- scan .
npm run scan -- check . --policy policies/example.json --strict
npm run scan -- plan .
npm run scan -- capabilities
```

Node.js 22 and 24 are tested. Native post-quantum capabilities depend on the Node build. Guardian requires an explicit policy and defaults to strict. Exit 1 is a definite block, 2 inconclusive and 3 an error. Investigative mode may return 0 with unresolved or lexical-only evidence; exit 0 is not proof of security.

For private package previews, follow the [installation guide](doc/getting-started.html) and [reproduction procedure](doc/contributing.html).

## Architecture

| Module | Responsibility |
| --- | --- |
| Core and Discovery | Bounded source and dependency inventory with explicit uncertainty |
| Guardian | Versioned policies and conservative evaluation |
| CBOM | CycloneDX 1.6 JSON/XML inventory |
| Bridge and Runtime | Native signature and KEM operations through explicit provider contracts |
| Migration | Evidence-bound review worklists without execution authority |
| Laboratory | Reference tests and repeatable benchmarks |
| Local MCP | Optional read-only tools with operator-controlled workspace grants |

The independent Node Runtime has zero external npm dependencies. The Toolkit uses the pinned TypeScript parser.

## Documentation

| Guide | Contents |
| --- | --- |
| [Documentation home](doc/index.html) | Overview and navigation |
| [Getting started](doc/getting-started.html) | CLI, examples and reports |
| [Architecture](doc/architecture.html) | Components and data flow |
| [Compatibility](doc/compatibility.html) | Tested platforms and scope |
| [Runtime](doc/runtime.html) | Independent native provider |
| [Agent integration](doc/agents.html) | Local MCP tools and boundaries |
| [MCP setup](doc/mcp-setup.html) | Operator-reviewed installation |
| [Security](doc/security.html) | Threat model and disclosure |
| [Research](doc/research.html) | Standards and evidence |
| [External evaluations](doc/external-evaluations.html) | AI review chronology and human review preparation |
| [OpenSSF analysis](doc/openssf-compliance.html) | Static and dynamic analysis, triage and limitations |
| [Phase 1 readiness](doc/phase-1-readiness.html) | Acceptance evidence and limitations |
| [Roadmap](doc/roadmap.html) | Development and release gates |
| [Contributing](doc/contributing.html) | Reproducibility and contribution practices |

All HTML guides provide English, Brazilian Portuguese and Spanish controls. English is canonical; automatic local translation depends on browser support and is not a reviewed edition. See the [language support notes](doc/contributing.html#documentation-languages).

## Evidence and limitations

Claude Opus 5.5 and OpenAI Codex issued favorable technical opinions on their respective assessed revisions within the JavaScript Research Preview scope. These external AI assessments are not a professional audit. The [evaluation chronology](doc/external-evaluations.html) records 59 historical findings and their progression. The residual documentation and packaging corrections passed [CI #1625](https://github.com/MxSGameJPS/CryptoBridge/actions/runs/49190003555), including identical archive digests across five platform builds. The editorial revision passed [CI #1633](https://github.com/MxSGameJPS/CryptoBridge/actions/runs/49194055219), 17/17 jobs. The consolidation passed [main CI #1636](https://github.com/MxSGameJPS/CryptoBridge/actions/runs/49198625768), 17/17 jobs; see the [consolidation checkpoint](doc/external-evaluations.html#consolidation).

Static analysis can omit operations or require manual investigation. A CBOM with zero components can retain unresolved operations; it does not establish absence of cryptography. External CBOM conversion is not established as lossless. Migration does not authorize or execute replacements.

The [phase-1-dispositions.json](https://github.com/MxSGameJPS/CryptoBridge/blob/main/reviews/phase-1-dispositions.json), [third review](https://github.com/MxSGameJPS/CryptoBridge/blob/5a625ccd1341a11fe2834c8159f975869f606c62/reviews/claude-opus-fase1-r3.md), [historical README](https://github.com/MxSGameJPS/CryptoBridge/blob/f7b8938ac871d73217bc0e67dfe0c9da0bc4325a/README.md) and [pre-editorial README](https://github.com/MxSGameJPS/CryptoBridge/blob/9f0231c0fe0e75979de4b908fdab60aa3c53a0a7/README.md) preserve the development record. See [individual dispositions](doc/research.html#phase-1-dispositions) for the historical reconciliation.

## Governance

[Phase 1 formally closed](https://github.com/MxSGameJPS/CryptoBridge/pull/4#issuecomment-7686185495) after [main CI #1646](https://github.com/MxSGameJPS/CryptoBridge/actions/runs/49202302312), 17/17 checks, satisfying the maintainer's conditional acceptance of L01–L07. Initial npm publication and public consumer checks are complete; the trilingual portal is public and [community Discussions](https://github.com/MxSGameJPS/cryptobridge/discussions) are open. See the [release checklist](doc/contributing.html#release-preparation). This is not publication authorization. Phase 2 requires separate explicit authorization from Saulo Pavanello. Before every npm publication, explicitly request Saulo Pavanello's approval for the exact package names, versions, tags, revision, verified CI results, residual limitations and archive digests. Both source manifests remain private; future releases require renewed approval. See the [publication approval rule](doc/roadmap.html#npm-publication-approval).

Licensed under [Apache-2.0](LICENSE). See [NOTICE](NOTICE) for attribution and [SECURITY.md](SECURITY.md) for responsible disclosure.

## Português brasileiro

O CryptoBridge é um projeto experimental de agilidade criptográfica, descoberta, avaliação de políticas e migração assistida. A documentação técnica em HTML inclui resumos em português. As avaliações externas por IA antecedem uma futura auditoria humana independente. O perfil OpenSSF confirmou Baseline Level 3 e Passing; Silver está em andamento. O Toolkit 0.1.2 e o Runtime 0.1.0 estão publicados no NPM. O novo domínio oficial é [cryptobridge.software](https://cryptobridge.software/), com o [endereço anterior](https://cryptobridge001.vercel.app/) como alternativa durante a propagação do DNS. Novas publicações e a Fase 2 dependem de autorização específica.

---

**Saulo Pavanello** — Founder and maintainer | Idealizador e mantenedor

Software engineering student · Cryptographic agility research and development

[GitHub](https://github.com/MxSGameJPS)

Public portal launch evidence: [Contributing](doc/contributing.html#public-portal-launch-evidence).
