# CryptoBridge — Quarta avaliação técnica independente por IA e parecer de encerramento da Fase 1

| Campo | Valor |
|---|---|
| Avaliador | Claude Opus 5.5 (`claude-opus-5-5`), Anthropic, via Claude Code |
| Natureza | **Avaliação técnica feita por inteligência artificial.** Não é auditoria profissional, certificação de segurança, autorização de publicação no npm nem autorização para iniciar a Fase 2 (Python) |
| Repositório | https://github.com/MxSGameJPS/cryptobridge (nome canônico informado pela API do GitHub: `MxSGameJPS/cryptobridge`) |
| Revisão candidata | `3dfc9fa032ca8dea85ba1b19a3be3ae691bcace7` (= `origin/main`; commit de 2026-12-11 00:32:27 −03:00, "docs: retain original R3 replay link in readiness report") |
| Mantenedor | Saulo Pavanello |
| Versão | 0.1.0 Research Preview, Apache-2.0 |
| Avaliações anteriores deste avaliador | `reviews/claude-opus.md` (CB-01…CB-16), `reviews/claude-opus-fase1.md` (N-01…N-13), `reviews/claude-opus-fase1-r3.md` (R3-01…R3-10, revisão `7b44e31`) |
| Data | 2026-12-11 |

**Restrições cumpridas:**

- O hash foi confirmado antes de começar: `git rev-parse HEAD` = `3dfc9fa…` = `origin/main`.
- Nenhum arquivo do repositório foi alterado e nenhum commit ou push foi feito. Clones, fixtures e harnesses ficaram fora do repositório.
- Nada foi publicado no npm. A Fase 2 não foi iniciada.
- Os probes históricos rodaram com os critérios originais. A única adaptação (caminho do clone no harness `cli-bridge`) está documentada na §3.3.
- Todo código executado é do próprio projeto ou foi escrito por mim, sempre com dados sintéticos. Nenhum código de terceiros foi executado.
- Nada foi aceito como corrigido só por ter teste escrito. Cada correção foi reproduzida com fixture própria, ou a impossibilidade de reproduzir ficou registrada.

---

## 1. Resumo executivo

Entre `5a625cc` (registro da terceira avaliação) e `3dfc9fa` entraram 17 commits: 35 arquivos, +1.967/−113. Desse total, código de pacotes, índice e políticas somam 16 arquivos, +469/−24.

Do último ponto de implementação verificado pelo CI de `main` (`2145338`, #1593) até a candidata, mudaram apenas 10 arquivos: documentação, `reviews/phase-1-dispositions.json` e `test/documentation.test.js`.

### Correções verificadas

- **R3-01:** as fixtures originais e1…e11 deixaram de produzir falso "no-violation-detected".
  - e1 e e4 bloqueiam SHA-1.
  - e2, e3, e5…e9 e e11 ficam inconclusivas com `crypto-binding-escape` nos dois modos.
  - O bloqueio continua prevalecendo sobre o inconclusivo.
- **R3-02:** as quatro operações Web Crypto reais do Bridge (`generateKey`, `importKey`, `sign` e `verify`, em `packages/bridge/webcrypto.js`) aparecem no inventário com algoritmo `null`. Nada é inventado.
- **R3-04:** regras opcionais de parâmetro (`minModulusLength` para RSA/DSA e `allowedRsaPadding`) bloqueiam RSA-1024, DSA-1024, `RSA_PKCS1_PADDING` e RSA-PSS 1024.
  - Parâmetros desconhecidos levam a inconclusivo nos dois modos.
  - CLI e MCP concordam.
- **R3-08:** `assessMigrationDecision` devolve `artifactsVerified: false`. Um registro que tente afirmar `artifactsVerified: true` ou `executionAuthorized: true` é classificado como `invalid`.
- **R3-09:** o nome canônico do repositório passou a ser `MxSGameJPS/cryptobridge`, igual ao `repository.url` dos manifestos.
- **R3-10:** `--max-operations`:
  - aceita de 1 a 50000 e rejeita entradas inválidas com exit 3;
  - mantém o padrão 10000;
  - trunca com `operation-limit` e marca a análise como incompleta;
  - não amplia o limite do MCP, que continua fixo em 2048.
- **N-07:** a API do GitHub responde `{"enabled":true}` para o canal privado de relato de vulnerabilidades. A confirmação do mantenedor de 10/12/2026 foi verificada de forma independente.

### Achados novos

1. **R4-01 (Média) — Falso "no-violation-detected" no modo estrito quando o handle criptográfico é obtido por rotas não reconhecidas.**
   - Rotas: `createRequire`, `process.getBuiltinModule`, alias de `globalThis`, `typeof window` condicional, chave computada, `import()` não literal e reexportação local.
   - A forma isomórfica abaixo, comum em código real, **dá exit 0** em modo estrito:
     `const root = typeof window === 'undefined' ? globalThis : window; root.crypto.subtle.digest(process.env.HASH, …)`
   - Não é regressão: o defeito já existia em `81294aa`.
   - A documentação só traz a ressalva genérica "missing call patterns … can escape detection".
   - É o mesmo tipo de falha do R3-01, por uma porta de entrada diferente.
2. **R4-02 (Baixa, processo) — CI de `main` vermelho na revisão candidata.**
   - O run #1598 (48806887595) falhou em `browser-webcrypto (firefox)`, na etapa de instalação do navegador.
   - A causa é de infraestrutura: o repositório apt `packages.microsoft.com` respondeu 403 ("no longer signed").
   - Com isso, `package-preview` foi pulado e **não existe artefato de preview para `3dfc9fa`**. O último preview verificado é o de `2145338` (#1593).
   - O tarball do toolkit muda entre as duas revisões, porque a documentação é empacotada. O do runtime é idêntico.
3. **R4-03 (Informativo / melhoria opcional) — Ruído conservador.** Funções sem algoritmo (`randomUUID`, `randomBytes`) guardadas em objeto ou reexportadas disparam `crypto-binding-escape` e tornam o gate inconclusivo (f02, f05).
4. **R4-04 (Informativo) — Desempenho.**
   - P-01 ficou cerca de 25% mais lento que o controle `5a625cc`, na mesma máquina e na mesma sessão (6.097 ms contra 4.889 ms).
   - P-04, P-05 e P-08 ficaram dentro do ruído.
   - Não é defeito, mas merece acompanhamento.

### Parecer

**Aprovação técnica condicionada.**

As 46 constatações anteriores estão tratadas ou classificadas com honestidade. Não encontrei defeito crítico. O Runtime continua leve, independente e reprodutível.

Restam duas condições objetivas para o encerramento técnico da Fase 1:

1. Tratar o R4-01, documentando explicitamente essas rotas como limite do modo estrito ou, de preferência, marcando-as como `incomplete`.
2. Ter CI de `main` verde, com `package-preview`, na revisão efetivamente encerrada.

O detalhamento está nas seções 9 e 10.

---

## 2. Escopo e método

### 2.1 Ambientes (resultados não misturados)

| ID | Máquina | SO | Node.js | Uso |
|---|---|---|---|---|
| L-LF | Local do avaliador | Windows 11 Pro 10.0.26300, x64 | v24.18.0 | Clone com `core.autocrlf=false`: testes, probes, empacotamento |
| L-CRLF | Mesma | Mesmo | v24.18.0 | Clone com `core.autocrlf=true`: testes e empacotamento |
| CI-1593 | GitHub Actions | Linux x64, AMD EPYC 7763 | v24.23.0 (OpenSSL 3.5.9) | Artefatos baixados de `2145338` (preview, tamanho, import, MCP instalado) |
| CI-1597/1598 | GitHub Actions | Linux, Windows e macOS; Node 22 e 24 | Matriz | Só o status dos jobs, via `gh api` |

Nenhuma medida local de desempenho é comparada com medida de CI como se fossem equivalentes.

### 2.2 Leitura

- `instrucao/AGENTS.md`, `README.md` e as 12 páginas de `doc/`.
- Os quatro relatórios anteriores, `reviews/codex-astra.md` e `reviews/phase-1-dispositions.json` (178 KB; chaves `currentVerifiedCheckpoint` e `thirdClaudeReview`).
- Os diffs `5a625cc..3dfc9fa` e `2145338..3dfc9fa`.
- Os novos módulos: `crypto-binding-escape.js` (73 linhas), `webcrypto-flow.js` (159), `webcrypto-receiver.js` (58), `policy/parameters.js` e `scripts/self-inventory-gate.js` (74).
- As alterações em `ci.yml`.

---

## 3. Revisão, CI e reprodução

### 3.1 Revisões distintas (exigência do R3-03)

| Papel | Revisão | Evidência |
|---|---|---|
| Avaliada na 3ª rodada (histórica) | `7b44e31` | `assessedRevision`; `thirdClaudeReview.reviewedRevision` |
| Registro da 3ª avaliação | `5a625cc` | `thirdClaudeReview.reviewRecordRevision` |
| Implementação integrada (R3-08, R3-10) | `21453383…` | `currentVerifiedCheckpoint.implementationRevision`; CI #1593 16/16 |
| Documentação verificada | `79449201…` | `documentationCi` #1584 (tentativa 2) |
| Preview empacotado verificado | `21453383…` | Artefato `cryptobridge-preview-2145338…` (`commit.txt` confere) |
| **Candidata desta rodada** | **`3dfc9fa…`** | Branch CI #1597 **sucesso** (15 ok; `package-preview` pulado, como esperado em branch). **Main CI #1598 falhou** (14 ok, 1 falha, 1 pulado) |

`doc/phase-1-readiness.html` distingue corretamente essas revisões. Os SHA-256 que a página publica (`d87ead02…` e `7cdce7e6…`) conferem com o artefato do CI. A página não menciona o #1598, que é posterior ao texto.

### 3.2 Testes

| Ambiente | Resultado |
|---|---|
| L-LF | **762/762 pass**, 0 fail, 0 skip (`reviews/claude-opus-fase1-r4-evidence/npm-test-lf.txt`) |
| L-CRLF | **762/762 pass** (`npm-test-autocrlf.txt`) |
| CI (segundo o mantenedor, #1592) | Node 24: 762; Node 22: 759 mais 3 skips. **Não reexecutei Node 22 localmente.** |

### 3.3 Probes históricos (critérios inalterados)

| Probe | Origem | Resultado em `3dfc9fa` | Comparação com a 3ª rodada |
|---|---|---|---|
| `discovery-probes.mjs` | `reviews/claude-opus-evidence/` | PASS 63 / PARTIAL 2 / FAIL 6 | **Idêntico** |
| `round2-gate.mjs` R-01…R-40 | `claude-opus-fase1-evidence/` | — | **Idêntico** |
| `mcp-probe.mjs` M-01…M-22 | idem | — | **Idêntico** |
| `mcp-r3.mjs` M3-01…M3-08 | `claude-opus-fase1-r3-evidence/` | — | **Idêntico** |
| `cli-bridge-probes.mjs` (original, sem modificação) | `claude-opus-evidence/` | Aborta com `TypeError: Missing provider method: encapsulate` | Igual às rodadas 2 e 3: o harness original usa um contrato de provider anterior |
| `cli-bridge-adapted-r4.mjs` (cópia externa) | — | Única diferença: o texto de uso agora lista `[--max-operations count]` | Esperada |
| `perf-probes.mjs` e `--heavy` | `claude-opus-evidence/` | Ver §5 (R4-04) | — |

**Adaptação documentada** (`cli-bridge-adaptation.diff`): mudaram só duas linhas, `'../lf'` → `'../r4'`, para apontar o harness para o clone desta rodada. Nenhum critério ou valor esperado foi alterado.

---

## 4. Reavaliação das 46 constatações

### Legenda

| Sigla | Classificação |
|---|---|
| **RR** | Resolvido e reproduzido |
| **RE** | Resolvido dentro de escopo delimitado |
| **PR** | Parcialmente resolvido |
| **NR** | Não resolvido |
| **RG** | Regressão |
| **LI** | Limitação inerente documentada |
| **DM** | Decisão pendente do mantenedor |
| **MO** | Melhoria opcional |
| **NV** | Não verificável |

Entre `5a625cc` e `3dfc9fa` **não houve alteração** em `packages/bridge`, `packages/cbom`, `packages/runtime`, nos adaptadores JOSE, no discovery de dependências nem no laboratório. Para essas áreas, a evidência atual é o replay idêntico dos probes (§3.3) e os 762 testes.

### 4.1 CB-01…CB-16 (primeira avaliação)

| ID | Evidência original | Reprodução atual | Resultado observado | Limitação residual | Classif. |
|---|---|---|---|---|---|
| CB-01 | Formas idiomáticas não geravam operação | `discovery-probes`; e1, e4; a13 (closure) | FN-01…05 e FN-16…19 PASS; a closure recupera MD5 | Rotas de aquisição de handle não reconhecidas (R4-01) | **PR** |
| CB-02 | API e tabela estreitas | `discovery`; `round2-gate` R-27/R-29 | Idêntico à 3ª rodada | FN-06 (3DES como operação) e FN-36 persistem | **RE** |
| CB-03 | JWT `none`/HMAC; só `jsonwebtoken` | Testes JOSE do projeto (762) | Sem regressão; código inalterado | Bibliotecas não cobertas continuam invisíveis | **RE** |
| CB-04 | `check` fail-open | e1…e11; a01…a17; b01…b06 | Escape reconhecido → inconclusivo. Aquisição não reconhecida → **exit 0** | R4-01 | **PR** |
| CB-05 | Exit 2 sobrecarregado; precedência | p10 (desconhecido + MD5) → 1; autoverificação → 1 | O bloqueio prevalece | — | **RR** |
| CB-06 | Exclusões sem rastreio | R-24 → 2 | Igual | O conteúdo excluído não é analisado (declarado) | **RE** |
| CB-07 | Precisão léxica | Autoverificação: 5.620 achados léxicos no gate; p06 fica em 2 no estrito por causa da string `sha256` | Igual | Strings ainda abrem o gate (R3-06) | **LI** |
| CB-08 | Consumo de recursos | P-01…P-08; `--max-operations` de 1 a 50000 | Truncamento explícito, fail-closed | P-01 cerca de 25% mais lento que o controle (R4-04) | **RE** |
| CB-09 | Bridge: maleabilidade etc. | `cli-bridge-adapted-r4` B-01…B-09 | Idêntico | High-S aceito em DER (documentado) | **RE** |
| CB-10 | Política sem limiar de parâmetro | p01…p10 com `parameter-example.json` | RSA/DSA abaixo de 2048 bloqueados; PKCS#1 v1.5 bloqueado | Sem regra para padding de assinatura, curvas, hash do OAEP e tamanho de AES | **RE** |
| CB-11 | CBOM incompleta frente ao CycloneDX 1.6 | Código inalterado; testes; job `cbom-roundtrip` (#1593) | Igual | `parameterSetIdentifier` e padding em `properties` | **RE** |
| CB-12 | Inventário de dependências | Só artefatos de CI (#1593: pnpm/yarn/bun) | — | Não reproduzido localmente | **NV** (local) |
| CB-13 | `O_NOFOLLOW` e caminhos | M-17/M-18 idênticos | Correto | Não é atômico frente a um escritor concorrente; não é sandbox | **LI** |
| CB-14 | Lacunas de teste | 762 testes | Melhorou | Sem Wycheproof para ML-KEM/ML-DSA e sem fuzzing | **PR** |
| CB-15 | Cadeia de suprimentos do CI | Actions fixadas por SHA | Igual | A dependência de apt externo derrubou o #1598 (R4-02) | **RE** |
| CB-16 | Licenciamento | LICENSE, NOTICE, manifestos | Apache-2.0 | — | **RR** |

### 4.2 CX-001…CX-007 (Codex Astra)

| ID | Evidência original | Reprodução atual | Resultado | Limitação | Classif. |
|---|---|---|---|---|---|
| CX-001 | Transição RS256→PS512 sumia do inventário | Artefatos `codex-revalidation-22/24` do #1593 | 41/41 (CI) | Não reproduzido localmente (`python3` ausente) | **RE** (CI) / NV (local) |
| CX-002 | Wrap/unwrap fora da semântica | Idem | ok | — | **RE** |
| CX-003 | Fixture só com manifesto | Idem | ok | — | **RE** |
| CX-004 | Wrapper fechado; chamadores abertos | e2/e3/e5…e9 → 2 com `crypto-binding-escape` | O escape **agora é marcado** | R4-01 (aquisição, não escape) | **RE** |
| CX-005 | Catálogo de suítes | Testes de capacidades; artefatos | Igual | Node 22 sem PQ nativo | **RE** |
| CX-006 | Links do replay | `test/documentation.test.js`; o #1595 falhou e a correção manteve a asserção | ok | — | **RE** |
| CX-007 | Identidade do build do scanner | Documentação | O fingerprint "is not authentication or attestation" | Declarado | **LI** |

### 4.3 N-01…N-13 (segunda avaliação)

| ID | Evidência original | Reprodução atual | Resultado | Limitação | Classif. |
|---|---|---|---|---|---|
| N-01 | Curvas Web Crypto nunca resolvidas | wc, wc2, wc3, wc4, wcr-oc, wcr-param | wc resolve as linhas 3, 4, 5, 8, 11 e 17; wcr-* agora recuperam `generateKey P-256`; `sign` em wc2/wc3 segue `null` | `null` com spread, objeto mutável ou parâmetro aberto (fail-closed) | **RE** |
| N-02 | Comentário tornava o gate inconclusivo | R-01/R-03/R-35 idênticos | Corrigido | Strings dominam (R3-06) | **RR** |
| N-03 | CRLF | L-CRLF: 762/762; tarballs LF e CRLF **idênticos bit a bit** (`8a5fb658…`) | Corrigido | — | **RR** |
| N-04 | Hashes não verificados | `migration.txt` M4-01…M4-07 | `verify` correto → `verified 4`; adulterado → `mismatch` | Integridade, não autenticidade (R3-05) | **RR** |
| N-05 | Candidatos invisíveis no CycloneDX | Código inalterado; testes | Opt-in via `--include-candidate-components` | Sem a flag, os candidatos não aparecem | **RE** |
| N-06 | Documentação volumosa e defasada | Tamanhos atuais | README 9,1 KB; `doc/` 252 KB; `phase-1-dispositions.json` 178 KB (era 147 KB) | O JSON de disposições cresce a cada rodada e é difícil de auditar | **PR** |
| N-07 | Sem canal privado de vulnerabilidades | `gh api repos/MxSGameJPS/cryptobridge/private-vulnerability-reporting` | **`{"enabled":true}`** | — | **RR** |
| N-08 | Infraestrutura aninhada excluída | R-24 → 2 | Corrigido | — | **RR** |
| N-09 | CJS sem extensão | R-21 → 1; b06 (`require('crypto')` em CJS) → 2 | Corrigido | — | **RR** |
| N-10 | Aliases OpenSSL, secp256k1, padding, DSA | R-27/R-29; p04/p05 | Capturados e agora avaliáveis por regra | — | **RR** |
| N-11 | Frame > 16 KiB encerrava a sessão | `mcp-r3` M3-01…M3-08 idênticos | Corrigido | — | **RR** |
| N-12 | Opções ECDSA via `context` | Bridge inalterado; testes | Igual à 3ª rodada | Sobrecarga posicional mantida | **RE** |
| N-13 | `semantic.js` monolítico | Grafo do scanner: 28 módulos, **sem ciclos** | `semantic.js` com 1.643 linhas (+20) | Ver R3-07 | **PR** (o resíduo é MO) |

### 4.4 R3-01…R3-10 (terceira avaliação, prioritárias)

#### R3-01 — Escape de handle criptográfico — **PR**

- **Evidência original:** e1…e9 davam exit 0 em modo estrito com SHA-1 ou MD5 reais.
- **Reprodução das fixtures originais**, estrito/investigativo (`reviews/claude-opus-fase1-r4-evidence/outputs/esc-*.json`):

  | Fixture | Exit | Observação |
  |---|---|---|
  | e1, e4 | **1/1** | SHA-1 recuperado |
  | e2, e3, e5…e9, e11 | **2/2** | `crypto-binding-escape` |
  | e10 (`createHash(env)` direto) | 2/0 | — |

- **Sondagens adversariais novas** (`fixtures/adv`), modo estrito:

  | Fixture | Padrão | Exit |
  |---|---|---|
  | a09 | Map | 2 |
  | a12 | Callback | 2 |
  | a16 | `export default crypto` | 2 |
  | a17 | `globalThis.__c` | 2 |
  | a07 | Wrapper em módulo local | 2 |
  | a13 | Closure | **1** (MD5) |
  | a14 | `['md','5'].join('')` | **1** |
  | a10 | crypto-js MD5 | **1** |
  | a11 | Pacote `md5` | 2 (léxico) |
  | a15 | `webcrypto.subtle` com algoritmo de env | 2 |
  | **a01** | `const g = globalThis; g.crypto.subtle.digest('SHA-'+'1')` | **0** |
  | **a02** | `globalThis[k]` | **0** |
  | **a03** | `await import(m)` não literal | **0** |
  | **a04** | `process.getBuiltinModule('node:crypto')` | **0** |
  | **a05** | `createRequire` | **0** |
  | **a06** | Reexportação local `export { default as lib } from 'node:crypto'` passada como parâmetro | **0** |
  | a08 | `eval` | **0** (inerente) |
  | **b01** | `createRequire` + `createHash(process.env.HASH_ALGORITHM)` | **0** |
  | **b02** | `getBuiltinModule` + algoritmo de env | **0** |
  | **b04** | `typeof window === 'undefined' ? globalThis : window` + `subtle.digest(env)` | **0** |
  | b03 | `await import('node:crypto')` literal | 2 |
  | b05 | `createRequire` com `'md5'` literal | 2 (léxico) |
  | b06 | `require('crypto')` em CJS | 2 |

- **Precedência:** o bloqueio prevalece sobre o inconclusivo em todos os casos mistos testados (p10; e1/e4 com escape).
- **Falsos positivos** (`fixtures/fp`):
  - f01, f03, f04 (parâmetro local `crypto` sombreando o global), f06 e f07 → 0, todos corretos.
  - f02 (`{ uuid: randomUUID }`) e f05 (`export const gen = randomBytes`) → 2. É ruído conservador (R4-03).
- **Controle histórico:** b01, b02 e b04 também dão 0 em `81294aa`. **Não é regressão.**
- **Conclusão:** o mecanismo cumpre o que promete para handles *reconhecidos*. Rotas de *aquisição* não reconhecidas continuam produzindo falso "no-violation-detected" (R4-01).

#### R3-02 — Proveniência Web Crypto — **RE**

- **Reprodução:** autoscan da candidata.
  - 189 operações (eram 148), das quais 75 com algoritmo `null`.
  - 20 entradas em `semanticSkipped`, todas `crypto-binding-escape`.
- **Bridge:** em `packages/bridge/webcrypto.js` aparecem `generateKey` (L73), `importKey` (L85), `sign` (L103) e `verify` (L114).
  - Todas com `algorithm: null`, sem `possibleAlgorithms` e com `confidence: static-call`.
  - O próprio arquivo também é marcado como escape.
- **Resultado:** o desconhecido continua desconhecido e nenhuma proveniência é inventada. e1 e e4 têm bloqueio definitivo (SHA-1).

#### R3-03 — Revisões e rastreabilidade — **RE** (resíduo em R4-02)

- **Reprodução:** §3.1.
- **Resultado:** o registro e a página de prontidão distinguem as revisões original, de implementação, documental e empacotada.
- **Hashes de artefato:**

  | Artefato | Origem | SHA-256 |
  |---|---|---|
  | Toolkit `2145338` | Rebuild local com `npm pack` | `d87ead02…`, igual ao CI #1593 (**reprodutível**) |
  | Runtime | `2145338`, `3dfc9fa` e CI | `7cdce7e6…`, idêntico nos três |
  | Toolkit `3dfc9fa` | Local | `8a5fb658…` (sem artefato de CI) |

- **Instalação:** o runtime instalado confere com `runtime-files.json` do CI, **14/14 arquivos**.
- **Limitação:** a candidata não tem preview de CI e o main #1598 está vermelho.

#### R3-04 — Políticas parametrizadas — **RE**

- **Reprodução:** `fixtures/pp` p01…p10, nos modos estrito e investigativo, com `policies/parameter-example.json`:

  | Fixture | Caso | Exit (estrito/investigativo) |
  |---|---|---|
  | p01 | RSA-1024 | 1/1 |
  | p02 | RSA-4096 | 0/0 (`meets-rule`) |
  | p03 | Tamanho vindo de env | 2/2 (`unresolvedParameters=1`) |
  | p04 | DSA-1024 | 1/1 |
  | p05 | `RSA_PKCS1_PADDING` | 1/1 |
  | p06 | OAEP | 2/0 (string `sha256` no léxico) |
  | p07 | `publicEncrypt` sem opção de padding | 2/0 (`algorithm null`, sem `parameterAssessment`) |
  | p08 | Web Crypto RSA-PSS 1024 | 1/1 |
  | p09 | Opções em `const` | 2/2 |
  | p10 | Desconhecido + MD5 (`md5-param.json`) | 1 |

- **Compatibilidade:** p01 com `policies/example.json` (política antiga) → 0, como antes (RSA = review).
- **Políticas inválidas:** bad1, bad2 e bad3 → exit **3**, com a mensagem "policy input failed" (verificado sem pipe).
- **Paridade CLI ↔ MCP** (`mcp-r4-param.txt`, com `check_policy` e a política de parâmetro carregada no início):

  | Caso | MCP | CLI |
  |---|---|---|
  | Fraco | `blocked` | exit 1 |
  | Forte | `inconclusive` | exit 0 |
  | Dinâmico | `inconclusive`, `unresolved 1` | exit 2 |

  - Por desenho, o MCP nunca emite "no-violation".
  - Também por desenho, o MCP só aceita a política com caminho relativo ao workspace. Um caminho absoluto gera falha genérica de configuração.
- **Limitações:**
  - Padding de assinatura RSA (PSS vs. PKCS#1 v1.5 em `sign`), curvas e hash do OAEP não podem ser regrados.
  - O limite é de 4 regras.
  - p07 não avalia o padding padrão.

#### R3-05 — Integridade vs. autenticidade do revisor — **LI**

- **Reprodução** (`migration.txt`):
  - **M4-04:** um registro com quatro hashes `000…0` é aceito como `current`.
  - **M4-05:** troquei o `reviewerId`, recalculei `recordSha256` com o domínio público `cryptobridge-migration-decision-v1` e obtive `current`.
- **Resultado:** coerente com a documentação:
  - `security.html`: "not authenticated signatures or proof of reviewer identity".
  - `architecture.html`: "describes consistency, not reviewer identity".

#### R3-06 — Utilidade do modo estrito — **LI**

- **Reprodução:** autoverificação do próprio repositório com `policies/example.json`.
  - Resultado `blocked` (exit 1) nos dois modos.
  - `incomplete: true`, `unresolvedOperations: 75`, `gateLexicalFindings: 5.620`, `lexicalOnlyFamilies: 39`.
- **Resultado:** numa base real de porte médio, o modo estrito tende a sair sempre com 1 ou 2. O valor dele está no sinal negativo (bloqueio) e na lista de pendências, não no "verde".
- A documentação assume isso. O R4-01 mostra que o "verde" também não é garantia.

#### R3-07 — Manutenibilidade de `constant()` e `operationArguments()` — **MO**

- **Reprodução:** contagem de linhas.

  | Item | Tamanho |
  |---|---|
  | `constant()` | 136 linhas |
  | `operationArguments()` | 102 linhas |
  | `orderedRecordValue()` | 96 linhas |
  | `analyzeSource()` | 89 linhas |
  | `semantic.js` (total) | 1.643 linhas |
  | Grafo do scanner | 28 módulos, sem ciclos |

- **Resultado:** a refatoração **não é obrigatória** para fechar a Fase 1.
  - O comportamento é coberto por 762 testes.
  - As correções desta rodada entraram em módulos novos e pequenos.
  - É dívida aceita. Recomendo tratar antes da Fase 2.

#### R3-08 — Contrato de `assessMigrationDecision` — **RR**

- **M4-01:** retorna `{"status":"current","artifactsVerified":false,"approvalRequired":true,"executionAuthorized":false}`.
- **M4-06 e M4-07:** um registro que injete `artifactsVerified:true` ou `executionAuthorized:true` vira `invalid`.
- **M4-02 e M4-03:** `verifyMigrationArtifacts` retorna `verified 4` com os bytes corretos e `mismatch` com bytes adulterados.
- **Tipos:** `decision.d.ts:30` declara `artifactsVerified: false` como tipo literal.

#### R3-09 — Nome canônico do repositório — **RR**

- `gh api repos/MxSGameJPS/CryptoBridge` devolve `full_name: MxSGameJPS/cryptobridge`, repositório público.
- Os dois manifestos usam `git+https://github.com/MxSGameJPS/cryptobridge.git`. Os valores são iguais.
- A diferença de caixa nunca foi um defeito funcional.

#### R3-10 — Orçamento de operações — **RR**

- **Valores de `--max-operations`:**

  | Entrada | Exit |
  |---|---|
  | `0` | 3 |
  | `1` | 2 (trunca) |
  | `50000` | 2 (sem truncar, fixture pequena) |
  | `50001` | 3 |
  | `-5` | 3 |
  | `1e3` | 3 |
  | `abc` | 3 |
  | `9007199254740993` | 3 |
  | Vazio | 3 |
  | Flag duplicada | 3 |

- **Truncamento** (fixture `fx/g`):
  - Limites 1 e 3 → `truncated: true`, `incomplete: true`, resultado inconclusivo.
  - Limites 13 e 14 → não truncam.
  - SHA-1 com limite 1 → 1, ou seja, o bloqueio mantém a precedência.
- **Escala** (57.000 chamadas, 30 arquivos × 1.900):

  | Limite | Operações registradas | Motivo do corte | Tempo | RSS máximo |
  |---|---|---|---|---|
  | Padrão | 10.000 | `operation-limit` | 658 ms | 211 MiB |
  | 50000 | 50.000 | `operation-limit` | 995 ms | 241 MiB |

- **MCP:** `scanRestricted` fixa `operationLimit = evidenceTotal = 2048` e ignora `maxOperations`. O limite não foi ampliado.

---

## 5. Achados novos

### R4-01 — Aquisição de handle por rotas não reconhecidas gera "no-violation-detected" (Média)

- **Reprodução:** `fixtures/adv/a01…a06`, `b01`, `b02` e `b04`, com `check <dir> --policy policies/example.json`, sem flag de modo (estrito).
- **Exemplo mínimo (b04):**

  ```js
  const root = typeof window === 'undefined' ? globalThis : window;
  export async function digest(data) {
    return root.crypto.subtle.digest(process.env.HASH_ALGORITHM, data);
  }
  ```

  Saída: exit 0, `no-violation-detected`, nenhuma operação e nenhum `semanticSkipped`.

- **Por que importa:**
  - O R3-01 foi resolvido para escapes de handles *já reconhecidos*. Aqui o handle nunca é reconhecido, então não há o que "escapar".
  - O padrão isomórfico Node/browser (b04) e `createRequire` em ESM (b01) são comuns.
  - O gate estrito existe justamente para não dar "verde" quando não sabe.
- **Mitigações existentes:**
  - A documentação diz genericamente que "missing call patterns … can escape detection".
  - O rótulo `no-violation-detected` é literalmente verdadeiro.
- **Recomendação:**
  - Preferível: fazer `createRequire(...)`, `process.getBuiltinModule`, `import()` não literal, alias ou condicional de `globalThis`/`window`/`self` e acesso computado a `globalThis` marcarem `semanticSkipped`, com motivo próprio. Isso torna a análise `incomplete` e o resultado inconclusivo, sem inventar algoritmo.
  - No mínimo: listar essas rotas explicitamente em `security.html` como limite conhecido do modo estrito.
- **Não é regressão:** b01, b02 e b04 → 0 também em `81294aa`.

### R4-02 — CI de `main` vermelho e sem preview na candidata (Baixa, processo)

- **Evidência:** run 48806887595 (#1598), job `browser-webcrypto (firefox)` (150059557456), etapa "Install isolated browser reference".
  - Erro: `packages.microsoft.com … 403 Forbidden`, "no longer signed", "Failed to install browsers", exit 100.
  - Em consequência, `package-preview` foi pulado. `run_attempt = 1`, sem reexecução.
- **Impacto:**
  - Entre `2145338` e `3dfc9fa` só mudaram documentação e o teste de documentação. O defeito não é do projeto.
  - Ainda assim, a candidata **não tem** prova de CI de `main` verde nem preview próprio.
  - Como a documentação é empacotada, o tarball do toolkit da candidata (`8a5fb658…`, reproduzido localmente em LF e CRLF) difere do verificado (`d87ead02…`).
- **Recomendações:**
  - Reexecutar o #1598, ou disparar um novo run, antes de declarar o encerramento.
  - Avaliar remover da instalação do Firefox a dependência do repositório apt da Microsoft, ou torná-la tolerante a falha.

### R4-03 — Ruído de escape em funções sem algoritmo (Informativo / MO)

- `{ uuid: randomUUID }` e `export const gen = randomBytes` → inconclusivo.
- O comportamento é conservador e aceitável.
- Uma lista de funções "sem parâmetro de algoritmo" isentas reduziria o ruído.

### R4-04 — Desempenho (Informativo)

Mesma máquina e mesma sessão, Node v24.18.0. Tempos em ms:

| Cenário | `3dfc9fa` (2 execuções) | Controle `5a625cc` | 3ª rodada (outra sessão) |
|---|---|---|---|
| P-01 | 7.749 / 6.097 | 4.889 | 4.476 |
| P-02 | 622 / 431 | 590 | 509 |
| P-04 | 1.588 / 1.559 | 1.585 | 1.213 |
| P-05 | 1.055 / 1.189 | 1.020 | 862 |
| P-08 (pesado) | 6.181 / 5.342 | — | — |

- O RSS é praticamente igual: P-01 cerca de 405 MiB, P-08 515 MiB.
- P-01 (2.000 arquivos pequenos) ficou sistematicamente mais lento que o controle. A causa provável é a análise de escape por arquivo.
- Os demais cenários ficaram dentro do ruído. Não é bloqueante.

### Observação — Tipos TypeScript (MO)

- Um consumidor TypeScript estrito, com `skipLibCheck: false` e sem `@types/node`, falha na checagem de tipos (`ts-strict.txt`).
- A causa: `packages/bridge/index.d.ts` importa `node:crypto` e `node:buffer`.
- É normal para uma biblioteca Node, mas não está documentado.

---

## 6. Varredura adversarial por área (resumo)

| Área | O que foi testado | Resultado |
|---|---|---|
| Discovery / FN / FP | 71 probes históricos, 23 adversariais e 7 de falso positivo | Igual à 3ª rodada; R4-01 e R4-03 |
| Precedência do Guardian | Casos mistos bloqueado + inconclusivo | O bloqueio sempre prevalece |
| CBOM | Código inalterado; artefato `cbom-roundtrip` do #1593 | Sem mudança; não verificado localmente nesta rodada |
| JOSE/JWS/JWE | Código inalterado; testes | Sem regressão |
| Runtime/Bridge em Node | `cli-bridge-adapted-r4`; runtime instalado | Idêntico |
| Bridge em navegadores | #1597: Chromium, Firefox e WebKit ok no branch | **#1598: Firefox não executou** (R4-02) |
| Criptografia clássica e PQ | Testes ACVP e RFC 8032; capacidades | Sem mudança |
| Migração | M4-01…M4-07 | §4.4 (R3-05, R3-08) |
| MCP | M-01…M-22, M3-01…M3-08, `check_policy` com regras | Idêntico; paridade ok; limite de 2048 inalterado |
| JS/TS estrito | `tsc --strict` | Observação da §5 |
| LF/CRLF | Testes e tarball | Idênticos |
| Limites | `--max-operations`; P-01…P-08 | §4.4 (R3-10); R4-04 |
| Supply chain e empacotamento | `npm pack` local (LF, CRLF e `2145338`); instalação do runtime | Reprodutível; zero dependências; pacotes privados |

---

## 7. Runtime: leveza e confiabilidade

### 7.1 Tamanho e reprodutibilidade dos pacotes

| Pacote | Revisão | Comprimido | Descompactado | Arquivos | Instalado | Dependências | SHA-256 |
|---|---|---|---|---|---|---|---|
| `cryptobridge-runtime-research` | `2145338` (CI) | 13.305 B | 39.959 B | 14 | 40.425 B (`node_modules`) | 0 | `7cdce7e6…f0ef` |
| idem | `3dfc9fa` (local) | 13.305 B | 39.959 B | 14 | 39.959 B (diretório do pacote) | 0 | `7cdce7e6…f0ef` (**idêntico**) |
| `cryptobridge-research` (toolkit) | `2145338` (CI e local) | 202.924 B | 801.337 B | 126 | 23,7 MB com TypeScript 5.8.3 | 1 (`typescript`) | `d87ead02…f5d7` |
| idem | `3dfc9fa` (local, LF e CRLF) | 203.214 B | 801.596 B | 126 | — | 1 | `8a5fb658…a0e8` |

### 7.2 Tempo de import e memória

| Medida | Ambiente | Mediana | Observação |
|---|---|---|---|
| Import do runtime | L-LF (15 processos) | 11,6 ms (mín. 10,8; máx. 16,6) | ΔRSS ~1,9 MiB, medido de dentro do processo |
| Import `runtime-root` | CI-1593 | 8,6 ms | ΔRSS 7,4 MiB (método do projeto, outro hardware) |
| Import `full-root` | CI-1593 | 275,8 ms | ΔRSS 74,5 MiB (carrega o TypeScript) |

### 7.3 Conclusões

- O Runtime é independente do toolkit e do TypeScript, não tem dependências e é pequeno.
- Os bytes instalados conferem com o manifesto de arquivos do CI (14/14).
- **Distribuição:**
  - `private: true` nos dois manifestos; não há `publishConfig`.
  - `npm view` retorna **E404** para os dois nomes.
  - `publicationAuthorized: false` e `phase2Authorized: false`.
  - Não há publicação nem autorização de publicação.

---

## 8. Documentação e governança

- **Qualidade:** o README tem 9,1 KB e as páginas são claras, com limites explícitos. A página de prontidão é densa, mas rastreável.
- **Honestidade:**
  - A Fase 1 aparece como aberta em 99%.
  - A página diz "Independent and maintainer acceptance remain pending" e "no independent signature or publication authorization".
  - A estimativa de progresso não é tratada como cobertura de teste.
- **Links:** a regressão de link do #1595 foi corrigida sem relaxar o teste.
- **Volume:** `phase-1-dispositions.json` (178 KB) é difícil de auditar (N-06).
- **AGENTS.md** (8,1 KB): as instruções são coerentes com o comportamento observado (aprovação humana; nenhuma execução do código do projeto analisado).
- **Roadmap:** a Fase 2 está condicionada a autorização explícita, coerente com `phase2Authorized: false`.
- **Canal de segurança:** private vulnerability reporting **habilitado**, verificado de forma independente pela API em 2026-12-11.

---

## 9. Respostas às dez perguntas

**1. As 46 constatações foram tratadas adequadamente?**
Sim, com classificação honesta. Contagem pela classificação principal, sem nenhuma regressão:

| Classificação | Quantidade |
|---|---|
| RR | 13 |
| RE | 20 |
| PR | 6 (CB-01, CB-04, CB-14, N-06, N-13, R3-01) |
| LI | 5 |
| MO | 1 |
| NV | 1 (CB-12, local) |

**2. Há defeitos críticos ou bloqueantes novos?**
Nenhum crítico.
- O R4-01 (Média) só é bloqueante para a alegação de que o gate estrito não dá falso favorável.
- O R4-02 é bloqueante de processo para fechar a candidata exata.

**3. O gate estrito dá falso favorável nos cenários examinados?**
- **Sim**, em 10 de 34 cenários de escape e aquisição: a01–a06, a08, b01, b02 e b04. O caso a08 (`eval`) é limitação inerente.
- **Não** nos cenários originais do R3-01 nem com parâmetros desconhecidos.

**4. A arquitetura é adequada?**
Sim, para a Fase 1:
- módulos pequenos e sem ciclos;
- falhas explícitas;
- precedência correta.

O núcleo `semantic.js` continua grande (R3-07).

**5. O Runtime é independente, leve e confiável?**
Sim:
- 13 KB comprimido e zero dependências;
- import de ~9–12 ms;
- bytes reprodutíveis.

A confiabilidade criptográfica depende do OpenSSL e do Web Crypto da plataforma, como está declarado.

**6. Quais riscos residuais exigem aceite do mantenedor?**
- R4-01, se não for corrigido.
- Ausência de autenticidade do revisor (R3-05).
- Modo estrito raramente "verde" em bases reais (R3-06).
- CBOM sem `parameterSetIdentifier` nativo (CB-11).
- Falta de Wycheproof PQ e de fuzzing (CB-14).
- Dependência de apt externo no CI (R4-02).

**7. O que pode ser adiado?**
- R3-07 (refatoração).
- R4-03 (ruído).
- R4-04 (desempenho de P-01).
- Documentação de `@types/node`.
- Wycheproof PQ e fuzzing.
- Regras para padding de assinatura e curvas.
- Redução do JSON de disposições.

**8. A Fase 1 pode ser encerrada tecnicamente?**
**Sim, sob duas condições:**
- (a) O R4-01 é tratado: corrigido (preferível) ou com documentação explícita das rotas e aceite formal do risco.
- (b) O CI de `main` fica verde, com `package-preview`, na revisão efetivamente encerrada.

Não vejo outro impedimento técnico.

**9. Há maturidade para a Fase 2, sob autorização?**
Tecnicamente sim, como base: os contratos são estáveis, o Runtime é separado e há disciplina de evidência. Antes de começar, recomendo:
- refatorar `constant()` e `operationArguments()`;
- generalizar a noção de "aquisição de handle", porque Python tem rotas equivalentes (`importlib`, `__import__`, `getattr`).

Esta avaliação **não** autoriza a Fase 2.

**10. Parecer fundamentado**
**Aprovação técnica condicionada.**

O projeto corrigiu de forma reproduzível os achados prioritários da terceira rodada e não teve regressões no que já estava resolvido.

O que impede uma aprovação incondicional:
- o gate estrito ainda dá "verde" quando o handle criptográfico chega por rotas que o scanner não reconhece, e um padrão isomórfico comum basta para reproduzir isso;
- o CI de `main` está vermelho na candidata.

---

## 10. Parecer final

**Aprovação técnica condicionada** da revisão `3dfc9fa032ca8dea85ba1b19a3be3ae691bcace7` para o encerramento técnico da Fase 1, sujeita a:

1. **R4-01:** marcar como `incomplete` as rotas de aquisição listadas, com fixtures de regressão `b01`, `b02` e `b04` esperando exit 2 nos dois modos. Alternativa mínima: documentação explícita mais aceite formal do risco pelo mantenedor.
2. **R4-02:** CI de `main` 16/16, com `package-preview`, na revisão de encerramento e com os SHA-256 do preview registrados.

Este parecer **não** é auditoria profissional, **não** certifica segurança, **não** autoriza publicação no npm e **não** autoriza o início da Fase 2.

---

## 11. Índice de evidências (`reviews/claude-opus-fase1-r4-evidence/`)

| Arquivo | Conteúdo |
|---|---|
| `npm-test-lf.txt`, `npm-test-autocrlf.txt` | 762/762 em L-LF e L-CRLF |
| `discovery.txt`, `round2-gate.txt`, `mcp.txt`, `mcp-r3.txt`, `mcp-r3.mjs` | Replays históricos, idênticos à 3ª rodada |
| `cli-bridge-original.txt` | Harness original (aborta, como antes) |
| `cli-bridge-adapted-r4.mjs`, `cli-bridge-adaptation.diff`, `cli-bridge.txt` | Harness adaptado e o diff da adaptação |
| `perf*.txt` | P-01…P-08, segunda execução e controle `5a625cc` |
| `migration.txt` | M4-01…M4-07 |
| `max-operations-scale.txt` | Escala com 57 mil chamadas |
| `mcp-r4-param.mjs`, `mcp-r4-param.txt` | Paridade de `check_policy` com regras de parâmetro, e CLI |
| `ts-strict.ts`, `ts-strict.txt` | Consumidor TypeScript estrito |
| `pack-sha256.txt` | SHA-256 dos tarballs locais (LF, CRLF, `2145338` e runtime) |
| `ci/` | Metadados do artefato de preview do #1593 (`SHA256SUMS`, tamanhos, footprint, proveniência) |
| `fixtures/adv`, `fixtures/fp`, `fixtures/pp`, `fixtures/r3-esc` | Fixtures desta rodada e da 3ª |
| `outputs/*.json` | Saídas da CLI por fixture e resumo da autoverificação |

Caminhos locais foram substituídos por `<cbx>`, `<tmp>` ou `<local>`.

A fixture de escala (`fx4/ops`) não foi incluída. Ela é gerada por um laço que cria 30 arquivos com 1.900 chamadas `createHash('sha256')` cada.

*Avaliação gerada por IA (Claude Opus 5.5). Recomenda-se revisão humana antes de usar este documento como base de decisão.*
