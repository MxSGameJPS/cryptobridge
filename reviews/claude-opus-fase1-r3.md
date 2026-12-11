# CryptoBridge — Terceira avaliação técnica independente por IA (Fase 1)

| Campo | Valor |
|---|---|
| Avaliador | Claude Opus 5.5 (`claude-opus-5-5`), Anthropic, via Claude Code |
| Natureza | **Avaliação técnica por inteligência artificial.** Não é auditoria profissional independente, certificação nem atestação de segurança |
| Repositório | https://github.com/MxSGameJPS/CryptoBridge (GitHub informa o nome canônico `MxSGameJPS/cryptobridge`) |
| Revisão candidata | `7b44e31faf97e768ecba24981c489f3c139d46a4` (= `origin/main`; commit de 2026-12-10 22:25 −03:00) |
| Versão | 0.1.0 Research Preview, Apache-2.0, Fase 1 (ecossistema JavaScript) |
| Avaliações anteriores do mesmo avaliador | `reviews/claude-opus.md` (CB-01…CB-16) e `reviews/claude-opus-fase1.md` (N-01…N-13, commit `81294aa`) |
| Data | 2026-12-10 |

**Restrições cumpridas:**

- Nenhum arquivo do repositório foi alterado. Os clones são externos, e `git status --porcelain` no clone `r3` está vazio.
- Nenhum commit foi feito e nada foi publicado no npm. A Fase 2 não foi iniciada.
- Os probes históricos rodaram **sem modificação**. O único harness adaptado (`cli-bridge-probes.mjs`) foi copiado para fora do repositório; a adaptação está documentada (§3.3) e o resultado do original está registrado separadamente.

Esta avaliação **não concorda automaticamente** com as disposições do mantenedor nem com as minhas conclusões anteriores. A seção 6.3 registra um falso negativo do gate estrito que as minhas duas avaliações anteriores não detectaram. Na rodada passada eu afirmei que não havia "falso aprovado no modo estrito". Essa afirmação estava errada e é corrigida aqui.

---

## 1. Resumo executivo

Entre `81294aa` e `7b44e31` entraram 23 commits: 83 arquivos, +3.164/−2.516. Nos pacotes, foram 34 arquivos, +929/−559.

O trabalho fechou de forma verificável a maior parte dos 13 apontamentos da segunda rodada:

- **N-02:** comentários deixaram de tornar o gate estrito inconclusivo.
- **N-03:** com `.gitattributes`, um checkout com `core.autocrlf=true` passa 732/732 e gera um tarball com SHA-256 **idêntico** ao do checkout LF.
- **N-04:** o estado `review-required` é alcançável com um relatório real da CLI, e `verifyMigrationArtifacts` compara bytes.
- **N-05:** a CBOM ganhou componentes candidatos opt-in.
- **N-08, N-09, N-10, N-11 e N-12:** corrigidos, com evidência reproduzida.

O CI de #1556 a #1563 foi verificado via API: os 7 runs terminaram em `success`, e #1563 teve 16/16 jobs.

**O que impede a aprovação sem condições:**

1. **R3-01 (Média, P1) — falso "no-violation-detected" no modo estrito.**
   - Situação: o handle criptográfico (`crypto`, `subtle`, `createHash`) chega à chamada por parâmetro de função, propriedade de objeto, array, `bind`, função de ordem superior ou alias `const subtle = globalThis.crypto?.subtle`, **e** o algoritmo não é literal.
   - Resultado: a chamada não gera operação nem evidência léxica, e `check --strict` devolve **exit 0**. Reproduzido em 9 de 9 variantes; por exemplo, `function h(c){ return c.createHash('md'+'5') }` dá exit 0.
   - O defeito é anterior a esta revisão (confirmado em `81294aa`) e contradiz a documentação, que diz que "escaping aliases… remain unresolved".
2. **N-01 parcial / R3-02:** curvas Web Crypto em formas literais diretas agora são resolvidas. Mesmo assim, as operações do próprio `packages/bridge/webcrypto.js` não aparecem no autoinventário (0 operações), justamente pelo padrão de R3-01.
3. **N-07 não resolvido:** a API do GitHub retorna `private-vulnerability-reporting: {"enabled": false}`. Depende de ação do operador.
4. **R3-03 — registro de disposições desatualizado:**
   - `assessedRevision` aponta `545779a`, e `currentVerifiedCheckpoint` aponta `6f5ee25`/`2c980aa`/CI #1522.
   - A página de prontidão diz que "Main CI #1561 was still running" e cita um digest do Toolkit (`5f18ecf0…`, 120 arquivos) que não corresponde nem a #1561 (`07d363c7…`) nem a #1563 (`621348e6…`, 121 arquivos).

**Parecer (§17): Aprovação técnica condicionada.**

- Condições: tratar ou documentar com destaque R3-01, reconciliar o registro de disposições com `7b44e31` e habilitar o canal privado de vulnerabilidades (ou declarar formalmente que ele não existe).
- A aprovação da Fase 1 **não** autoriza publicação no npm nem início da Fase 2.

---

## 2. Ambiente e metodologia

| Item | Valor |
|---|---|
| SO | Windows 11 Pro 10.0.26300, x64 |
| CPU | AMD Ryzen 5 5600G |
| Node | v24.18.0 (OpenSSL 3.5.7) |
| Shell | Git Bash (POSIX) |
| Clones | `r3`: `core.autocrlf=false`, revisão `7b44e31`, `npm ci --ignore-scripts`<br>`r3crlf`: `core.autocrlf=true`, mesma revisão<br>`lf`: revisão `81294aa`, para teste de regressão<br>Todos fora do repositório |
| CI | GitHub Actions, consultado com `gh api` e `gh run download`. Linux, AMD EPYC 9V45, Node 22 e v24.22.3, OpenSSL 3.5.9 |
| Python | Ausente localmente. Por isso CX-006 e CX-007 foram verificados apenas pelo artefato de CI |

**Métodos:**

- Leitura de código e documentação.
- Execução da suíte de testes nos dois modos de checkout.
- Replay inalterado dos probes históricos.
- Novos probes adversariais, com fixture e saída preservadas.
- Reprodução local do empacotamento e comparação com os artefatos do CI.

Nenhum benchmark é extrapolado. Os números de desempenho valem para esta máquina e, separadamente, para o runner do CI.

---

## 3. Comandos e resultados brutos

### 3.1 Testes

| Execução | Resultado |
|---|---|
| `npm test`, checkout LF (`r3`) | **732 pass / 0 fail / 0 skip**, ~53 s |
| `npm test`, checkout `core.autocrlf=true` (`r3crlf`) | **732 pass / 0 fail / 0 skip** |
| CI #1563, Node 24 | 732 pass |
| CI #1563, Node 22 | 729 pass e 3 skip (testes 371, 566 e 567 exigem PQ nativo do Node 24) |
| CI #1563, Windows `filesystem-platform` (Node 24) | suíte completa, 732/732 |

### 3.2 CI verificado

| Run | ID | Commit / branch | Resultado |
|---|---|---|---|
| #1556 | 48686206513 | `0d4f207c` fix/phase1-p3-native-signature-arguments | 15 success, 1 skipped (Package-preview, esperado em branch) |
| #1558 | 48686624344 | `0d5aad75` refactor/phase1-p2-source-resolver | 15 success, 1 skipped |
| #1559 | 48686656392 | `0d4f207c` main | 16/16 |
| #1560 | 48687212888 | `ec6d1477` docs/phase1-review-reconciliation | 15 success, 1 skipped |
| #1561 | 48689756053 | `ec6d1477` main | 16/16 |
| #1562 | 48689971210 | `7b44e31f` docs/phase1-verified-reconciliation | 15 success, 1 skipped |
| #1563 | 48690332490 | `7b44e31f` main | 16/16 |

Artefatos de #1563:

- **Revalidação Codex:** 41/41 verificações, `revision` = `7b44e31…`.
- **Wycheproof:** Ed25519 com 210 casos e ECDSA P-256 com 484 casos, sem falhas.
- **Proveniência:** `verified-lock-consistency`, `installedFilesAttested: false`, `independentSignatureVerified: false`, `publicationAuthorized: false`.

CI verde **não** reclassificou nenhum apontamento nesta avaliação. Ele apenas confirma que os testes do próprio projeto passam.

### 3.3 Probes históricos (inalterados)

| Probe | Resultado em `7b44e31` | Comparação com `e384cbf` |
|---|---|---|
| `discovery-probes.mjs` | **63 PASS / 2 PARTIAL / 6 FAIL** | Vereditos e colunas de operação idênticos |
| `cli-bridge-probes.mjs` original | Exit 1 em B-06: `createBridge` lança `Missing provider method: encapsulate` | Idêntico. O defeito é do harness, que usa um provider de teste incompleto |
| `cli-bridge-adapted-r3.mjs` (cópia adaptada) | G-00…G-09 = 1,1,1,1,1,2,2,1,1,1<br>G-10 = 3; G-11 = 2 (ENOENT saneado); G-12 e G-13 = 0<br>B-01…B-09 idênticos | Idêntico |
| `round2-gate` R-01…R-40 | Ver §6.2 | 7 mudanças, todas esperadas pelas remediações |
| `mcp-probe.mjs` M-01…M-22 | Igual, exceto M-14 a M-17: frame de 20 KB → `-32700 id:null`, ping seguinte ok, exit 0, stderr vazio | N-11 corrigido |
| `perf-probes` | Dentro do ruído local (§13) | ≈ |

**Adaptação documentada:** `cli-bridge-adapted-r3.mjs` difere do harness da rodada anterior (`reviews/claude-opus-fase1-evidence/cli-bridge-adapted.mjs`) apenas nas trocas `'../lf/index.js'` → `'../r3/index.js'` e `'..','lf'` → `'..','r3'`. Os critérios não mudaram.

### 3.4 Probes novos desta rodada

Todas as saídas estão em `reviews/claude-opus-fase1-r3-evidence/`.

| Probe | Arquivo |
|---|---|
| Escape do handle criptográfico (R3-01) | `r3-01-escape.txt`, `fixtures/esc/e1…e11` |
| Web Crypto (N-01) | `fixtures/wc*`, `fixtures/wcr-*` |
| Migration de ponta a ponta (N-04) | `migration.txt`, `fixtures/mig` |
| Diferenciação de parâmetros na CBOM (N-05) | `fixtures/cb/*` |
| Opções ECDSA no Bridge (N-12) | `bridge-n12.txt` |
| Limites de frame do MCP (N-11) | `mcp-r3.mjs`, `mcp-r3.txt` |
| Cifras e N-10 | `ciphers.txt` |
| Empacotamento | `pack-sha256.txt` |
| Testes | `npm-test-lf.txt`, `npm-test-autocrlf.txt` |
| Laboratório e capabilities | `lab.json`, `caps.json` |

---

## 4. Reavaliação dos 36 apontamentos

**Siglas de classificação:**

| Sigla | Significado |
|---|---|
| **RE** | Resolvido dentro do escopo |
| **PR** | Parcialmente resolvido |
| **NR** | Não resolvido |
| **RG** | Regressão |
| **LI** | Limitação inerente ao escopo |
| **DM** | Dependente de decisão do mantenedor |
| **NV** | Não verificável no ambiente disponível |

**Impacto no fechamento da Fase 1:** **Bloq.** = condição; **Nenh.** = nenhum; **Obs.** = observação.

### 4.1 CB-01…CB-16 (primeira avaliação)

| ID | Problema original | Remediação | Evidência reproduzível | Resultado observado | Limitação residual | Grav. atual | Class. | Impacto |
|---|---|---|---|---|---|---|---|---|
| CB-01 | Formas idiomáticas de chamada não geravam operação | Resolução de bindings ESM/CJS, aliases, wrappers fechados, `source-resolver.js` | `discovery-probes` FN-01…05 e FN-16…19 PASS; R-21 (CJS sem extensão) → 1 | Formas diretas resolvidas | Receptores que escapam (parâmetro, objeto, array, `bind`, alias de `globalThis.crypto?.subtle`) **somem sem marca de incerteza** (R3-01) | **Média** | **PR** | **Bloq.** (via R3-01) |
| CB-02 | API e tabela de algoritmos estreitas | Tabela expandida (aliases OpenSSL, secp256k1, padding RSA, DSA, PQ) | `ciphers.txt`; R-27 e R-29 → 1 | Cobertura ampla em `node:crypto` | FN-06 (3DES como operação) e FN-36 (léxico 3DES/RC4/Blowfish) | Baixa | PR | Nenh. |
| CB-03 | JWT `none`/HMAC/curvas; só `jsonwebtoken` | Adaptadores JOSE adicionais com fixtures | Testes do projeto (732/732) | Sem regressão | Bibliotecas não cobertas continuam invisíveis | Baixa | PR | Nenh. |
| CB-04 | `check` fail-open | Modo estrito como padrão; exits 0/1/2/3 | G-00…G-13 idênticos; e10 (`createHash(env)` direto) → 2 | Correto para chamadas resolvidas | **Fail-open para chamadas não reconhecidas** (R3-01). A página de prontidão já marca CB-04 como `partial` | **Média** | **PR** | **Bloq.** |
| CB-05 | Exit 2 sobrecarregado e com precedência sobre o bloqueio | Bloqueio prevalece sobre inconclusivo | G-07 e G-08 → 1; autoverificação → 1 apesar de 62 operações não resolvidas | Correto | — | Info | RE | Nenh. |
| CB-06 | Exclusões ignoradas sem rastreio | Exclusões registradas; aninhadas → inconclusivo (N-08) | R-24 → 2 | Correto | Conteúdo excluído não é analisado (declarado) | Baixa | RE | Nenh. |
| CB-07 | Precisão e revocação léxicas | Contexto AST (comentário/string/identificador) e `fileRole` | FP-01, FP-02, FP-04 e FP-05 persistem; comentários agora são advisory | Igual ao histórico | Strings ainda abrem o gate (5.367 na autoverificação) | Baixa | LI | Obs. |
| CB-08 | Consumo de recursos | Limites de entradas, operações e duração | P-01…P-08 dentro do ruído; léxico de 8 MiB limitado | Truncamento explícito, fail-closed | Projetos médios truncam em 10.000 operações (P-08) | Baixa | RE | Nenh. |
| CB-09 | Bridge: maleabilidade, codificação, provider, chaves | Allowlist, contrato de provider, opções ECDSA explícitas | B-01…B-09; N12-01…12 | B-01: high-S ainda aceito em DER (documentado; low-S exige P1363) | DER não canônico quanto ao S | Baixa | LI | Nenh. |
| CB-10 | Modelo de política | Política versionada, com digest | `policies/example.json`; base 0.6.0 | Funcional | Sem limiar de parâmetro: RSA-1024, RSA-4096 e DSA-1024 recebem o mesmo `review` (R3-04) | Baixa | DM | Obs. |
| CB-11 | CBOM incompleta frente ao CycloneDX 1.6 | `cryptoProperties`, propriedades, candidatos opt-in | `fixtures/cb/*`; job `cbom-schema` do CI | Valida contra o schema; parâmetros preservados em `properties` | `parameterSetIdentifier` RSA e padding ficam fora de `cryptoProperties` | Baixa | PR | Nenh. |
| CB-12 | Inventário de dependências | npm/Yarn/pnpm/Bun com referências reais | Só artefatos de CI | — | Não reproduzido localmente | Baixa | NV | Nenh. |
| CB-13 | `O_NOFOLLOW` e caminhos em erros | `dev/ino`, rejeição de links, erros saneados | G-11, M-17, M-18 | Correto | Não é atômico contra escritor concorrente hostil; não é sandbox (declarado) | Baixa | LI | Nenh. |
| CB-14 | Lacunas de teste | 732 testes, ACVP, Wycheproof Ed25519/P-256, suíte completa em Windows/macOS | §3.1 | Melhorou | Sem Wycheproof ML-KEM/ML-DSA e sem fuzzing | Baixa | PR | Nenh. |
| CB-15 | Cadeia de suprimentos do CI | Actions fixadas por SHA | Workflows | Igual | — | Info | RE | Nenh. |
| CB-16 | Licenciamento | LICENSE e NOTICE Apache-2.0 | Arquivos e manifestos | Igual | — | Info | RE | Nenh. |

### 4.2 CX-001…CX-007 (Codex)

| ID | Problema original | Evidência | Resultado | Limitação | Grav. | Class. | Impacto |
|---|---|---|---|---|---|---|---|
| CX-001 | Transição RS256 → PS512 | Revalidação de #1563 | 41/41 | — | Baixa | RE | Nenh. |
| CX-002 | Papéis de wrap/unwrap | Idem | ok | — | Baixa | RE | Nenh. |
| CX-003 | Fixture só com manifesto | Idem | ok | — | Baixa | RE | Nenh. |
| CX-004 | Wrapper fechado | Idem; e1–e9 (R3-01) | ok para wrapper fechado | Para chamadores abertos ou com escape, a documentação diz "remain uncertain", mas na prática eles **não são marcados** (R3-01) | Baixa | PR | Obs. |
| CX-005 | Catálogo de suítes | `capabilities --probe-suites`: 4 disponíveis | ok | Node 22 sem PQ nativo | Baixa | RE | Nenh. |
| CX-006 | Links do replay | Só artefato de CI (`python3` ausente) | 41/41 no CI | Não reproduzido localmente | Info | NV (local) / RE (CI) | Nenh. |
| CX-007 | Identidade do build do scanner | Idem | ok | O fingerprint não é atestação (declarado) | Info | NV (local) / LI | Nenh. |

### 4.3 N-01…N-13 (segunda avaliação)

| ID | Problema original | Remediação (commit) | Evidência | Resultado observado | Limitação residual | Grav. atual | Class. | Impacto |
|---|---|---|---|---|---|---|---|---|
| N-01 | Curvas Web Crypto nunca resolvidas | `996dfba` | `fixtures/wc*` | `generateKey`/`importKey` (raw e jwk) com literal inline → P-256/P-384; `sign` herda curva e `configuredHash` via `webcrypto.subtle` | `null` (fail-closed) com objeto `const`, spread, parâmetro, env, `deriveBits` ou leitura intermediária. Com receptor `globalThis.crypto.subtle`, o `sign` perde a proveniência (wc2 → exit 2). Com o alias `const subtle = globalThis.crypto?.subtle`, a chamada **nem é registrada** (R3-02) | Baixa-Média | **PR** | Obs. |
| N-02 | Comentário torna o gate inconclusivo | `e5710b2`, `6eba17e` | R-01, R-03 e R-35: 2 → 0 | Corrigido; erro de parse continua dando 2 (OK-28) | Na autoverificação, só 8 de 5.375 achados léxicos eram comentários; strings dominam (R3-06) | Baixa | RE | Nenh. |
| N-03 | Sem `.gitattributes`; Windows/macOS só com subconjunto | `168ad10`, `6f5ee25` | §3.1; `pack-sha256.txt` | autocrlf=true: 732/732, tarball **idêntico bit a bit** (`621348e6…`), lockfiles sem CR | — | Info | **RE** | Nenh. |
| N-04 | Hashes não verificados; `recommend-review` inalcançável | `996dfba` | `migration.txt` M-R01…M-R10 | `plan` real → `review-required`; registro aceito; `verify` com bytes corretos → `verified 4`; adulterados → `mismatch`; 3 de 4 → `unverified`; relatório adulterado → `invalid`; `executionAuthorized:true` → `invalid` | O **registro** ainda aceita hash nulo (`'0'×64`); só o `verify` detecta. Editar `reviewerId` e recalcular o digest sem chave dá `current`. Documentado: "describes consistency, not reviewer identity" | Baixa | **RE** (escopo) / LI (autenticidade) | Nenh. |
| N-05 | Candidatos invisíveis no CycloneDX | `0216546` | Autoscan com `--include-candidate-components` | P-256, ML-KEM, ML-DSA e Ed25519 viram componentes com `identity-resolution=possible-algorithm-family` | Opt-in: sem a flag, consumidores continuam sem vê-los | Baixa | RE | Nenh. |
| N-06 | ~2 MB de documentação; registros defasados | `f7b8938`…`7b44e31` | Tamanhos (§14) | README caiu de 226 KB para 5 KB | `phase-1-dispositions.json` (147 KB) e `claude-opus-remediation.md` (312 KB) com revisão e digest defasados (R3-03) | Baixa | **PR** | **Bloq.** (R3-03) |
| N-07 | Sem canal privado de vulnerabilidades | — | `gh api …/private-vulnerability-reporting` → `{"enabled":false}` | SECURITY.md diz, honestamente, "not verified as enabled" | Canal inexistente | Baixa | **NR / DM** | **Bloq.** (decisão do operador) |
| N-08 | Infraestrutura aninhada excluída sem efeito | `996dfba` | R-24: 0 → 2 | Corrigido | — | Info | RE | Nenh. |
| N-09 | `require('./c')` CJS sem extensão | `ed8e3ab` | R-21: 2 → 1 | Corrigido | ESM sem extensão continua `null` (OK-24, correto pela semântica ESM) | Info | RE | Nenh. |
| N-10 | Aliases OpenSSL, secp256k1, padding RSA, DSA | `8463b4e`, `8c340fb`, `5c3e3f1`, `f3095ce` | R-27 e R-29 → 1; `ciphers.txt` | secp256k1, `modulusLength` 1024 do DSA e `RSA_PKCS1_PADDING` capturados | — | Info | RE | Nenh. |
| N-11 | Um frame > 16 KiB encerrava a sessão | `f29db56` | M-14…M-17; M3-01…M3-08 | 1º frame grande → `-32700` e a sessão segue; 2º frame ou > 64 KiB → fail-closed com stderr genérico; 8 MiB sem newline → exit 1 com memória limitada; 17 scans enfileirados → 17 respostas | Um cliente malicioso ainda derruba a sessão no 2º frame (é o desenho) | Info | RE | Nenh. |
| N-12 | Opções ECDSA passavam pelo argumento `context` | `9497a5e`, `0d4f207` | `bridge-n12.txt` | Rejeitados: getter, herança, chave extra, Uint8Array, lowS+DER. Ed25519 rejeita argumento extra; ML-DSA rejeita não-bytes | Sobrecarga posicional mantida. Proxy aceito (2 traps lidos; documentado como "no proxy sandbox"). Autoinventário sem o Bridge Web Crypto (R3-02) | Info | RE (validação) / PR (autoinventário) | Nenh. |
| N-13 | `semantic.js` com ~2.030 linhas; desenvolvimento por IA em linha única | `d88822b`, `0d5aad7` | Grafo de imports | 6 módulos novos, **sem ciclos** (DFS). `semantic.js`: 1.623 linhas e 54 funções; `constant()` sozinho tem 136 linhas. `closed-map.js`: 651 | Complexidade residual; a governança (fluxo único de implementação por IA) não mudou | Info | PR | Obs. |

**Contagem:**

| Classificação | Apontamentos |
|---|---|
| RE | 16 |
| PR | 10 (CB-01, CB-02, CB-03, CB-04, CB-11, CB-14, CX-004, N-01, N-06, N-13) |
| LI | 4 (CB-07, CB-09, CB-13, CX-007) |
| NR/DM | 2 (N-07, CB-10) |
| NV | 2 (CB-12, CX-006) |
| RG | **0** |

N-04 e N-12 têm classificação dupla porque o escopo e o residual foram avaliados separadamente.

---

## 5. Residuais históricos

| Residual | Situação em `7b44e31` | Nota |
|---|---|---|
| FN-06 | FAIL: 3DES como operação (taxonomia) | Inalterado. Baixo impacto: `createCipheriv('des-ede3-cbc')` → `review` via léxico |
| FN-36 | FAIL: léxico 3DES/RC4/Blowfish | Inalterado |
| FP-01 | FAIL: RSA em comentário | Agora advisory e não abre mais o gate estrito; a precisão do inventário segue igual |
| FP-02 | FAIL: RSA em string | Inalterado; abre o gate (2) |
| FP-04 | PARTIAL: `.d.ts` com P-256/RSA/MD5 | Advisory apenas em comentário |
| FP-05 | FAIL: SHA-1 em fixture de teste como operação | Inalterado; mitigável com `--no-include-tests` |
| OK-24 | ESM sem extensão → `null` | Correto pela semântica ESM; fail-closed |
| OK-28 | Erro de parse → só léxico | Fail-closed (2) |

---

## 6. Discovery e Guardian

### 6.1 Discovery

**Pontos positivos:**

- Resolução de bindings, aliases e CJS.
- Parâmetros estruturados: `modulusLength`, `rsaPadding`, `parameterSetIdentifier`, `configuredHash`.
- Contexto AST na camada léxica.

**Autoscan (`scan .`):** 148 operações e 5.463 achados léxicos.

| Algoritmo | Operações |
|---|---|
| SHA-256 | 49 |
| `null` | 62 |
| Ed25519 | 15 |
| SHA-1 | 14 |
| SHA-512 | 4 |
| P-384 | 3 |
| ML-DSA | 1 |

**Falsa sensação de segurança:** o inventário cobre o que o resolvedor reconhece. Uma chamada não reconhecida **não vira incerteza: vira ausência** (R3-01).

- O relatório fala em operações "não resolvidas", mas só conta como não resolvido o que foi reconhecido como chamada criptográfica.
- Assim, a ausência de evidência pode ser lida como evidência de ausência, como mostram os casos `e1…e9`.

### 6.2 Guardian — mudanças do gate (round-2, R-01…R-40)

| Probe | `e384cbf` | `7b44e31` | Motivo |
|---|---|---|---|
| R-01: comentário com SHA-256 | 2 | 0 | N-02 |
| R-03: sha256 + comentário "MD5 removed" | 2 | 0 | N-02 |
| R-35: md5 em comentário de bloco | 2 | 0 | N-02 |
| R-21: `require` CJS sem extensão | 2 | 1 | N-09 |
| R-24: `src/node_modules` aninhado | 0 | 2 | N-08 |
| R-27: `'RSA-MD5'` | 2 | 1 | N-10 |
| R-29: `sha1WithRSAEncryption` | 2 | 1 | N-10 |

As outras 33 linhas não mudaram. R-40 (string `'checksum: md5'`) continua dando 2, o que é coerente: strings permanecem no gate.

**Autoverificação** (`check . --policy policies/example.json`):

- Exit 1, `blocked` (há SHA-1 bloqueado pela política de exemplo).
- `incomplete: true`, 62 operações não resolvidas, 5.367 achados léxicos de gate e 8 advisory.
- Com `--no-include-tests`: 30 operações não resolvidas e 2.418 achados léxicos.

O bloqueio prevalece corretamente. O volume léxico, porém, mostra que em repositórios reais o modo estrito só dá 0 quando não existe nenhum texto criptográfico (limitação R3-06).

### 6.3 Falso negativo do gate estrito (R3-01)

Política `policies/example.json` (bloqueia MD5 e SHA-1), modo estrito (padrão).

| Caso | Código essencial | Ops | Léxico | Exit |
|---|---|---|---|---|
| e1 | `async function h(subtle,d){ return subtle.digest('SHA-'+'1', d) }` chamada com `h(globalThis.crypto.subtle, …)` | 0 | 0 | **0** |
| e2 | `function h(c){ return c.createHash('md'+'5') }` chamada com `h(crypto)` | 0 | 0 | **0** |
| e3 | `function h(c,a){ return c.createHash(a) }` chamada com `h(crypto,'md'+'5')` | 0 | 0 | **0** |
| e4 | `const subtle = globalThis.crypto?.subtle; subtle.digest('SHA-'+'1', …)` | 0 | 0 | **0** |
| e5 | `const c = { lib: crypto }; c.lib.createHash('md'+'5')` | 0 | 0 | **0** |
| e6 | `const fns = [crypto.createHash]; fns[0]('md'+'5')` | 0 | 0 | **0** |
| e7 | `const { createHash: ch } = crypto; const f = ch.bind(crypto); f('md'+'5')` | 0 | 0 | **0** |
| e8 | `const run = (fn,a) => fn(a); run(createHash, 'md'+'5')` | 0 | 0 | **0** |
| e9 | Classe com `this.lib = lib` e `this.lib.createHash(process.env.HASH_ALG)` | 0 | 0 | **0** |
| e10 (controle) | `crypto.createHash(process.env.HASH_ALG)` direto | 1 (`null`) | 0 | 2 |
| e11 (controle) | Receptor por parâmetro, com literal `'md5'` | 0 | 1 (string) | 2 |

- **Não é regressão:** em `81294aa` (clone `lf`), e1, e2 e e9 também dão exit 0.
- **Por que as rodadas anteriores não viram:** os probes G-03…G-09 e R-xx testavam receptores resolvidos ou literais visíveis à camada léxica.

---

## 7. Guardian: semântica dos códigos

| Exit | Significado | Avaliação |
|---|---|---|
| 0 | `no-violation-detected` | O nome é honesto, mas o gate o emite mesmo quando a cobertura é zero (R3-01) |
| 1 | `blocked` | Prevalece sobre truncamento e arquivos inválidos (correto) |
| 2 | `inconclusive` | Mais preciso depois de N-02 |
| 3 | uso inválido | `check` sem `--policy` → 3 (correto) |

`--investigative` devolve 0 em casos que o modo estrito considera 2 (`wcr-oc`, `wcr-param`). É fail-open por definição, e isso está documentado.

---

## 8. Runtime e Bridge

**Runtime:**

- Tarball local com SHA-256 `3a916ef6a498f065ba241956c956a8b3f05a548428856d930c83ecc419b0c460`, **idêntico** a #1561 e #1563.
- Instalado: 39.895 bytes, 1 pacote, 0 dependências.
- Tempo de import (15 amostras, esta máquina): mediana de 15,4 ms e +1,95 MB de RSS.
- No CI #1563 (Linux EPYC), o import mediu 6,47 ms e 8,11 MB. Os dois resultados não são comparáveis: máquina e método diferem.

**Bridge (N-12, §4.3):**

- A validação de opções lê só propriedades de dados próprias: sem símbolos, getters ou herança.
- Um `Proxy` passa porque não intercepta `getOwnPropertyDescriptor` com valor divergente consistente. Isso não é falha, porque a documentação nega sandbox de proxy.

**Laboratório:** `lab 3` executou 4 suítes, todas `passed`, com 4/4 checagens negativas cada. É medição local e não deve ser extrapolada.

**Autoinventário (N-12):**

- `packages/providers/node.js` aparece com candidatos: `generateKeyPairSync` → Ed25519/ML-DSA/ML-KEM/P-256, e `encapsulate`/`decapsulate` → ML-KEM.
- `packages/bridge/webcrypto.js`, que usa `const subtle = globalThis.crypto?.subtle`, tem **0 operações**, apenas 9 strings léxicas (R3-02).

Uso de primitivas nativas (`node:crypto`, Web Crypto) **não** equivale a segurança integral dos protocolos ou aplicações que consomem o Bridge. Gestão de chaves, nonce/contexto, canonicalização de mensagens e autenticação de pares continuam responsabilidade do consumidor.

---

## 9. CBOM / CycloneDX

**Diferenciação de parâmetros** (`fixtures/cb/*`):

| Par comparado | Onde a diferença aparece |
|---|---|
| RSA-1024 vs RSA-4096 | `cryptoProperties` idêntico (`{"assetType":"algorithm"}`); só `properties` difere (`cryptobridge:rsa-modulus-length-bits`) |
| PKCS#1 v1.5 vs OAEP | `cryptobridge:rsa-padding` |
| SHA-1 de assinatura vs SHA-1 de hash | `cryptobridge:purpose` |
| AES-128 vs AES-256; ML-DSA-44 vs ML-DSA-87 | `parameterSetIdentifier` (campo padrão) |

O `diff` entre relatórios distingue todos esses pares.

**Consequência:** um consumidor CycloneDX que lê só os campos padrão não distingue RSA fraco de forte nem o tipo de padding. Gravidade Baixa, já registrada em CB-11.

**N-05:** os candidatos opt-in estão corretos. O rótulo `possible-algorithm-family` não induz a ler possibilidade como uso.

---

## 10. Migration

| Propriedade | Situação | Evidência |
|---|---|---|
| **Integridade** do registro | O digest SHA-256 com domínio (`cryptobridge-migration-decision-v1`) detecta edição acidental | M-R07 → `invalid` |
| **Autenticidade** | **Não existe.** O digest não tem chave: quem edita o registro pode recalculá-lo | M-R08 → `current`; documentado ("not reviewer identity") |
| **Autorização** | Sempre `approvalRequired: true` e `executionAuthorized: false`; registro com `true` → `invalid` | M-R10 |
| **Igualdade de bytes** dos artefatos | `verifyMigrationArtifacts` com bytes fornecidos explicitamente | M-R03, M-R04, M-R05 |
| Vínculo com a evidência | Relatório adulterado → `invalid` | M-R09 |

`recordMigrationDecision` aceita hash nulo (`'0'.repeat(64)`), e isso só aparece como `unverified` quando alguém chama `verify`. É coerente com o desenho em duas etapas. O problema é que o estado `current` de `assessMigrationDecision` pode ser lido como "artefatos conferidos". Fica como melhoria opcional (R3-08).

---

## 11. MCP local

- **Isolamento lógico:** projetos registrados, caminhos relativos, rejeição de links e hard links, identidade `dev/ino`, erros genéricos (M-01…M-22).
- **Não é sandbox:** roda no mesmo processo e com o mesmo usuário, sem isolamento do sistema operacional. A documentação declara isso.
- **N-11:** o comportamento segue o desenho (§4.3), e o limite de memória sem newline (8 MiB) foi confirmado.

---

## 12. Modularização (N-13)

| Módulo | Linhas | Importa |
|---|---|---|
| `module-binding.js` | 90 | — |
| `ast-values.js` | 43 | — |
| `algorithm-evidence.js` | 88 | native-signature-aliases, module-binding |
| `literal-attribution.js` | 57 | rules, module-binding, ast-values |
| `source-resolver.js` | 230 | public-key-metadata, commonjs-literal, module-binding, ast-values |
| `semantic.js` | 1.623 | 13 módulos |

- O grafo não tem ciclos. Maior fan-in: `class-value.js` (6) e `module-binding.js` (4).
- Maiores funções de `semantic.js`: `constant` (136 linhas), `operationArguments` (102), `orderedRecordValue` (96) e `analyzeSource` (80).

A extração é real, mas a complexidade central continua concentrada em `semantic.js`. **PR.**

---

## 13. Empacotamento e desempenho

| Pacote | Fonte | SHA-256 | Tamanho |
|---|---|---|---|
| Runtime | CI #1561 | `3a916ef6…c460` | 13.269 / 39.895 / 40.361, 14 arquivos, 0 deps |
| Runtime | CI #1563 | `3a916ef6…c460` | idem |
| Runtime | local LF | `3a916ef6…c460` | instalado: 39.895 |
| Toolkit | CI #1561 (`ec6d1477`) | `07d363c7…d56f` | 189.387 / 750.667, 121 arquivos |
| Toolkit | CI #1563 (`7b44e31`) | `621348e6…fea0` | 189.857 / 752.431, 121 arquivos |
| Toolkit | local LF | `621348e6…fea0` | — |
| Toolkit | local autocrlf=true | `621348e6…fea0` | — |

A reprodução bit a bit foi confirmada. Os artefatos de #1561 e #1563 foram verificados **separadamente**; a diferença entre os dois Toolkits vem só da documentação.

**Desempenho local** (perf-probes, esta máquina):

| Probe | Tempo | Memória / estado |
|---|---|---|
| P-01 | 4.476 ms | 408 MiB |
| P-02 | 509 ms | truncado |
| P-04 | 1.213 ms | 305 MiB |
| P-05 | 862 ms | 235 MiB |
| P-08 heavy | 4.215 ms | 515 MiB; truncado em 10.000 operações (166/800 arquivos analisados) |

No CI #1563 (EPYC), o import `full-root` mediu 181 ms e 75 MB. Esses valores valem só para os respectivos ambientes.

---

## 14. Documentação, N-06 e N-07

| Documento | Bytes |
|---|---|
| README.md | 5.018 (era 226 KB) |
| research.html | 43.789 |
| phase-1-readiness.html | 32.368 |
| security.html | 22.052 |
| roadmap.html | 19.894 |
| architecture.html | 11.958 |
| runtime.html | 8.700 |

A consolidação ficou clara e honesta quanto aos limites, por exemplo: "not a complete inventory", "not reviewer identity", "fingerprint is not authentication" e "Private vulnerability reporting has not been verified as enabled".

**Defasagens (R3-03):**

- `phase-1-dispositions.json` → `assessedRevision: 545779a`.
- `currentVerifiedCheckpoint` → `6f5ee25`/`2c980aa`/CI #1522, embora o código de bridge, MCP e discovery tenha mudado depois.
- A página de prontidão diz que "Main CI #1561 was still running" e cita um Toolkit `5f18ecf0…` de 120 arquivos que não corresponde a nenhum artefato verificado.

**N-07:** a existência do `SECURITY.md` **não prova** que o canal privado funciona. A API confirma que ele está desativado.

---

## 15. Valor científico e posicionamento

**Referências verificáveis:**

- IBM Research, blog do CBOMkit.
- Anúncio da doação do CBOMkit e do sonar-cryptography à PQCA / Linux Foundation.
- Repositório `sonar-cryptography` da PQCA (Java, Python e Go).
- OWASP CycloneDX 1.6, que introduziu a CBOM.
- Documentação da Sonatype sobre CBOM em CycloneDX 1.7 (preview).

Na rodada anterior não encontrei gerador CBOM open source focado em JavaScript/TypeScript com análise semântica. Isso **não** sustenta afirmação de pioneirismo: a busca não foi exaustiva, e podem existir ferramentas comerciais ou privadas.

**Contribuições observáveis:**

- Gate estrito com semântica explícita de incerteza.
- Separação entre evidência léxica e semântica.
- Fluxo de migração com fronteiras de autorização explícitas.
- Empacotamento reproduzível.

**O que falta para valor de pesquisa publicável:**

- Corpus de avaliação externo, com projetos reais anotados.
- Precisão e revocação medidas fora do corpus do próprio autor.
- Comparação controlada com ferramentas existentes.

Não atribuo superioridade nem relevância internacional.

---

## 16. Novos apontamentos

### Defeitos efetivos

#### R3-01 — Gate estrito emite `no-violation-detected` quando o handle criptográfico escapa da resolução

| Campo | Valor |
|---|---|
| Gravidade | **Média** |
| Prioridade | **P1** |
| Arquivos | `packages/scanner/semantic.js` (`analyzeSource`, resolução de receptor), `packages/scanner/module-binding.js`, `packages/scanner/source-resolver.js`, `packages/cli/index.js` (decisão do gate) |
| Reprodução mínima | `fixtures/esc/e2/a.mjs`: `import crypto from 'node:crypto'; function h(c){ return c.createHash('md'+'5').update('x').digest('hex') } h(crypto);`<br>Comando: `node packages/cli/index.js check fixtures/esc/e2 --policy policies/example.json` |
| Esperado | Exit 2 (`inconclusive`). O binding `node:crypto` (ou `globalThis.crypto.subtle`) escapa para parâmetro, objeto, array, `bind` ou alias opcional, e a documentação diz que valores que escapam "remain unresolved" |
| Observado | Exit 0, com 0 operações e 0 achados léxicos (e1…e9) |
| Impacto | Um CI que confie no modo estrito aprova código que usa MD5/SHA-1 por meio de padrões comuns de injeção de dependência ou wrapper. Isso gera falsa sensação de segurança justamente no artefato apresentado como fail-closed |
| Recomendação | Rastrear o escape do binding: todo uso do identificador importado de `node:crypto`/`crypto`, de `globalThis.crypto`/`.subtle` ou de um membro deles que não seja chamada direta reconhecida passa a contar como `escapedCryptoBinding`, e o modo estrito o trata como inconclusivo.<br>Alternativa mínima: documentar com destaque no Guardian que o exit 0 não cobre handles repassados e expor no relatório a contagem de bindings criptográficos com escape |
| Critério de aceitação | e1…e9 → exit 2 no modo estrito; e10 e e11 inalterados; o autoscan passa a contar `packages/bridge/webcrypto.js` como incerto; a suíte existente continua verde |

#### R3-02 — Operações Web Crypto via alias `globalThis.crypto?.subtle` ou receptor por parâmetro não são registradas (residual de N-01)

| Campo | Valor |
|---|---|
| Gravidade | Baixa-Média |
| Prioridade | P2 |
| Arquivos | `packages/scanner/semantic.js`; evidenciado em `packages/bridge/webcrypto.js:57` |
| Reprodução | `fixtures/wcr-oc`: `const subtle = globalThis.crypto?.subtle; await subtle.generateKey({name:'ECDSA',namedCurve:'P-256'}, …)` → `ops []`, só o léxico P-256<br>`fixtures/wc2`: `globalThis.crypto.subtle` + `sign` → `sign null` |
| Esperado | Operação registrada como P-256, ou pelo menos uma operação `null` |
| Observado | Nenhuma operação. Hoje só o literal `'P-256'` mantém o modo estrito em 2 |
| Impacto | O autoinventário omite o Bridge Web Crypto do próprio projeto. Se a curva vier de variável, o caso cai em R3-01 |
| Recomendação | Tratar `globalThis.crypto?.subtle` (inclusive com encadeamento opcional) e aliases `const` como receptores Web Crypto, propagando a proveniência da chave |
| Critério | `wcr-oc`, `wcr-param` e wc2 com operação registrada; autoscan com operações em `bridge/webcrypto.js` |

#### R3-03 — Registro de disposições e página de prontidão não correspondem à revisão candidata

| Campo | Valor |
|---|---|
| Gravidade | Baixa |
| Prioridade | **P1** (condição de fechamento) |
| Arquivos | `reviews/phase-1-dispositions.json` (`assessedRevision`, `currentVerifiedCheckpoint`); `doc/phase-1-readiness.html` (bloco "Current reconciliation checkpoint") |
| Reprodução | `jq .assessedRevision` → `545779a`; a página cita "Main CI #1561 was still running" e o Toolkit `5f18ecf0…` com 120 arquivos |
| Esperado | Revisão `7b44e31`, CI #1563 e Toolkit `621348e6…` com 121 arquivos, ou nota explícita de que o checkpoint é anterior |
| Impacto | O documento de aprovação cita um estado diferente do avaliado, o que compromete a rastreabilidade da aprovação |
| Critério | Revisão, CI e digests do registro iguais aos de `7b44e31`/#1563 (ou do commit que fizer a atualização, com novo CI verde) |

### Limitações inerentes e decisões do mantenedor

- **R3-04 (Baixa, P3, DM) — política sem limiar de parâmetro.**
  - Situação: RSA-1024, RSA-4096 e DSA-1024 recebem o mesmo `review`, embora relatório e CBOM já tenham `modulusLength`.
  - Recomendação: regras opcionais `minimumModulusBits` e padding proibido.
  - Critério: com a regra ativa, RSA-1024 → `blocked` e RSA-4096 → `review`.
- **R3-05 (Info, LI) — integridade sem autenticidade na decisão de migração.**
  - Situação: o digest não tem chave e o `reviewerId` é autodeclarado (M-R08). Está documentado.
  - Se a Fase 2 exigir identidade do revisor, será preciso assinatura (por exemplo Ed25519/ML-DSA via Runtime) ou um sistema externo.
- **R3-06 (Baixa, LI) — modo estrito impraticável em repositórios reais enquanto strings entrarem no gate.**
  - Situação: na autoverificação há 5.367 achados léxicos de gate e só 8 advisory.
  - Recomendação opcional: tratar como advisory as strings em arquivos `declaration`/`test` ou de documentação embutida, mantendo-as no gate em `source`.

### Melhorias opcionais

- **R3-07 (Info):** fatiar `constant()` e `operationArguments()` em `semantic.js` (N-13).
- **R3-08 (Info):** `recordMigrationDecision` deveria rejeitar hash nulo ou de baixa entropia óbvia, ou `assessMigrationDecision` deveria expor `artifactsVerified: false`.
- **R3-09 (Info):** o `repository.url` do `package.json` usa `cryptobridge` em minúsculas, enquanto o repositório responde como `CryptoBridge` via redirecionamento. É cosmético, mas convém alinhar antes de publicar no npm.
- **R3-10 (Info):** o limite padrão de 10.000 operações trunca projetos médios (P-08). O comportamento é fail-closed e correto, mas convém documentar como dimensionar os `--max-*`.

---

## 17. Parecer final

**Aprovação técnica condicionada** da Fase 1 em `7b44e31`.

**Condições:**

1. **R3-01:** implementar o rastreamento de escape **ou**, no mínimo, documentar com destaque (README, Guardian, phase-1-readiness) que o exit 0 não cobre handles criptográficos passados por parâmetro, contêiner, `bind` ou alias opcional, e reclassificar CB-04 e CX-004 de acordo.
2. **R3-03:** reconciliar `phase-1-dispositions.json` e `phase-1-readiness.html` com a revisão, o CI e os digests efetivamente aprovados.
3. **N-07:** habilitar o *private vulnerability reporting* (ou outro canal privado, testado) **ou** registrar formalmente a decisão de não ter canal, deixando essa limitação explícita no SECURITY.md.

**Respostas às 8 perguntas:**

1. **A Fase 1 pode ser considerada concluída?**
   - Tecnicamente, quase: as funções propostas existem, são testadas e são reproduzíveis.
   - Formalmente, não, até as três condições acima serem cumpridas.
2. **Os 36 apontamentos estão tratados?**
   - 16 resolvidos, 10 parcialmente, 4 são limitações inerentes, 2 dependem do mantenedor e 2 não são verificáveis localmente. Nenhuma regressão.
   - O tratamento não é integral: CB-01, CB-04 e CX-004 ganham peso novo por causa de R3-01.
3. **O gate estrito é confiável?**
   - Para chamadas reconhecidas, sim: fail-closed e com precedência correta.
   - Para chamadas não reconhecidas, não (R3-01). Exit 0 significa "nada detectado", não "nada presente".
4. **A CBOM serve a consumidores CycloneDX?**
   - Sim, com schema validado no CI.
   - Parâmetros críticos (tamanho RSA, padding) ficam em propriedades proprietárias.
5. **O fluxo de migração impede execução não autorizada?**
   - Sim: `executionAuthorized` é sempre `false`, e forjar esse campo invalida o registro.
   - O fluxo garante integridade e igualdade de bytes, não autenticidade do revisor.
6. **O MCP local é seguro para uso?**
   - O isolamento lógico foi robusto nos 30 probes.
   - Não é sandbox: use apenas com clientes e projetos confiáveis.
7. **O pacote está pronto para publicação no npm?**
   - Não está autorizado: a proveniência registra `publicationAuthorized: false`, e esta avaliação não autoriza.
   - A reprodução bit a bit foi confirmada, mas faltam assinatura independente e atestação dos arquivos instalados.
8. **A Fase 2 pode começar?**
   - Não com base nesta avaliação. Depende das condições acima e de decisão explícita do mantenedor.
   - A aprovação da Fase 1 não constitui autorização para publicação no npm nem para início da Fase 2.

---

## 18. Declaração

Esta é uma **avaliação técnica feita por inteligência artificial** (Claude Opus 5.5). **Não é auditoria profissional independente, certificação nem atestação de segurança.**

Os resultados dependem dos probes e do ambiente descritos. A ausência de um achado não implica a ausência de defeito: as minhas duas rodadas anteriores deixaram passar o R3-01.

As evidências estão preservadas em `reviews/claude-opus-fase1-r3-evidence/`, com caminhos locais removidos. As saídas brutas completas permanecem nos clones externos de trabalho.
