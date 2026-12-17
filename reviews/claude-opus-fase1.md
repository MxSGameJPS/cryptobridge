# CryptoBridge — Avaliação técnica independente por IA e revisão de encerramento da Fase 1

| Campo | Valor |
|---|---|
| Avaliador | Claude Opus 5.5 (`claude-opus-5-5`), Anthropic, via Claude Code |
| Natureza | Avaliação técnica por IA. **Não é auditoria profissional de segurança**, certificação nem atestação |
| Repositório | https://github.com/MxSGameJPS/CryptoBridge (branch `main`) |
| Revisão avaliada (checkout confirmado) | `e384cbf823054cdd2312a40618d3180a0d985746` (= `origin/main` em 2026-12-10) |
| Revisão de implementação | `5732df9ec46dab6f96f3d5e0d65b29b39e39aaed` (diferença: 1 commit, só documentação/registro/teste de consistência, 7 arquivos, +324 linhas) |
| CI de referência | #1514, run 48461452952, `success`, 16/16 jobs (verificado via API do GitHub) |
| Avaliação anterior do mesmo avaliador | `reviews/claude-opus.md` (commit `0c7e200`, 2026-12-06) |
| Data | 2026-12-10 |

Nada foi alterado no repositório: sem commits, sem publicação npm, Fase 2 não iniciada. Os probes originais (`reviews/claude-opus-evidence/`) foram executados **sem modificação**, exceto uma cópia externa de `cli-bridge-probes.mjs` com um `try/catch` em B-06 (o comportamento remediado agora lança exceção). Probes novos e saídas brutas estão em `reviews/claude-opus-fase1-evidence/`.

---

## A. Resumo executivo

O CryptoBridge mudou de patamar desde a primeira avaliação, quatro dias atrás: 827 commits; o código JS dos pacotes foi de ~3 mil para ~9,2 mil linhas; os testes, de 101 para 697; o CI tem 16 jobs (Windows, macOS, três motores de navegador, NIST ACVP, Wycheproof, validação CycloneDX, SDK MCP oficial).

**Verificado de forma independente e confirmado:**

- **`npm test`** (Node 24.18, Windows 11): **696/697** em checkout com LF. A única falha é ambiental (o GNU tar do Git Bash interpreta `C:` como host remoto). Em checkout Windows padrão (`core.autocrlf=true`): **693/697** (ver N-03).
- **Replay histórico do Discovery:** exatamente **63 PASS / 2 PARTIAL / 6 FAIL**, com os mesmos oito residuais.
- **Empacotamento reproduzível bit a bit:** `npm pack` local gerou SHA-256 idênticos aos informados (Toolkit `599dfa50…`, Runtime `24d408f9…`). Runtime: 16.989 / 51.292 bytes, 14 arquivos, **zero dependências** instaladas.
- **Gate estrito falha fechado:** valor desconhecido, evidência só léxica, arquivo malformado ou truncamento dão exit 2. Bloqueio definitivo prevalece (exit 1) mesmo com truncamento ou arquivos inválidos.
- **Inundação léxica corrigida:** os mesmos 8 MiB que antes consumiam ~1 GiB de RSS agora param em 10.000 achados, 125 MiB e 0,2 s, com truncamento explícito.
- **MCP local resistiu a 22 probes adversariais:** traversal, hard link, junction, troca do diretório registrado após o registro, batch, UTF-8 inválido, frame excessivo e cancelamento. Nenhum vazamento de caminho ou segredo sintético.

**Problemas relevantes ainda presentes:**

1. **Discovery não resolve curvas Web Crypto (N-01).** `subtle.generateKey/importKey({ name: 'ECDSA'|'ECDH', namedCurve: 'P-256' })` dá `algorithm: null` em todas as formas testadas. O próprio Bridge usa ECDSA P-256 via Web Crypto, e isso não aparece no auto-inventário. Pesa mais por ser justamente a migração para longe do P-256 que motivou o projeto.
2. **Gate estrito inutilizável em repositórios reais (N-02).** Um comentário `// we hash with SHA-256` basta para exit 2, o que empurra o usuário para o modo investigativo, que é fail-open por definição.
3. **Portabilidade Windows (N-03).** Sem `.gitattributes`, um checkout Windows padrão quebra 3 testes de integridade e alteraria os digests do pacote. A suíte completa nunca roda em Windows/macOS no CI (só 14 arquivos de teste).
4. **Documentação (N-06).** ~2 MB / ~250 mil palavras (README de 226 KB), em boa parte log de CI convertido em prosa. O registro de disposições aponta `assessedRevision` 69 commits atrás, e a página de prontidão cita o CI #1502 como "mais recente". Não foi possível ler tudo integralmente (ver Limitações), e isso por si já é um problema de revisabilidade.
5. **Migration (N-04).** O registro de decisão aceita hashes de artefatos sem verificar nada (`'0'.repeat(64)` passa). O estado `review-required`, que habilita `recommend-review`, é praticamente inalcançável em relatórios reais.
6. **Sem canal de divulgação de vulnerabilidades (N-07).** O *private vulnerability reporting* do GitHub está desativado.

**Recomendação:** aprovação técnica **condicionada** do escopo da Fase 1 (seção H). Não encontrei vulnerabilidade que permita falso "aprovado" no modo estrito nem execução de migração não autorizada. As condições são pequenas e objetivas.

---

## B. Metodologia

### Ambiente

| Item | Valor |
|---|---|
| SO | Windows 11 Pro 10.0.26300 x64 |
| Node.js / npm / OpenSSL | v24.18.0 / 11.17.0 / 3.5.7 |
| Shell | Git Bash (GNU tar) |
| Dependência instalada | `typescript@5.8.3` via `npm ci --ignore-scripts` (integridade sha512 conferida pelo npm) |
| Checkouts | `src` (autocrlf=true, padrão Windows) e `lf` (autocrlf=false), ambos em `e384cbf` |

Node 22, navegadores, Linux e macOS **não** foram executados localmente. Para esses ambientes usei os artefatos do CI #1514 (`gh run download`).

### Arquivos examinados

**Lidos integralmente:**
- `instrucao/AGENTS.md`, `LICENSE`, `NOTICE`, `SECURITY.md`, `ai-validation/phase-1-review.md`, `reviews/phase-1-dispositions.json` (23 registros);
- os 3 scripts de evidência originais;
- código de `packages/bridge`, `packages/providers/node.js`, `packages/migration/{decision,snapshot,review}.js`, `packages/agents/{stdio,projects,registration,framing}.js`, `packages/core/read-source.js`;
- trechos relevantes dos workflows de CI.

**Lidos parcialmente, por extração dirigida (grep, tabelas, seções):** `README.md`, `doc/*.html`, `reviews/*-remediation.md` e `reviews/codex-astra.md` (ver Limitações).

### Comandos principais (reprodução)

```bash
git clone https://github.com/MxSGameJPS/CryptoBridge.git && cd CryptoBridge
git -c core.autocrlf=false checkout e384cbf823054cdd2312a40618d3180a0d985746
npm ci --ignore-scripts
npm test                                                     # 696/697 (LF) | 693/697 (CRLF)
node reviews/claude-opus-evidence/discovery-probes.mjs       # 63/2/6
node <evid>/cli-bridge-adapted.mjs                           # G-00..13, B-01..09
node reviews/claude-opus-evidence/perf-probes.mjs [--heavy]
node <evid>/round2-gate.mjs .                                # R-01..R-40 (novo)
node <evid>/mcp-probe.mjs .                                  # M-01..M-22 (novo)
node scripts/revalidate-codex.js <out>                       # 38/38 até CX-005; CX-006 requer python3
npm pack --ignore-scripts --pack-destination <out>
node scripts/runtime-package.js <rt> && npm pack <rt>
gh run download 48461452952 -R MxSGameJPS/CryptoBridge -n <artefato>
```

### Testes realizados

| Grupo | Casos | Origem |
|---|---|---|
| Replay Discovery original | 71 | probes originais, inalterados |
| Gate CLI/Bridge original | 23 | probes originais (B-06 adaptado externamente) |
| Recursos original | 8 (P-01…P-08) | probes originais |
| Gate adversarial novo | 40 (R-01…R-40) | `round2-gate.mjs` |
| MCP stdio adversarial | 22 (M-01…M-22) | `mcp-probe.mjs` |
| Cifras/KDF adicionais | 13 | inline |
| Web Crypto / curvas / chaves | 15 | inline |
| Migration (forja de registro) | 4 cenários | inline |
| Inundação léxica e auto-varredura | 3 | `flood.mjs`, varredura do próprio repositório |
| Replay Codex local | 39 verificações | `scripts/revalidate-codex.js` |
| Reprodução de pacotes | 2 tarballs | `npm pack` |

### Limitações desta avaliação

- **Documentação não lida integralmente.** O prompt exige leitura integral, mas os documentos obrigatórios somam ~2 MB (~250 mil palavras), o que não coube num ciclo de revisão. Fiz leitura dirigida por palavra-chave, tabela e seção. Afirmações sobre o que a documentação *não diz* (ex.: Web Crypto `namedCurve`) vêm de buscas textuais e podem ter falhas.
- **Sem cliente MCP real.** Não testei Claude Code, Codex, Cursor nem Antigravity: exigiria alterar a configuração de um cliente sem autorização explícita. Interoperabilidade com o SDK só pelos artefatos do CI.
- **Sem validação de schema CycloneDX local.** Exigiria baixar validadores; usei os artefatos do CI.
- **ACVP, interoperabilidade PQ e browsers não reexecutados.** Usei os artefatos do CI.
- **CX-006/CX-007 não reproduzidos localmente.** O script exige `python3`; no host Windows só existe o stub da Store (exit 9009). Usei o artefato do CI.
- **Medições de tempo** são de uma máquina Windows única e não se comparam diretamente aos runners Linux do CI.

---

## C. Reavaliação dos 23 apontamentos

Pareceres: **R** = resolvido dentro do escopo · **P** = parcialmente resolvido · **N** = não resolvido · **L** = limitação documentada tecnicamente aceitável · **NV** = não verificável.

### CB-01 — Formas idiomáticas de chamada não geravam operação

- **Gravidade:** Alta → **Baixa**.
- **Remediação:** resolução de receptores para `require` inline, aliases, element access, `await import()`, desestruturação com renomeação, escapes Unicode, `webcrypto.subtle` e `globalThis.crypto.subtle`.
- **Evidências:** FN-01…05 e FN-16…19 dão PASS (`discovery-probes.mjs`); G-03 → exit 1; R-04, R-06…R-09 e R-30…R-32 → exit 1 com operação resolvida (`round2-gate.mjs`).
- **Esperado:** operação e família resolvidas. **Observado:** idem.
- **Limitações restantes:** `import('node:crypto').then(c => c.createHash('md5'))` (R-05) não gera operação; fica apenas inconclusivo (exit 2), o que é conservador. `eval` não é suportado, como esperado.
- **Parecer: R.**

### CB-02 — Superfície de API e tabela de algoritmos estreitas

- **Gravidade:** Alta → **Média** (por N-01).
- **Remediação — coberto agora:**
  - `createCipheriv`/`createDecipheriv`: DES, 3DES, Blowfish, RC4, AES-ECB/CBC/GCM com tamanho, ChaCha20-Poly1305;
  - `hkdfSync`, `pbkdf2Sync` com hash, `scryptSync`, `hash()`;
  - DSA, X25519, P-384;
  - ML-KEM e ML-DSA com parameter set;
  - RSA com `modulusLength`, esquema e hash configurado.
- **Evidências:** probes inline `fx/g` e `fx/e`.
- **Limitações restantes:**
  - Web Crypto ECDSA/ECDH com `namedCurve` → `null` (N-01).
  - Aliases `RSA-MD5` e `sha1WithRSAEncryption` → `null` (R-27, R-29).
  - `createECDH('secp256k1')` e `publicEncrypt` com padding PKCS#1 → `null`.
  - `createSign('SHA256')` com chave RSA registra só o SHA-256, sem o RSA.
  - `modulusLength` do DSA não é capturado.
  - Todos são conservadores (`null` → exit 2 no modo estrito): nenhum produz resolução falsa.
- **Residuais FN-06 e FN-36:** são **divergência de taxonomia**, não defeito. Meu probe original esperava `DES` para `des-ede3-cbc`, mas o scanner reporta `3DES`, que é mais preciso. Verifiquei também que `des-cbc` resolve para `DES`, `bf-cbc` para `Blowfish` e `rc4` para `RC4`. Como autor do critério original, recomendo aceitar a disposição proposta, mantendo o veredito histórico como registro.
- **Parecer: P.**

### CB-03 — JWT `none`/HMAC/curvas maiores; só `jsonwebtoken`

- **Gravidade:** Alta → **Baixa-Média**.
- **Evidências:**
  - `jsonwebtoken` com `algorithm: 'none'` resolve e é bloqueado pela política base (R-39, exit 1).
  - Os casos JOSE/JWS/JWE/JWK do corpus Codex passam localmente (`corpus:jwt`, `corpus:jws`, `corpus:jwe`, `corpus:jwk`).
  - FN-23…27 dão PASS.
- **Limitações restantes:** só APIs JOSE enumeradas; identificadores dinâmicos ficam sem resolução. Não fiz probes JOSE próprios além desses.
- **Parecer: P** (verificação independente parcial).

### CB-04 — `check` fail-open

- **Gravidade:** Média-Alta → **Baixa** para fail-open. O novo problema de ruído está em N-02.
- **Remediação:** no modo estrito (padrão), o resultado é `inconclusive` (exit 2) quando há valor desconhecido, conjunto possível, evidência só léxica, arquivo malformado, codificação não suportada ou truncamento.
- **Evidências:** G-05 → 2; G-06 → 2; R-10, R-12, R-14, R-21, R-23 e R-38 → 2; inundação + MD5 real → 1.
- **Limitações restantes:** `--investigative` dá 0 para desconhecidos (documentado como não sendo um gate). O modo estrito é ruidoso demais para uso real (N-02).
- **Parecer: R** para o problema original.

### CB-05 — Exit 2 sobrecarregado e com precedência sobre o bloqueio

- **Gravidade:** Média → **Baixa**.
- **Evidências:** G-00 (sem manifesto) → 1; G-01 → 1; G-02 (arquivo inválido) → 1; G-10 (uso incorreto) → 3; G-11 (diretório inexistente) → 2, com mensagem sanitizada (`ENOENT`, sem caminho).
- **Limitação restante:** no `scan`, exit 2 ainda cobre "erro de análise" e "inconclusivo". Está documentado.
- **Parecer: R.**

### CB-06 — Exclusões e extensões ignoradas sem rastreio

- **Gravidade:** Média → **Baixa-Média**.
- **Remediação:** `src/dist/` agora é varrido (G-07 → 1), assim como `.mts` (G-08 → 1); `.vue` gera operação (R-34); exclusões registradas em `scopeExclusions`.
- **Limitações restantes:**
  - `src/node_modules/x/a.js` com MD5 é excluído por nome e o gate estrito retorna **0** (R-24). A exclusão é registrada, mas não muda o desfecho (N-08).
  - `<script>` inline em `.html` → arquivo não suportado (R-33 → 2).
  - **OK-24** (`import './c'` em `.mjs`) → `null`. **Correto:** o Node ESM não resolve importações sem extensão; é limitação de escopo deliberada. O caso CommonJS equivalente, `require('./c')` (R-21), também dá `null`. Aí sim é lacuna de precisão, porque a resolução sem extensão faz parte da semântica do Node (N-09), embora o comportamento seja conservador.
  - **OK-28** (erro de sintaxe): MD5 só léxico, `semanticSkipped: parse-error`, gate 2. Conservadorismo **adequado**: fonte malformada não vira evidência definitiva.
- **Parecer: P.**

### CB-07 — Precisão/revocação da camada léxica

- **Gravidade:** Média → **Baixa**.
- **Remediação:** cada achado léxico agora traz `context` (`comment`, `string`, `declaration`) e `fileRole` (`source`, `test`), separados das operações.
- **Residuais:**
  - FP-01 (comentário), FP-02 (string de UI) e FP-04 (`.d.ts`) continuam gerando achado léxico, agora rotulado e sem operação. É **conservadorismo deliberado**; o critério original ("nenhum achado léxico") era mais estrito que o necessário.
  - FP-05: uma chamada real em `test/fixtures` gera operação SHA-1 com `fileRole: test`, e `--no-include-tests` a remove (exit 0). **Decisão de escopo** defensável.
- **Limitação restante:** esse ruído rotulado contamina o gate estrito (N-02).
- **Parecer: L** para os residuais; a interação com o gate está registrada como N-02.

### CB-08 — Consumo de recursos

| Cenário | 0c7e200 (06/12) | e384cbf (hoje, mesma máquina) |
|---|---|---|
| P-01 2000 arquivos | 2,9 s / 402 MiB | 4,2 s / 401 MiB (**+45% tempo**) |
| P-02 ~1 MiB, ~30k chamadas | 0,36 s, 11.110 ops parciais | 0,39 s, truncado em 2.000 ops (`operation-limit`) |
| P-04 200×30 imports cruzados | 4,2 s (9,6× baseline) | 1,0 s (**1,4×** o P-05 de 0,72 s) |
| P-06 40×1 MiB | 0,32 s, truncado | 0,49 s / 142 MiB, truncado |
| P-08 800×60 (~28 MiB) | 49,2 s / 549 MiB | 5,3 s / 506 MiB, **truncado em 10.000 ops** (166/800 arquivos parseados) |
| Inundação léxica 8 MiB | ~1 GiB RSS, 1,35 M achados, JSON de 220 MB | **125 MiB, 10.000 achados, 0,2 s**, JSON de 2,4 MB, truncado |

- **Limitação restante:** o limite padrão de 10.000 operações trunca projetos médios, e o gate estrito passa a 2. No CI, o perfil expandido completa o P-08 (48.000/48.000 ops, 4,7 s, 541 MiB); não reproduzi localmente. A regressão de 45% no P-01 é pequena em termos absolutos.
- **Gravidade:** Média → **Baixa**. **Parecer: R.**

### CB-09 — Bridge: maleabilidade, codificação, provider, chaves

- **Gravidade:** Média → **Baixa**.
- **Evidências:**
  - B-01: (r, n−s) ainda é aceito no padrão DER (documentado). Existe `{ dsaEncoding: 'ieee-p1363', lowS: true }`, que rejeita high-S.
  - B-02: P1363 sem a opção → `false`, que é o contrato.
  - B-03: todas as Ed25519 malformadas → `false`.
  - B-04: rejeição implícita ML-KEM correta (sem exceção, chave diferente, 32 bytes).
  - B-05: tamanho errado lança exceção.
  - B-06: provider incompleto rejeitado.
  - B-08: suíte de propósito errado rejeitada.
  - B-09: contexto ML-DSA 0/255 bytes vinculado; 256 → `RangeError`.
  - Wycheproof (CI): Ed25519 com 210 casos e ECDSA P-256 com 484 casos, 0 falhas.
- **Limitações restantes:**
  - Um provider completo e malicioso (`verify: () => true`) ainda é aceito; está documentado como código confiável.
  - Chave privada exportável (B-07: 48 bytes PKCS#8), sem zeroização.
  - Opções ECDSA trafegam pelo parâmetro `context` (sobrecarga de API, N-12).
  - Sem RSA no Bridge (fora do escopo do Runtime).
- **Parecer: L.**

### CB-10 — Modelo de política

- **Gravidade:** Baixa-Média → **Info**.
- **Evidências:** G-12 (política que bloqueia DES) agora é aceita; antes era rejeitada. G-13 (rebaixamento de MD5) é aceito como configuração confiável.
- **Observação:** a política base 0.6.0 marca DES, 3DES, RC4 e AES-ECB como `review` com risco `high`, e bloqueia só `none` e MD5/SHA-1 em assinatura. Para bloquear os demais é preciso política explícita; é decisão do mantenedor.
- **Parecer: R.**

### CB-11 — CBOM incompleta frente ao CycloneDX 1.6

- **Gravidade:** Baixa → **Baixa-Média**.
- **Remediação:** a CBOM agora inclui `primitive`, `metadata`, `serialNumber`, ocorrências opcionais, `parameterSetIdentifier`, modo e esquema RSA.
- **Limitações restantes:**
  - Conjuntos candidatos (ex.: `P-256`, `ML-KEM` em `providers/node.js`) aparecem **só** como JSON em propriedades `cryptobridge:*` no nível do documento, não como componentes (N-05).
  - A auto-CBOM do projeto lista apenas Ed25519, ML-DSA-65, SHA-1, SHA-256 e SHA-512. P-256 e ML-KEM, suítes centrais do Runtime, não aparecem como ativos.
- **Conversor externo:** ver seção "Nota sobre o conversor CycloneDX externo".
- **Parecer: P.**

### CB-12 — Inventário de dependências

- **Gravidade:** Baixa → **Baixa**.
- **Remediação:** suporte a npm, Yarn Classic/Modern, pnpm v9 e Bun (texto v1), com referências reais no CI. Não reproduzi localmente; vi só os artefatos.
- **Parecer: P / NV** (parcialmente verificável).

### CB-13 — Plataforma: `O_NOFOLLOW` e caminhos em erros

- **Gravidade:** Baixa → **Baixa**.
- **Evidências:** leituras com escopo verificam identidade `dev/ino` e rejeitam links simbólicos e, no MCP, hard links. A troca por junction foi detectada (M-18). Erros não expõem caminho (G-11, M-17).
- **Limitação restante:** não é atômico contra um escritor concorrente hostil, e os workers não são sandbox do SO. Ambos documentados.
- **Parecer: L.**

### CB-14 — Lacunas de teste

- **Gravidade:** Baixa → **Baixa**.
- **Remediação:** 697 testes, ACVP, Wycheproof Ed25519/P-256, referências de browser e testes de limites.
- **Limitações restantes:** sem Wycheproof ML-KEM/ML-DSA e sem fuzzing. **A suíte completa não roda em Windows/macOS no CI**, só 14 arquivos (N-03).
- **Parecer: P.**

### CB-15 — Cadeia de suprimentos do CI

- **Gravidade:** Info → **Info**.
- **Evidência:** todas as actions estão fixadas por SHA (checkout, setup-node, upload-artifact); schemas e validadores, fixados com digest.
- **Parecer: R.**

### CB-16 — Licenciamento

- **Gravidade:** Info → **Info**.
- **Evidência:** `LICENSE` com o texto integral da Apache-2.0, `NOTICE` correto, `license: Apache-2.0` nos dois manifestos.
- **Observação:** o registro de disposições ainda cita os tamanhos antigos do Runtime (16.404/49.296; os atuais são 16.989/51.292).
- **Parecer: R** para o problema original (ausência de licença). A proveniência de terceiros fica para G.

### CX-001…CX-007 (Codex)

`scripts/revalidate-codex.js` local: 38/38 verificações até CX-005. A verificação `replay-execution` falhou só pela ausência de `python3`. No CI, 41/41 em Node 22 e 24.

| ID | Atual | Evidência | Parecer |
|---|---|---|---|
| CX-001 | Baixa | transição RS256→PS512 reproduzida localmente | R |
| CX-002 | Baixa | papéis de wrap/unwrap reproduzidos localmente | R |
| CX-003 | Baixa | fixture só com manifesto, sem versões inventadas | R |
| CX-004 | Baixa | wrapper fechado com controles de escape | R |
| CX-005 | Baixa | catálogo de suítes Node 24 local | R (Node 22 só no CI) |
| CX-006 | Info | só artefato de CI (`python3` ausente) | NV localmente / R pelo CI |
| CX-007 | Info | só artefato de CI; o fingerprint não é atestação | NV localmente / R pelo CI |

Não reavaliei as gravidades originais atribuídas pelo Codex; constam em `codex-astra.md`.

---

## D. Novos problemas

| ID | Gravidade | Módulo | Problema |
|---|---|---|---|
| N-01 | **Média-Alta** | Discovery / CBOM | Curvas EC da Web Crypto (`namedCurve`) nunca resolvidas |
| N-02 | **Média** | Guardian | Gate estrito → 2 para qualquer menção léxica, inclusive comentário com algoritmo aprovado |
| N-03 | **Média** | Testes / Empacotamento | Sem `.gitattributes`: checkout Windows padrão falha 3 testes de integridade e altera os bytes do pacote; CI Windows/macOS roda só um subconjunto |
| N-04 | Baixa-Média | Migration | Hashes de artefatos não verificados; caminho `recommend-review` inalcançável na prática |
| N-05 | Baixa-Média | CBOM | Candidatos só em propriedades proprietárias; P-256 e ML-KEM invisíveis para consumidores CycloneDX |
| N-06 | **Média** | Documentação | ~2 MB dominados por log de CI; registros com revisão desatualizada |
| N-07 | Baixa | Governança | Nenhum canal ativo de divulgação de vulnerabilidades |
| N-08 | Baixa-Média | Discovery / Guardian | `node_modules`/`dist`/`coverage` aninhados em `src` excluídos sem efeito no desfecho estrito |
| N-09 | Baixa | Discovery | `require('./c')` sem extensão (CJS) não resolvido |
| N-10 | Baixa | Discovery | Aliases OpenSSL (`RSA-MD5`, `sha1WithRSAEncryption`), `secp256k1`, padding RSA e tamanho DSA não resolvidos |
| N-11 | Info | MCP | Um frame acima de 16 KiB encerra a sessão (fail-closed, mas DoS de sessão com uma única mensagem) |
| N-12 | Info | Bridge | Opções ECDSA trafegam pelo argumento `context` |
| N-13 | Info | Manutenibilidade | `semantic.js` com ~2.030 linhas; 827 commits em ~3,5 dias numa única linha de implementação por IA |

### N-01 — reprodução

```js
// fx/f/a.mjs
import { webcrypto } from 'node:crypto';
const s = webcrypto.subtle;
await s.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign']);          // → generateKey null
await s.generateKey({ name: 'ECDH',  namedCurve: 'P-384' }, true, ['deriveBits']);    // → null
await s.importKey('raw', b, { name: 'ECDSA', namedCurve: 'P-256' }, true, ['verify']); // → null
await s.generateKey({ name: 'Ed25519' }, true, ['sign']);                             // → Ed25519 (ok)
await s.generateKey({ name: 'AES-GCM', length: 128 }, true, ['encrypt']);             // → AES-GCM (sem tamanho)
```

- **Esperado:** `P-256`/`P-384`. **Observado:** `null` nas três formas testadas (literal, `crypto.subtle` global e objeto em constante). O `sign({ name: 'ECDSA', hash: 'SHA-256' })` também dá `null`.
- Na auto-varredura, 65 de 143 operações (45%) ficam `null`, incluindo todas as chamadas EC via Web Crypto dos testes e scripts do próprio Bridge.
- Não encontrei testes do Discovery para `subtle.generateKey/importKey` com `namedCurve`, nem documentação explícita dessa limitação.
- **Impacto:** o gate estrito falha fechado (2), então não há falso "aprovado". Mas para inventário e CBOM, o caso de uso central (localizar P-256 para migração) falha justamente na API de navegador mais comum.

### N-02 — reprodução (`round2-gate.mjs`)

| Caso | Exit |
|---|---|
| R-01: só um comentário `// we hash with SHA-256` | 2 |
| R-40: `const s = 'checksum: md5'` | 2 |
| R-03: `createHash('sha256')` + `// MD5 removed in v2` | 2 |
| R-02: só `createHash('sha256')` | 0 |

- A auto-varredura do repositório tem 5.803 achados léxicos.
- Na prática, qualquer repositório real que mencione um algoritmo em comentário, string ou teste deixa o gate estrito permanentemente em 2. Isso não é inseguro em si, mas incentiva `--investigative`, que é fail-open.
- **Sugestão:** considerar no desfecho estrito só achados léxicos de famílias bloqueadas pela política ativa, ou só contextos `code`. No mínimo, documentar essa expectativa com destaque e pedir aceite explícito.

### N-03 — reprodução

```bash
git clone … && git checkout e384cbf && npm ci && npm test   # Windows, core.autocrlf=true → 693/697
```

- Falham `mcp-modern-reference-lock` e `mcp-reference-lock` (×2): o SHA-256 do lock em disco difere do registrado, porque o git converteu os locks para CRLF (158 e 1.214 CRs).
- Com `autocrlf=false`: 696/697.
- Pelo mesmo motivo, `npm pack` num checkout CRLF produziria digest diferente do publicado pelo CI.
- O job `filesystem-platform` (Windows/macOS) executa só 14 arquivos de teste.
- **Sugestão:** `.gitattributes` com `* text=auto eol=lf`, e a suíte completa em ao menos um job Windows.

### N-04 — reprodução

- `tests/migration-decision.test.js` usa `sha256: 'b'.repeat(64)` como referência de artefato. `recordMigrationDecision` só valida o formato do hash; nada verifica contra um artefato real.
- Em relatórios gerados pela CLI, `worklist.review.state` é sempre `investigation-required`:
  - com `package.json`, o projeto fica `scope-limited`, porque o manifesto entra em `unsupportedFiles`;
  - sem `package.json`, fica `analysis-incomplete`.
- Por isso `recommend-review` é rejeitado em todos os cenários reais testados (fixtures `fx/b`, `fx/c`, `fx/d`; comandos `check`, `plan`, `scan`).
- `reviewerId` é autodeclarado e os digests não têm chave. Isso é coerente com o documentado (`executionAuthorized: false` sempre): **não existe caminho para autorizar execução**.
- **Risco:** falsa confiança, se um registro `current` for lido como prova de que os artefatos existem.
- **Sugestão:** documentar que as referências de artefato não são verificadas, e revisar se a presença de `package.json` deve sozinha tornar o projeto `scope-limited`.

### N-06 — evidências de defasagem

- `phase-1-dispositions.json` → `assessedRevision = 545779a`, 69 commits antes de `e384cbf`.
- `phase-1-readiness.html` apresenta como "mais recente" o CI #1502 (`024be22`).
- `ai-validation/phase-1-review.md` cita mediana de import de 9,23 ms (CI #1510); o prompt cita 6,84 ms (CI #1514).
- O README contém 198 referências "CI #".

Resultado: uma documentação longa demais para ser lida integralmente por um revisor humano, logo na etapa mais importante para a credibilidade científica que o próprio AGENTS.md prioriza.

### N-07

`gh api repos/MxSGameJPS/CryptoBridge/private-vulnerability-reporting` → `{"enabled":false}`. O `security.html` orienta usar esse recurso "if enabled" ou "request a private contact channel", mas nenhum canal está efetivamente disponível.

### N-08

R-24: `src/node_modules/x/a.js` com MD5 dá exit 0, `outcome: no-violation-detected` e `scopeExclusions: 1`. A exclusão aparece no relatório, não no desfecho. **Sugestão:** no modo estrito, diretórios excluídos *dentro* da raiz de fontes deveriam ao menos ficar visíveis no resumo do `check`, ou entrar no cálculo do desfecho.

---

## E. Avaliação por módulo

**Método de pontuação.** Escala qualitativa de A a D, por quatro critérios: (1) capacidade implementada frente ao escopo declarado; (2) evidência reproduzida por mim; (3) gravidade dos problemas abertos; (4) honestidade da documentação sobre os limites.

- **A:** escopo cumprido, nada aberto acima de Baixa.
- **B:** cumprido, com lacunas Baixa/Média.
- **C:** lacuna Média-Alta em capacidade central.
- **D:** inutilizável para o propósito declarado.

Não são métricas medidas nem percentuais.

| # | Módulo | Nota | Pontos fortes | Problemas abertos | Corrigir antes do encerramento? |
|---|---|---|---|---|---|
| 1 | Core | A− | leitura com escopo, identidade dev/ino, limites | não atômico (documentado) | Não |
| 2 | Discovery | **C+** | receptores, KDFs, cifras, PQ, RSA, contexto léxico; zero resoluções erradas no replay | N-01, N-09, N-10, R-05 | **Sim: N-01 (implementar ou declarar fora do escopo)** |
| 3 | Guardian | B | estrito fail-closed, precedência correta, exits 0/1/2/3 | N-02, N-08 | Decisão do mantenedor (N-02) |
| 4 | Bridge | A− | contrato de provider, lowS/P1363 opcionais, rejeição implícita KEM, contexto ML-DSA, Wycheproof | provider confiável, chaves exportáveis | Não |
| 5 | Runtime | A | zero dependências, 14 arquivos, digest reproduzido bit a bit | — | Não |
| 6 | CBOM | B− | JSON/XML nativos validados no CI, parâmetros, incerteza explícita | N-05; completude afetada por N-01 | Não (depende de N-01) |
| 7 | Migration | B | snapshot vinculado, adulteração detectada, nunca autoriza execução | N-04 | Não (documentar) |
| 8 | Laboratory | NV | — | não testado localmente além do CI | — |
| 9 | MCP local | A− | 22/22 probes adversariais com comportamento correto | sem cliente real testado; N-11 | Não |
| 10 | Compatibilidade JS | B | ESM, CJS, `.cjs`, `.mts`, JSX, BOM | CJS sem extensão, HTML inline | Não |
| 11 | Compatibilidade TS | B+ | enum, `as const`, `satisfies`; contratos estritos no CI | — | Não |
| 12 | Documentação | **C** | honesta sobre limites quando encontrada | N-06 (volume, defasagem) | **Sim: atualizar registros para a revisão candidata** |
| 13 | Testes e CI/CD | B+ | 697 testes, 16 jobs, actions fixadas, referências reais | N-03; sem fuzzing nem Wycheproof PQ | **Sim: `.gitattributes`** |
| 14 | Segurança e confiabilidade | B | nenhuma via de falso "aprovado" encontrada | N-07, N-08 | **Sim: canal de divulgação** |
| 15 | Arquitetura | B | módulos claros, Runtime isolado | N-13 | Não |
| 16 | Desempenho | B+ | limites explícitos, inundação contida | trunca projetos médios no padrão; P-01 +45% | Não |
| 17 | Proveniência (supply chain) | B | reprodução bit a bit, lock com integridade, 0 vulnerabilidades no `npm audit` | commits e artefatos não assinados (declarado); N-03 | Não |

---

## F. Comparação com a avaliação anterior (0c7e200 → e384cbf)

**Melhorou:**
- Recall de receptores (CB-01), superfície de API (CB-02), JOSE (CB-03).
- Gate fail-closed com precedência correta (CB-04/05).
- Exclusões rastreadas (CB-06), contexto léxico (CB-07).
- Limites de recursos (CB-08): P-04 de 9,6× para 1,4×; inundação de ~1 GiB para 125 MiB.
- Bridge (CB-09), política (CB-10), CBOM (CB-11), lockfiles (CB-12).
- Erros sanitizados (CB-13), testes (CB-14), CI fixado (CB-15), licença (CB-16).
- Novidades: Runtime independente e reproduzível, MCP local robusto, Migration com snapshot.

**Inalterado:**
- Web Crypto `namedCurve`, já observado após a primeira avaliação.
- `createSign` com chave RSA registra só o hash.
- Certificados/chaves em arquivo `.pem` fora de string literal não são analisados (`cert.pem` aparece só como "other file").
- Chaves exportáveis; operações de filesystem não atômicas.

**Regrediu:**
- P-01 +45% de tempo.
- Volume da documentação: de legível para não legível integralmente.
- Portabilidade Windows da própria suíte (N-03); os testes de digest de lock não existiam antes.

---

## G. Impedimentos para encerramento da Fase 1

### G.1 Impedem o encerramento (todos de esforço pequeno)

1. **N-01:** implementar a resolução de `namedCurve` literal em `subtle.generateKey/importKey/deriveBits/sign`, com testes, **ou** declarar explicitamente no escopo/compatibilidade que curvas EC da Web Crypto não são inventariadas. Dado o objetivo pós-quântico e o contexto atual do P-256, recomendo implementar.
2. **N-03:** `.gitattributes` com `eol=lf`, para que um checkout Windows padrão passe na suíte e reproduza os digests.
3. **N-06 (parcial):** atualizar `assessedRevision`, a página de prontidão e os tamanhos em CB-16 para a revisão de fato candidata.
4. **N-07:** ativar o *private vulnerability reporting* ou publicar um contato antes de divulgar o projeto publicamente.

### G.2 Importantes, não impeditivos

- N-02 (ruído do estrito), N-04 (documentar referências não verificadas), N-05 (candidatos como componentes), N-08, N-09, N-10.
- Suíte completa em Windows; Wycheproof ML-KEM/ML-DSA; fuzzing de parser e protocolo MCP.
- Consolidar a documentação, separando referência e diário de CI.

### G.3 Limitações inerentes ao escopo atual

Análise estática não resolve valores dinâmicos, `eval`, receptores abertos nem resolução de bundler. Workers não são sandbox do SO. Verificações de filesystem portáveis não são atômicas. O modo investigativo não é gate.

### G.4 Próximas fases

Python/Java/C; cliente MCP remoto; varredura de certificados e chaves em arquivo; atestação e assinatura de artefatos.

### G.5 Exigem decisão explícita do mantenedor

- Semântica do estrito diante de menções léxicas (N-02).
- Política base sem bloqueio de DES/RC4/ECB.
- Exclusão de `node_modules` aninhado (N-08).
- **Os 8 residuais históricos.** Recomendo aceitar as disposições propostas:
  - FN-06/FN-36: taxonomia;
  - FP-01/02/04 e FP-05: contexto e escopo deliberados;
  - OK-24: semântica correta do Node ESM;
  - OK-28: conservadorismo correto.
- Aceite dos riscos listados em H.7.

### G.6 Exigem auditoria profissional

- Corretude do motor semântico (~2.030 linhas) contra resolução falsa sob entrada hostil.
- Isolamento do MCP sob concorrência hostil.
- Supply chain e assinatura de release.
- Uso das primitivas PQ do OpenSSL 3.5 via Node, que o projeto apenas encapsula.

---

## H. Parecer final

1. **O escopo de engenharia delimitado da Fase 1 está concluído?** Quase. Os módulos declarados existem, funcionam dentro dos limites documentados e têm evidência reproduzível. A exceção material é N-01: uma capacidade central de inventário (EC via Web Crypto) ausente e sem limitação declarada.
2. **Existem problemas que impedem o encerramento?** Sim, os quatro de G.1, todos de esforço pequeno. Nenhum é vulnerabilidade que produza falso "aprovado".
3. **Quais apontamentos continuam abertos?** Parciais: CB-02, CB-03, CB-06, CB-11, CB-12 e CB-14. Limitações aceitáveis: CB-07, CB-09 e CB-13. Os demais (CB-01, 04, 05, 08, 10, 15, 16 e CX-001…007) estão resolvidos dentro do escopo; CX-006/007 verificados só pelo CI.
4. **Há afirmações exageradas ou sem sustentação?** Não encontrei afirmações de segurança exageradas: o tom é cauteloso e repete que não se trata de auditoria. Os problemas são de outra ordem:
   - registros defasados (N-06);
   - ausência de menção à limitação Web Crypto EC, quando a expressão "Web Crypto" na documentação sugere cobertura maior do que o Discovery entrega para EC;
   - a meta de "referência internacional" é aspiração, não fato demonstrado.
5. **A arquitetura está preparada para expansão multiplataforma?** Parcialmente. A separação Core/Guardian/CBOM/Migration/MCP e o relatório versionado (schema 1.1) permitem frontends por linguagem. Mas o motor semântico está acoplado ao compilador TypeScript e concentrado num arquivo grande. Antes da Fase 2, convém extrair um contrato de evidência independente de linguagem (operação, algoritmo, candidatos, localização, confiança) e montar um corpus rotulado por linguagem.
6. **O projeto está tecnicamente preparado para a Fase 2 após autorização?** Sim, depois de cumpridas as condições de G.1. A base de testes, o CI e o processo de disposições suportam a expansão.
7. **Riscos que o mantenedor precisa aceitar explicitamente:**
   - falsos negativos estáticos (dinâmico, bundler, `eval`);
   - modo investigativo fail-open;
   - ruído do estrito (N-02);
   - provider do Bridge tratado como confiável;
   - chaves exportáveis e não zeradas;
   - ECDSA maleável no modo padrão;
   - filesystem não atômico e workers sem sandbox;
   - registro de Migration sem verificação de artefatos nem autenticação do revisor;
   - artefatos e commits não assinados;
   - conversão CycloneDX externa com perdas;
   - dependência de uma única linha de implementação por IA, com revisão humana limitada pelo volume.
8. **Recomendações para auditoria profissional futura:**
   - congelar uma revisão e reduzir a documentação a um dossiê de referência separado do diário de CI;
   - modelo de ameaças por superfície (CLI, MCP, Bridge, Migration);
   - fuzzing do parser e do framing MCP;
   - revisão formal do resolvedor semântico;
   - Wycheproof completo das suítes do Bridge, incluindo PQ;
   - testes MCP com clientes reais em ambiente isolado;
   - releases assinados com proveniência (ex.: npm provenance / SLSA) antes de qualquer publicação.

### Recomendação: **Aprovação técnica condicionada**

- **Por que aprovar.** Reproduzi de forma independente os pilares da evidência: replay histórico, testes, digests bit a bit, Runtime sem dependências, gate fail-closed e MCP adversarial. Não encontrei caminho de falso "aprovado" no modo estrito nem de autorização de migração. O salto de qualidade desde a primeira avaliação é real e mensurável pelos mesmos probes.
- **Por que condicionar.** Quatro pendências:
  - o Discovery ainda não inventaria P-256 via Web Crypto, lacuna central para o propósito declarado, não documentada e presente no próprio código do projeto;
  - a suíte não é portável para o checkout Windows padrão;
  - os registros de aceitação apontam revisões antigas;
  - não existe canal de divulgação de vulnerabilidades.
- **Condições.** São pequenas, objetivas e verificáveis. Não justificam "não aprovação", mas devem ser cumpridas, ou explicitamente aceitas pelo mantenedor, antes do encerramento formal.

---

## Nota sobre o conversor CycloneDX externo (seção 8 do pedido)

O artefato `cbom-roundtrip` do CI #1514 mostra dois defeitos:

- **JSON → XML:** o conversor fixado emite `<executionEnvironment xsi:nil="true"/>` e `<implementationPlatform xsi:nil="true"/>` para campos **ausentes** no JSON original. Isso invalida o XML (linha 34, posição 12: "If the 'nillable' attribute is false … the 'xsi:nil' attribute must not be present").
- **XML → JSON:** remove 22 linhas de ocorrência e **acrescenta 38 níveis de segurança** (`classicalSecurityLevel`/`nistQuantumSecurityLevel` = 0) que não existiam.

Ambos são defeitos do conversor: o JSON nativo não tem nulos nesses campos. A injeção de nível 0 é uma fabricação semântica perigosa, porque sugere segurança nula. **Manter a conversão como não suportada é tecnicamente adequado.** Os formatos nativos JSON e XML passaram nos schemas no CI. Conformidade de schema, porém, não implica completude (N-01, N-05).

## Valor científico e posicionamento (seção 13 do pedido)

Fontes consultadas:

- [IBM Research — Managing cryptography with CBOMkit](https://researcher.ibm.com/blog/quantum-safe-cbomkit)
- [IBM — CBOM toolset doado à Linux Foundation / PQCA](https://researcher.ibm.com/blog/cryptographic-cbom-linux-foundation)
- [PQCA/sonar-cryptography](https://github.com/PQCA/sonar-cryptography)
- [OWASP — CycloneDX 1.6 com CBOM](https://owasp.org/blog/2024/04/09/CycloneDX-v1.6-Released.html)
- [Sonatype Guide CBOM](https://help.sonatype.com/en/sonatype-guide-cbom.html)

**Ferramentas comparáveis:**
- A ferramenta aberta mais próxima é o CBOMkit (origem IBM, hoje sob a PQCA/Linux Foundation). Seu detector de código-fonte é o sonar-cryptography, plugin SonarQube com regras para Java, Python e Go, segundo as fontes encontradas.
- Há ofertas comerciais em preview, como o Sonatype Guide CBOM, com saída CycloneDX 1.7.
- **Não encontrei** ferramenta aberta de CBOM focada em JavaScript/TypeScript. Isso não prova que não exista.

**Diferenciais plausíveis do CryptoBridge:**
- foco em JS/TS;
- incerteza explícita (candidatos, `null` conservador, fail-closed);
- Guardian com códigos de saída próprios para CI;
- Runtime de agilidade com suítes PQ nativas do Node 24;
- Migration com snapshot vinculado;
- MCP local restrito;
- processo de revisão por múltiplas IAs com registros preservados.

**Limitações competitivas:**
- uma única linguagem;
- sem varredura de binários, certificados ou configurações;
- sem adoção registrada (o repositório tem 0 estrelas);
- mantenedor único;
- documentação difícil de consumir.

**Avaliação metodológica.** O ponto forte é a reprodutibilidade: replay fixado, digests reproduzíveis, critérios históricos preservados. O ponto fraco é a falta de um corpus real rotulado, com precisão e revocação medidas em projetos de terceiros, e de comparação quantitativa com outra ferramenta. Sem isso, não é possível afirmar superioridade nem relevância internacional. Hoje é uma **prévia de pesquisa bem instrumentada**.

## Declaração de independência

Esta avaliação foi feita pelo mesmo modelo que produziu `reviews/claude-opus.md`, o que traz risco de viés a favor dos próprios critérios. Para mitigar:

- executei os probes originais sem alterá-los;
- nos residuais, apontei onde o meu critério original era mais estrito que o necessário (FN-06, FN-36, FP-01/02/04, OK-24).

Não favoreci ChatGPT, Codex nem o mantenedor. Testes aprovados não foram tratados como prova de segurança. Nenhuma alteração foi feita no repositório.
