# CryptoBridge — Revalidação direcionada das remediações R5

**Parecer: A. A condição obrigatória do quinto parecer foi atendida, e a Fase 1 está tecnicamente apta ao encerramento no escopo Research Preview.**

| Campo | Valor |
|---|---|
| Avaliador | Claude Opus 5.5 (`claude-opus-5-5`), Anthropic, via Claude Code |
| Natureza | Avaliação feita por IA. Não é auditoria profissional nem certificação |
| Revisão | `3204f40600dd0d6e38f1f21af2a28c2826334f3f` (igual a `origin/main`) |
| Escopo | Somente R5-01 a R5-05 e efeitos dessas mudanças. As 58 constatações não foram reavaliadas |
| Data | 2026-12-13 |

## 1. Resultado

| ID | Exigência | Resultado |
|---|---|---|
| **R5-01** | Obrigatória | **Resolvido** |
| R5-02 | Recomendada | Resolvido no escopo documentado |
| R5-03 | Recomendada | Resolvido em Linux; a correção criou uma divergência de hash no Windows (R5-06, baixa) |
| R5-04 | Recomendada | Resolvido na CLI e no MCP |
| R5-05 | Recomendada | Parcial: falta a página inicial da documentação |

Nenhum defeito material foi encontrado. Os dois resíduos são baixos e não impedem o encerramento.

## 2. CI, testes e pacotes

| Execução | Ramo | Resultado real |
|---|---|---|
| [#1620](https://github.com/MxSGameJPS/CryptoBridge/actions/runs/49127486659) | `fix/phase1-r5-acceptance` | 15 sucessos; `package-preview` pulado, como previsto fora da `main` |
| [#1621](https://github.com/MxSGameJPS/CryptoBridge/actions/runs/49128118104) | `main` | **16/16**, primeira tentativa |

As duas execuções usaram exatamente a revisão avaliada.

| Testes | Total | Passaram | Pulados | Falhas |
|---|---:|---:|---:|---:|
| #1621, Node 24 (Linux, Windows, macOS) | 791 | 791 | 0 | 0 |
| #1621, Node 22 (Linux, Windows, macOS) | 791 | 788 | 3 | 0 |
| Local, Windows 11, Node 24.18.0 | 791 | 791 | 0 | 0 |

| Pacote da prévia #1621 | Bytes | Arquivos | SHA-256 |
|---|---:|---:|---|
| `cryptobridge-research-0.1.0.tgz` | 211.281 | 127 | `c9ec49d8fbb3d806b9ee97eae855ac502ebb765c63860dcda7ac48ed9914869d` |
| `cryptobridge-runtime-research-0.1.0.tgz` | 13.347 | 14 | `8cfcb3f2da70413dbd46130162cf83016c7aa7bf400d18c770aaf76c24e5cf37` |

O Runtime é idêntico, byte a byte, ao da quinta rodada.

## 3. R5-01 — `import x = require()` — **resolvido**

Fixtures originais, sem alteração. Códigos no modo estrito e no investigativo:

| Fixture | Quinta rodada | Agora | Operação detectada |
|---|---|---|---|
| m1: algoritmo vindo do ambiente | 0/0 | **2/0** | `createHash`, algoritmo nulo |
| m2: SHA-1 | 0/0 | **1/1** | `createHash`, SHA-1, bloqueada |
| m8: `jsonwebtoken` com algoritmo do ambiente | 0/0 | **2/0** | `sign`, algoritmo nulo |
| Controle `import fs = require('fs')` | — | **0/0** | Nenhuma, sem aviso |

- **A incerteza é preservada.** Em m1 e m8 o algoritmo fica nulo e o CBOM de m1 registra uma operação não resolvida. O 0 no modo investigativo é o comportamento definido para algoritmo desconhecido, igual ao do JavaScript equivalente.
- **Paridade.** Os nove pares TypeScript/JavaScript originais produzem códigos iguais.
- **Pacote instalado.** A prévia do #1621 dá os mesmos resultados em m1, m2 e m8.
- **Variantes novas.** Testei `node:crypto`, `.cts`, `.mts`, `.tsx`, desestruturação, aliases, `webcrypto`, JOSE, `export =`, reexportação e `import mk = crypto.createHash`. Todas são detectadas ou marcadas como incompletas.
- **Sem ruído novo.** Imports de `path`, `http` e `express`, `import type` e namespaces internos ficam em 0/0.

## 4. R5-02 — `global` e `process` — **resolvido no escopo documentado**

| Forma | Antes | Agora |
|---|---|---|
| `global.crypto.subtle` (c01, c18) | 0/0 | 2/0, `digest` com algoritmo nulo |
| `global` por alias ou acesso computado (c02, c23) | 0/0 | 2/2, cobertura incompleta |
| `import process from 'node:process'` (c06) | 0/0 | 2/2, cobertura incompleta |
| `import * as process from 'process'` | não testado | 2/2, cobertura incompleta |

Das 28 fixtures originais, 16 ainda retornam 0/0; eram 22. São aliases de `process` e `require`, `createRequire` vindo de `require('module')`, raízes aninhadas do navegador, `eval` indireto e semelhantes. `doc/security.html` declara essas famílias fora do escopo.

Quatro formas próximas também retornam 0/0 e valeria citá-las na página:

- `import { getBuiltinModule } from 'node:process'`
- `import { default as p } from 'node:process'`
- `const process = require('node:process')`
- `import process = require('node:process')`

Comparei 53 fixtures anteriores entre as duas revisões. Só mudaram casos que usam `import =`, `global` ou `process` importado, sempre para mais detecção ou mais cautela.

## 5. R5-03 — Permissões de origem — **resolvido em Linux**

Reconstruí os pacotes em um contêiner Linux sem rede.

| Origem | Toolkit | Runtime |
|---|---|---|
| umask 022, 027 e 000 | Igual ao CI | Igual ao CI |
| umask 077 (restritiva) | Igual ao CI | Igual ao CI |
| Árvore 0777 | **Igual ao CI** (antes divergia) | **Igual ao CI** (antes divergia) |
| Mistura de 0700 e 0777 | Igual ao CI | Igual ao CI |
| Windows, com a mesma receita | **Diferente**: `402f1eb7…` | Igual ao CI |

A receita continua recusando `private: false` e diretório de destino já existente.

### R5-06 — Toolkit deixou de ser reproduzível no Windows — **baixa, nova**

- **Causa.** A correção grava `packages/cli/index.js` com modo 0755. O sistema de arquivos do Windows não representa esse bit, e o `npm pack` registra 0644.
- **Alcance.** O conteúdo dos 127 arquivos é idêntico. Só muda o modo de um arquivo.
- **No próprio CI.** Os quatro jobs de Windows e macOS, que empacotam com `npm pack` direto, sem a receita, produziram SHA-1 `cbba499f…`, e a prévia oficial, `3e88cfcf…`. Nada compara esses valores, então o CI passa. Na quinta rodada eram iguais.
- **Impacto.** Quem reconstruir no Windows para conferir a prévia verá uma divergência falsa. Não há efeito funcional ou de segurança.
- **Sugestão.** Usar 0644 também nesse arquivo, como era na revisão anterior, ou documentar que o hash oficial só se reproduz com a receita em Linux.

## 6. R5-04 — Relatórios sem `scopeExclusions` — **resolvido**

| Relatório comparado | CLI antes | CLI agora |
|---|---|---|
| Campo ausente ou nulo, em qualquer lado | 0, sem aviso | **2**, com aviso do lado afetado |
| Campo com tipo inválido | 2 | 2 |
| Lista vazia ou relatório atual | 0 | 0 |

No MCP, `compare_reports` agora responde `analysisIncomplete: true` só no lado sem o campo. Antes respondia `false`. A matriz do D-01 não regrediu, e nenhum nome de pasta excluída foi exposto.

## 7. R5-05 — Checkpoints — **parcial**

- **Corrigido.** O registro separa `historicalVerifiedCheckpoint` (#1593) de `currentVerifiedCheckpoint` (#1617). `roadmap.html` e `phase-1-readiness.html` rotulam o #1593 como histórico.
- **Correto por construção.** O estado atual cita o #1617, e não o #1621, porque um commit não pode registrar o próprio CI. O texto avisa que isso não valida a candidata.
- **Resíduo.** `doc/index.html`, linha 4, ainda apresenta o #1593 como "Latest verified private preview". É a página inicial da documentação. O teste novo só verifica as outras duas páginas. Eu também não a havia citado na quinta rodada.

## 8. Limitações residuais

- Exit 0 continua não sendo prova de segurança, e as formas da seção 4 seguem sem aviso.
- O autoinventário do repositório está em 9.427 de 10.000 achados. Ao atingir o teto, o CI falha sem que haja defeito no código.
- Navegadores, macOS, Wycheproof, PQ e SDKs MCP foram conferidos só pelo resultado do #1621. Desempenho não foi reavaliado.
- Os demais limites do quinto parecer permanecem.

**Correção ao meu quinto parecer.** Afirmei ter testado um checkout CRLF. Verifiquei agora que aquele clone tinha `core.autocrlf=true`, mas o `.gitattributes` do projeto força LF, e nenhum arquivo ficou em CRLF. O correto é: os testes e pacotes não mudam com `autocrlf` ativado, porque o projeto impõe LF. A classificação do N-03 não muda. A linha "Windows, CRLF" da seção 3.3 e a "Local, checkout CRLF" da 3.1 devem ser lidas assim.

## 9. Parecer conclusivo

### A — Aprovado no escopo Research Preview

1. **A condição obrigatória foi atendida?** **Sim.** m1, m2 e m8 não retornam mais 0 no modo estrito; há testes de regressão para as três fixtures e para o controle benigno; e o CI da `main` passou 16/16 na revisão resultante, com os hashes registrados acima.
2. **A Fase 1 está tecnicamente apta ao encerramento?** **Sim**, no escopo Research Preview, com as limitações documentadas. R5-06 e o resíduo de R5-05 são correções pequenas, recomendadas e não obrigatórias.

Se houver novo commit, os hashes e o CI valem só para esta revisão e precisam ser registrados de novo. Recomendo corrigir o R5-06 antes de qualquer publicação, para que terceiros possam conferir o pacote em qualquer sistema.

O aceite formal, a publicação no npm e o início da Fase 2 são decisões exclusivas do mantenedor. Este parecer não as autoriza.

## Anexo — Reprodução

Com um clone da revisão em `r6` e `npm ci --ignore-scripts` executado:

```bash
F=r6/reviews/claude-opus-fase1-r5-evidence/fixtures
bash probes/run.sh r6 r6/policies/example.json $F/eq/*        # R5-01
bash probes/run.sh r6 r6/policies/example.json $F/acq/*       # R5-02
bash probes/run.sh r6 r6/policies/example.json fixtures/*     # variantes novas
bash probes/d01-cli.sh r6 saida                               # relatórios-base
node probes/r5-04-cli.mjs r6 saida/base.json                  # R5-04, CLI
node probes/r5-04-mcp.mjs r6 saida                            # R5-04, MCP
```

`probes/r5-03-linux.sh` roda em Linux e espera a revisão em `/in/src.tar` (`git archive`). As saídas estão em `outputs/`, os dados do CI em `ci/`, e os hashes em `SHA256SUMS`. Caminhos locais foram substituídos por marcadores. Os JSONs de `outputs/` e `ci/` estão gravados como `.json.txt`, sem mudança de conteúdo, para não consumir o limite de achados do autoinventário. Evidências: `reviews/claude-opus-fase1-r5-revalidacao-evidence/`.
