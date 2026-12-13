# CryptoBridge — Quinta avaliação técnica externa e parecer de encerramento da Fase 1

**Parecer: B — aprovação condicional, com uma única ação obrigatória (R5-01).**

| Campo | Valor |
|---|---|
| Avaliador | Claude Opus 5.5 (`claude-opus-5-5`), Anthropic, via Claude Code |
| Natureza | Avaliação técnica feita por IA. Não é auditoria profissional, certificação, autorização de publicação nem autorização para a Fase 2 |
| Repositório | `MxSGameJPS/cryptobridge` |
| Revisão avaliada | `60eedbacee86621a123419b4d1e786feb64d2dcc` |
| Versão e licença | 0.1.0 Research Preview, Apache-2.0 |
| Mantenedor | Saulo Pavanello |
| Data | 2026-12-13 |

## Resumo

- **O que foi pedido desde a última rodada foi entregue.** D-01 e R4-02 estão resolvidos. D-03, R4-01 e R4-03 estão resolvidos em escopo delimitado. O CI definitivo (#1616) passou 16/16 no SHA avaliado, e reconstruí os dois pacotes com hashes idênticos aos do CI.
- **R4-04 era, em grande parte, ruído da minha medição.** Na mesma máquina da quarta rodada, com seis amostras alternadas, a candidata fica cerca de 1,4% mais lenta que o controle R3, e não cerca de 25%. Não há ganho de velocidade.
- **Encontrei um defeito novo que muda o parecer.** A forma padrão do TypeScript para importar módulos CommonJS, `import crypto = require('crypto')`, não é reconhecida. Um arquivo que calcula SHA-1 recebe exit 0 no modo estrito, sem operação e sem aviso de cobertura. O mesmo programa compilado para JavaScript é bloqueado.
- **Por que isso condiciona o encerramento.** É a mesma classe do R4-01, que condicionou a quarta rodada, numa forma mais comum e totalmente literal. O TypeScript faz parte do escopo declarado da fase.
- **O que falta é pequeno e verificável.** Basta reconhecer essa forma ou marcá-la como cobertura incompleta, com teste de regressão e CI verde. Não vejo necessidade de uma sexta avaliação completa.

---

## 1. Revisão, metodologia e ambiente

### 1.1 Revisão

- `HEAD` dos clones, `origin/main` e o `commit.txt` do artefato de prévia apontam para o mesmo SHA, `60eedba…`.
- A diferença desde a revisão da quarta rodada está em Discovery, comparação de relatórios, empacotamento, CI e documentação. `packages/bridge`, `packages/providers`, `packages/migration`, `packages/laboratory` e `packages/inventory` não mudaram desde `3dfc9fa`.

### 1.2 Método

- Li `instrucao/AGENTS.md`, o README, o parecer do Codex e o código alterado. Li as páginas HTML, o JSON de disposições e o restante do código de forma dirigida aos pontos avaliados. **Não fiz revisão manual de cada linha do repositório.**
- Reexecutei os probes históricos sem mudar critérios. A exceção é o `cli-bridge`: o original aborta em B-06, como desde a segunda rodada, e a cópia adaptada muda só o caminho do clone (`probes/cli-bridge-adaptation.diff`).
- Comparei a candidata com controles recriados do zero em `5a625cc` (R3) e `3dfc9fa` (R4).
- Todo o trabalho ocorreu em clones fora do repositório. Nenhum commit, push ou publicação foi feito.

### 1.3 Ambiente

| Item | Valor |
|---|---|
| Máquina | Windows 11, AMD Ryzen 5 5600G, 32 GiB |
| Node e npm locais | v24.18.0, OpenSSL 3.5.7; npm 11.17.0 |
| Linux local | Contêiner WSL2 sem rede, Node 22.23.5, npm 12.2.1, usuário sem privilégios |
| TypeScript | 5.8.3 |

### 1.4 Limites desta avaliação

- Navegadores, vetores Wycheproof, referências PQ, SDKs MCP e grafos Yarn/pnpm/Bun foram conferidos nos resultados do CI. Não os reexecutei localmente.
- Não medi precisão e revocação sobre um corpus rotulado, canais laterais nem concorrência hostil no sistema de arquivos.

---

## 2. Classificação das 53 constatações

| Sigla | Significado |
|---|---|
| **RI** | Resolução integral |
| **RD** | Resolução delimitada (resolvido no escopo contratado) |
| **PA** | Parcial |
| **LI** | Limitação inerente |
| **MO** | Melhoria opcional |
| **MN** | Monitoramento |
| **NR** | Não resolvido |

Totais: **RI 16, RD 24, PA 6, LI 5, MO 1, MN 1, NR 0.**

### 2.1 Primeira avaliação Claude

| ID | Tema | Classe | Evidência na candidata e resíduo |
|---|---|---|---|
| CB-01 | Formas idiomáticas sem operação | **PA** | FN-01…05 e FN-16…19 passam. `import x = require()` continua invisível (R5-01) |
| CB-02 | API e tabela de algoritmos | RD | Discovery idêntico: 63 PASS, 2 PARTIAL, 6 FAIL. FN-06 e FN-36 persistem sob o critério original |
| CB-03 | JWT e JOSE | RD | Sem regressão. `jsonwebtoken` via `import =` não é visto (R5-01) |
| CB-04 | Gate aberto quando não sabe | **PA** | Rotas do R4-01 corrigidas. Persistem exit 0 em R5-01 e R5-02 |
| CB-05 | Códigos de saída e precedência | RI | Bloqueio prevalece sobre cobertura incompleta (h01, p10, e1, e4) |
| CB-06 | Exclusões sem rastro | RD | Agora também no `diff` e no MCP (D-01). O conteúdo excluído segue sem análise |
| CB-07 | Precisão léxica | LI | FP-01, 02, 04 e 05 mantidos sob o critério original |
| CB-08 | Consumo de recursos | RD | P-02, P-06 e P-08 truncam de forma explícita |
| CB-09 | Contratos do Bridge | RD | B-01…B-09 idênticos. High-S aceito em DER, documentado |
| CB-10 | Política com parâmetros | RD | p01…p10 iguais à quarta rodada |
| CB-11 | Fidelidade do CBOM | RD | Saída nativa válida no CI. Conversor externo perde informação |
| CB-12 | Inventário de dependências | RD | Referências Yarn, pnpm e Bun aprovadas no #1616. Não reproduzido localmente |
| CB-13 | Leitura restrita de arquivos | LI | Não é sandbox nem snapshot atômico |
| CB-14 | Lacunas de teste | **PA** | 782 testes, sem corpus externo rotulado nem fuzzing contínuo. R5-01 é exemplo do que um corpus TypeScript revelaria |
| CB-15 | Cadeia de suprimentos do CI | RD | Actions fixadas por SHA. Continua dependendo de apt e registries |
| CB-16 | Licença | RI | Apache-2.0, LICENSE e NOTICE nos dois pacotes |

### 2.2 Primeira avaliação Codex

Os sete itens têm replay no CI #1616: **41/41** verificações em Node 22 e em Node 24.

| ID | Tema | Classe | Evidência e resíduo |
|---|---|---|---|
| CX-001 | Transição de algoritmo JOSE | RI | Mudança registrada no diff |
| CX-002 | Wrap e unwrap | RD | Papéis distintos registrados |
| CX-003 | Origem da dependência | RD | Manifesto não prova instalação |
| CX-004 | Wrapper fechado | RD | Chamador aberto permanece desconhecido |
| CX-005 | Catálogo e capacidades | RI | Catálogo e disponibilidade separados |
| CX-006 | Links dos pacotes | RI | Também conferi 259 referências locais das páginas e do README: nenhuma quebrada |
| CX-007 | Identidade do scanner | LI | A impressão digital não autentica autor |

A única ocorrência apontada pelo meu verificador de links era um trecho de código em `getting-started.html`, não um link.

### 2.3 Segunda avaliação Claude

| ID | Tema | Classe | Evidência e resíduo |
|---|---|---|---|
| N-01 | Proveniência Web Crypto | RD | Coberto pelos testes do projeto e por e1/e4. Objetos opacos seguem nulos |
| N-02 | Comentários no gate | RI | R-01, R-03 e R-35 inalterados |
| N-03 | CRLF | RI | 782/782 em LF e CRLF, com pacotes idênticos |
| N-04 | Verificação de artefatos | RI | Íntegro, adulterado e ausente distinguidos |
| N-05 | Candidatos no CBOM | RD | Exige `--include-candidate-components` |
| N-06 | Volume e defasagem da documentação | **PA** | O JSON de disposições passou de 178 KB para 217 KB |
| N-07 | Canal privado de vulnerabilidades | RI | A API do GitHub responde `enabled: true`. Resposta humana não testada |
| N-08 | Infraestrutura aninhada | RI | 2 no gate e, agora, também no `diff` |
| N-09 | Require relativo sem extensão | RD | R-21 bloqueia. Imports ESM sem extensão seguem parciais (OK-24) |
| N-10 | Aliases, curvas e padding | RD | Reconhecidos para a lista contratada |
| N-11 | Limites da sessão MCP | RI | `mcp-r3` idêntico |
| N-12 | Opções ECDSA | RD | Código inalterado |
| N-13 | `semantic.js` monolítico | **PA** | 1.647 linhas, em 29 módulos do scanner |

### 2.4 Terceira avaliação Claude

| ID | Tema | Classe | Evidência e resíduo |
|---|---|---|---|
| R3-01 | Escape de handle | RD | e1/e4 → 1/1; e10 → 2/0; os outros oito → 2/2 |
| R3-02 | Proveniência no Bridge | RD | Algoritmo nulo mantido, sem inferência inventada |
| R3-03 | Rastreabilidade de revisões | RD | SHA, CI e artefato reconciliáveis |
| R3-04 | Políticas parametrizadas | RD | Seção 3.4. Três políticas inválidas → 3 |
| R3-05 | Autenticidade do revisor | LI | Revisor trocado com digest recalculado continua `current`, como documentado |
| R3-06 | Utilidade do modo estrito | LI | No próprio repositório, 9.201 achados léxicos pesam no gate |
| R3-07 | Funções longas | MO | Dívida de manutenção, sem erro funcional demonstrado |
| R3-08 | Contrato de migração | RI | `artifactsVerified: false` até a verificação separada |
| R3-09 | Nome canônico | RI | `MxSGameJPS/cryptobridge` |
| R3-10 | Orçamento de operações | RI | Valores inválidos → 3; 1 e 50000 aceitos |

### 2.5 Quarta avaliação Claude

| ID | Tema | Classe | Evidência e resíduo |
|---|---|---|---|
| R4-01 | Aquisição não reconhecida | RD | As dez rotas reportadas passaram de 0 para 2 nos dois modos. Rotas vizinhas seguem em R5-01 e R5-02 |
| R4-02 | CI e prévia em `main` | RI | #1616 com 16/16, prévia incluída |
| R4-03 | Ruído de `randomBytes`/`randomUUID` | RD | f02 e f05 passaram de 2 para 0. Passar `randomBytes` como argumento ainda dá 2 |
| R4-04 | Desempenho | MN | Seção 3.5. Custo de +1% a +3% sobre o R3 |

### 2.6 Constatações D do Codex

| ID | Tema | Classe | Evidência e resíduo |
|---|---|---|---|
| D-01 | Exclusões no `diff` | RI | Seção 3.2. Compatibilidade com relatórios antigos em R5-04 |
| D-02 | Consistência documental | **PA** | README e SECURITY corrigidos. Duas páginas mantêm estado antigo (R5-05) |
| D-03 | Reprodutibilidade dos pacotes | RD | Seção 3.3. Resíduo em R5-03 |

### 2.7 O que mudou em relação à minha quarta classificação

- **R3-01** passou de parcial para delimitado. O resíduo é de aquisição, não de escape.
- **CB-12** deixou de ser "não verificável" porque usei os resultados do CI.
- **N-09 e N-10** passaram de resolvidos para delimitados. O comportamento é o mesmo; a nova escala separa melhor "integral" de "dentro do contrato".

---

## 3. Resultados reais

### 3.1 CI, testes e pacotes

| Execução | Ramo | Resultado |
|---|---|---|
| [#1615](https://github.com/MxSGameJPS/cryptobridge/actions/runs/49066690049) | `fix/phase1-codex-final-findings` | 15 sucessos; prévia pulada, como previsto fora da `main` |
| [#1616](https://github.com/MxSGameJPS/cryptobridge/actions/runs/49068496759) | `main` | **16/16**, primeira tentativa |

| Suíte | Total | Passaram | Pulados | Falhas |
|---|---:|---:|---:|---:|
| CI #1616, Node 24 (Linux, Windows, macOS) | 782 | 782 | 0 | 0 |
| CI #1616, Node 22 (Linux, Windows, macOS) | 782 | 779 | 3 | 0 |
| Local, checkout LF | 782 | 782 | 0 | 0 |
| Local, checkout CRLF | 782 | 782 | 0 | 0 |

| Pacote | Bytes | Arquivos | SHA-256 |
|---|---:|---:|---|
| `cryptobridge-research-0.1.0.tgz` | 209.680 | 127 | `b5149cd08326a50e17da0a07092b04052a81ee67e125aced5ca5b59009a7d732` |
| `cryptobridge-runtime-research-0.1.0.tgz` | 13.347 | 14 | `8cfcb3f2da70413dbd46130162cf83016c7aa7bf400d18c770aaf76c24e5cf37` |

- Os hashes do artefato baixado e das minhas reconstruções são iguais.
- O hash do Runtime mudou desde a quarta rodada (`7cdce7e6…`). Comparei os conteúdos: **a única diferença é uma frase em `SECURITY.md`.** Nenhum código mudou.

**Probes históricos**

| Probe | Comparação com a quarta rodada |
|---|---|
| `discovery-probes` | Idêntico |
| `cli-bridge` adaptado | Idêntico |
| `round2-gate` | Mesmos códigos; R-05 e R-23 agora informam a causa `crypto-acquisition-unresolved` |
| `mcp-probe`, `mcp-r3` | Idênticos |
| `mcp-r4-param` | Mesmas respostas MCP |
| Migração | Mesmos estados |

### 3.2 D-01: exclusões não revisadas

Comparação de um projeto-base com variantes. Cada célula mostra o código de saída.

| Variante | `check` estrito | `diff` em `3dfc9fa` | `diff` na candidata |
|---|---:|---:|---:|
| Igual à base | 0 | 0 | 0 |
| `node_modules` na raiz | 0 | 0 | 0 |
| `src/node_modules` | 2 | **0** | **2** |
| `src/.git` | 2 | **0** | **2** |
| `packages/a/node_modules` | 2 | **0** | **2** |
| `dist` ou `coverage` na raiz | 2 | 2 | 2 |
| `--exclude legacy` explícito | 0 | 2 | 2 |

- O resultado é o mesmo nas duas direções da comparação.
- No MCP, `unreviewedExclusion` fica verdadeiro só no lado afetado.
- **Privacidade:** nem o `diff` nem o MCP expuseram nomes de pastas ou arquivos excluídos.
- **Compatibilidade:** a resposta de `compare_reports` ganhou um campo obrigatório. Um cliente com esquema fechado precisa atualizar; em 0.1.0 isso é aceitável.

### 3.3 D-03: reprodutibilidade

| Origem | Hash igual ao do CI |
|---|---|
| Windows, LF | Sim |
| Windows, CRLF | Sim |
| Linux, umask 022, 077, 027 e 000 | Sim, nos dois pacotes |
| Linux, umask 077, **sem** a receita (controle negativo) | Não (`33360fd9…`), como esperado |
| Linux, árvore com permissão 777 | **Não** (`851b56f0…` e `d603bd5a…`), ver R5-03 |

A receita recusou um manifesto com `private: false`, sem gerar arquivo, e recusou um diretório de destino já existente.

### 3.4 Políticas com parâmetros

Códigos no modo estrito e no investigativo:

| p01 | p02 | p03 | p04 | p05 | p06 | p07 | p08 | p09 | p10 |
|---|---|---|---|---|---|---|---|---|---|
| 1/1 | 0/0 | 2/2 | 1/1 | 1/1 | 2/0 | 2/0 | 1/1 | 2/2 | 1/1 |

### 3.5 R4-04: desempenho

Cenário P-01 (2.000 arquivos, 4.000 operações). Cada série usa seis amostras por revisão, em ordem alternada. Valores são medianas.

| Série | R3 (ms) | R4 (ms) | Candidata (ms) | vs. R3 | vs. R4 |
|---|---:|---:|---:|---:|---:|
| CI #1616, Linux | 1.388 | 1.399 | 1.424 | +2,6% | +1,8% |
| CI #1616, Windows | 3.741 | 3.768 | 3.793 | +1,4% | +0,7% |
| Local, série 1 | 4.194 | 4.158 | 4.251 | +1,4% | +2,2% |
| Local, série 2 | 4.495 | 4.549 | 4.560 | +1,5% | +0,3% |

- **Correção da minha conclusão anterior.** Os cerca de 25% vieram de amostras isoladas e não se repetem na mesma máquina. A magnitude que reportei estava superestimada.
- **Não há ganho de velocidade.** O custo é pequeno e tem a mesma direção nas quatro séries.
- A memória ficou estável: cerca de 398 MiB localmente nas três revisões.
- P-08 continua pesado: 4,4 s e 503 MiB, com corte em 10.000 operações e 166 de 800 arquivos analisados.

### 3.6 Ruído em código real

Analisei os 139 pacotes que acompanham o npm instalado na máquina (797 arquivos).

- Seis pacotes receberam `crypto-acquisition-unresolved`. Em cinco deles, os arquivos marcados não mencionam criptografia.
- O custo do R4-01 nesse conjunto é de 4,3% dos pacotes. Considero aceitável, mas é uma amostra de bibliotecas Node, não de aplicações com muitos imports dinâmicos.

---

## 4. Confronto com o Codex

O Codex avaliou `7e8502a`, anterior às correções D-01 a D-03. O parecer dele não cobre a revisão atual.

| Conclusão do Codex | Minha verificação |
|---|---|
| R4-01 resolvido nas rotas reportadas | **Confirmo** para essas rotas. Generalizar para "aquisição coberta" não se sustenta |
| R4-04 não reproduz 25% | **Confirmo**, inclusive na máquina de origem |
| Pacotes reproduzíveis sob umask 022 | **Confirmo**, e a receita nova amplia para outras máscaras |
| D-01, média | **Confirmo** o defeito anterior e a correção |
| D-02 e D-03, baixas | **Concordo** com a severidade. Ambos têm resíduo baixo |
| "Não identifiquei ação corretiva obrigatória" | **Divirjo.** O relatório não menciona `import x = require()`, e não achei a forma nos testes, na documentação nem nas evidências do projeto |
| Parecer A | **Divirjo**, só por causa do R5-01 |

A divergência não é de critério. O próprio Codex tratou o R4-01 como condição que precisava ser atendida, e o R5-01 produz o mesmo resultado indevido.

Na classificação individual, há diferenças de nomenclatura e de momento. O Codex considera CB-06 parcial, o que o D-01 já corrigiu, e CX-007 delimitada, que trato como limite inerente.

---

## 5. Novos defeitos

### R5-01 — `import x = require()` é invisível ao scanner — **Média, obrigatório**

**Reprodução** (`fixtures/eq/m2_concat-ts`):

```ts
import crypto = require('crypto');
const bits = '1';
export const h = (d: string) => crypto.createHash('sha' + bits).update(d).digest('hex');
```

```bash
node packages/cli/index.js check <fixture> --policy policies/example.json --strict
```

Códigos no modo estrito e no investigativo:

| Caso | Fonte TypeScript | O mesmo código compilado |
|---|---|---|
| m2: SHA-1 | **0/0**, nenhuma operação | 1/1, SHA-1 bloqueado |
| m1: algoritmo vindo do ambiente | **0/0** | 2/0 |
| m8: `jsonwebtoken` com algoritmo do ambiente | **0/0** | 2/0 |
| m3: RSA-1024 com regra de parâmetro | 2/0, só por indício léxico | 1/1, bloqueado |
| m5: controle com `import * as` | 1/1 | 1/1 |

Executei o módulo compilado do caso m2: ele produz o SHA-1 correto de `abc`.

**Impacto**

- O gate estrito informa `no-violation-detected`, com `semanticSkipped` vazio e zero operações. O usuário não recebe nenhum sinal de que o arquivo não foi entendido.
- A lista de migração sai vazia, e o CBOM registra zero operações não resolvidas.
- Com `'md5'` literal, o indício léxico ainda produz 2 no estrito, mas 0 no investigativo.
- O pacote instalado a partir da prévia do CI se comporta igual.

**Por que é obrigatório**

- A [documentação do TypeScript](https://www.typescriptlang.org/docs/handbook/modules/reference.html) descreve essa sintaxe como o análogo direto de `const x = require()`. Não é ofuscação nem indireção: o módulo é um literal.
- TypeScript está no escopo da Fase 1, e nenhuma página lista essa forma como não suportada.
- É a mesma classe e a mesma severidade do R4-01, que foi condição de encerramento.

**Atenuantes**

- Não é regressão: `5a625cc` e `3dfc9fa` têm o mesmo comportamento.
- A documentação avisa que exit 0 não prova segurança.

**Critério de aceite**

1. m1, m2 e m8 deixam de retornar 0 no modo estrito. Servem tanto o reconhecimento do vínculo quanto a marcação como cobertura incompleta.
2. Há testes de regressão para essas fixtures e para um controle benigno, como `import fs = require('fs')`, que não deve gerar ruído.
3. O CI da `main` passa na nova revisão, com os novos hashes registrados.

**Alternativa**, igual à oferecida para o R4-01: documentar a forma como não suportada em `security.html`, com aceite formal do risco pelo mantenedor.

### R5-02 — Outras rotas de aquisição sem aviso — **Baixa a média, recomendado**

Das 28 fixtures em `fixtures/acq`, 22 retornam 0 nos dois modos. Uma delas (c20) é o próprio R5-01. As mais relevantes:

| Forma | Fixture |
|---|---|
| `global.crypto…` (equivalente de `globalThis` no Node) | c01, c02, c18, c23 |
| `import process from 'node:process'` seguido de `getBuiltinModule` | c06 |
| `const { getBuiltinModule } = process` ou alias de `process` | c04, c05 |
| `const load = require` e `module.require` | c08, c09 |
| `createRequire` obtido com `require('module')` | c10 |
| `window.window`, `self.window`, `top`, `document.defaultView` | c13 a c16 |
| `new Function`, `eval` indireto, `process.binding` | c11, c12, c25 |

**Por que não é obrigatório:** a documentação exclui "arbitrary indirection", e várias dessas formas são raras. Ainda assim, recomendo tratar `global` e o `process` importado junto com o R5-01. A página de segurança promete cobrir valores da raiz global e `process.getBuiltinModule`, e essas duas formas ficam de fora sem explicação.

### R5-03 — A receita preserva bits de execução da origem — **Baixa**

`chmod -R u=rwX,go=rX` mantém o `x` em arquivos que já o tinham. Uma árvore com permissão 777, comum em pastas do Windows montadas em WSL ou Docker, gera hashes diferentes. O conteúdo é o mesmo, mas o hash causaria um alarme falso. Basta normalizar arquivos e diretórios separadamente, ou documentar a exigência.

### R5-04 — A comparação aceita relatório sem metadados de exclusão — **Baixa**

Um relatório de esquema 1.1 sem `scopeExclusions`, campo que só passou a existir em 2026-12-07, é tratado como se não tivesse exclusões: `warnings` vazio e exit 0. O `compare_reports` do MCP faz o mesmo e responde `unreviewedExclusion: false`. O `check_policy` já trata a ausência de metadados como cobertura incompleta. O ideal seria os dois seguirem a mesma regra.

### R5-05 — Estado antigo em páginas correntes — **Baixa**

`doc/phase-1-readiness.html` e `doc/roadmap.html`, dentro de "Current reconciliation checkpoint", ainda apresentam a prévia do #1593 como "Latest verified private preview". Houve prévias verificadas depois, no #1599 e no #1612. No JSON, `currentVerifiedCheckpoint` também aponta para o #1593. O próprio texto das páginas cita o #1612 algumas linhas antes.

Não considero defeito a ausência dos hashes do #1616: um commit não pode registrar o próprio CI.

---

## 6. Prontidão por módulo

Uso níveis em vez de percentuais, porque não há medida objetiva por trás de um número.

| Módulo | Situação | Motivo principal |
|---|---|---|
| Core | Pronto | Cobertura e limites bem separados |
| Discovery | **Condicionado** | R5-01 |
| Guardian (políticas) | Pronto, com ressalva | A lógica está correta, mas herda o que o Discovery não vê |
| CBOM e relatórios | Pronto, com ressalva | Conversor externo com perda; R5-04 |
| Bridge | Pronto | Contratos e vetores sem falha; código inalterado |
| Runtime | Pronto | Ver abaixo |
| Migração supervisionada | Pronto | Nunca autoriza execução; não autentica o revisor |
| Laboratório | Pronto | Código inalterado; medições sensíveis à máquina |
| MCP local | Pronto | Limites, privacidade e minimização confirmados; R5-04 é resíduo baixo |
| JavaScript e navegadores | Pronto | Chromium, Firefox e WebKit aprovados no #1616 |
| TypeScript | **Condicionado** | Tipos estritos corretos; análise de fontes afetada pelo R5-01 |
| Documentação | Pronto, com ressalva | R5-05 e volume do registro |

**Criptografia clássica.** Wycheproof no #1616: Ed25519 com 210 casos e ECDSA P-256 com 484, sem falhas. Dos 29 casos Ed25519 "aceitáveis", o Node 24 aceita 21 e o Node 22 aceita 29. Isso importa para protocolos que exigem consenso exato.

**Criptografia pós-quântica.** O job `pq-reference` passou. ML-DSA e ML-KEM dependem do build nativo do Node; o Node 22 pula três testes por isso.

**Runtime.** Instalei a prévia do CI sem acesso ao registry: um único pacote, zero dependências, 40.044 bytes. A importação levou cerca de 12 ms. Não carrega o TypeScript nem o scanner, e expõe só `createBridge`, `nodeProvider` e `capabilities`.

**TypeScript estrito.** O consumidor do pacote instalado compila com `--strict --skipLibCheck false` quando `@types/node` está presente. Sem ele, falha em `node:crypto` e `node:buffer`. A exigência está documentada.

**Maturidade geral.** Adequada a um Research Preview de uso supervisionado. Não é adequada como único controle de segurança em produção.

---

## 7. Riscos residuais e limitações

- **Exit 0 não é atestado de segurança.** A lista de formas não reconhecidas nunca será completa.
- **O modo investigativo é permissivo por desenho.** Não deve liberar CI.
- **Ruído.** Strings, aliases benignos de `window` e imports dinâmicos geram resultados inconclusivos. Bases médias tendem a sair com 1 ou 2.
- **Política de exemplo.** RSA-1024 e AES-ECB não são bloqueados por ela; o operador precisa definir a própria.
- **Revisor não autenticado.** O digest detecta inconsistência, não identidade.
- **CBOM externo.** A conversão pelo CycloneDX CLI não é sem perdas.
- **Confiança herdada.** Node, OpenSSL, o provedor, o sistema de arquivos e os registries fazem parte da base.
- **Avaliações por IA podem falhar em conjunto.** O R5-01 já existia nas revisões da terceira e da quarta rodadas, e nem eu nem o Codex o reportamos. Isso recomenda revisão humana especializada antes de uso crítico.

---

## 8. Impedimentos reais

**Para encerrar a Fase 1**

| Item | Obrigatório? |
|---|---|
| R5-01: correção com teste, ou documentação com aceite formal | **Sim** |
| CI da `main` verde na revisão resultante | **Sim**, por consequência |
| R5-02 a R5-05 | Não |

**Para publicar a prévia experimental**

Não há impedimento técnico além do R5-01. Há decisões que são só do mantenedor:

- Autorização explícita para cada pacote, versão, tag e hash, como exige `instrucao/AGENTS.md`.
- Remoção da trava `private: true`. Isso altera os bytes, então os hashes deste relatório não valerão para o pacote publicado.
- Reserva dos nomes. Em 2026-12-13, os dois retornaram 404 no npm, o que não garante disponibilidade futura.

---

## 9. O que pode ficar no roadmap

Em ordem de utilidade:

1. R5-02, começando por `global` e pelo `process` importado.
2. Um corpus rotulado de projetos reais, com TypeScript, para medir precisão e revocação.
3. R5-03, R5-04 e R5-05.
4. Redução do ruído de strings e imports dinâmicos benignos.
5. Dividir o registro de disposições em estado atual e histórico.
6. Dividir `constant()` e `operationArguments()` antes da Fase 2.
7. Regras para padding de assinatura, curvas e hash do OAEP.
8. Fuzzing contínuo e séries de desempenho com limite de memória.

---

## 10. Parecer conclusivo

### B — Aprovação técnica condicional

**Ação obrigatória:** resolver o **R5-01** conforme o critério da seção 5, com CI verde na `main`.

**Por que não A.** O modo estrito dá resultado favorável, sem nenhum aviso, a um arquivo TypeScript comum que usa um algoritmo bloqueado pela própria política. O defeito é reproduzível, está dentro do escopo declarado, não está documentado e pertence à classe que já condicionou a rodada anterior. Aprovar sem ressalva exigiria abandonar o critério que apliquei ao R4-01.

**Por que não C.** As correções pedidas funcionam. Os 782 testes passam, os pacotes são reproduzíveis, e não encontrei defeito novo em Bridge, Runtime ou Migração. No MCP, só o resíduo baixo do R5-04. O problema é localizado e não é uma regressão.

**Depois da correção.** Cumpridos os três itens do critério de aceite, considero atendida a condição técnica para o encerramento no escopo Research Preview. A verificação pode se limitar às fixtures m1, m2 e m8, ao controle benigno e ao CI.

Encerrar a fase, publicar no npm e iniciar a Fase 2 são decisões exclusivas do mantenedor. Este parecer não as autoriza nem as substitui.

---

## Anexo — Evidências

A pasta `claude-opus-fase1-r5-evidence/` contém:

| Pasta | Conteúdo |
|---|---|
| `fixtures/` | Casos novos: `eq` (R5-01), `acq` (R5-02), `fp`, `lit`, `prec` |
| `probes/` | Scripts usados e o diff da adaptação do `cli-bridge` |
| `outputs/` | Saídas reais dos probes, testes e medições |
| `d01/`, `d03/` | Matriz de exclusões e ensaio de permissões |
| `ci/` | Jobs, contagens, hashes, medições e vetores do CI |

`SHA256SUMS` lista o hash de cada evidência e dos dois relatórios. Para conferir, dentro da pasta `reviews`:

```bash
sha256sum -c claude-opus-fase1-r5-evidence/SHA256SUMS
```

- Caminhos locais e nome de usuário foram substituídos por marcadores.
- Os JSONs de `ci/`, `outputs/` e `d01/` estão gravados como `.json.txt`, sem mudança de conteúdo. Como `.json`, eles levariam o autoinventário do repositório ao teto de 10.000 achados e fariam falhar `self-inventory-gate.js`. Na revisão avaliada, o repositório já usa 9.335 desse total.
- As fixtures `adv`, `fp` e `pp` da quarta rodada já estão no repositório e não foram duplicadas.
- Os probes esperam um clone da candidata ao lado, em uma pasta chamada `r5`.
- Em `outputs/params.txt` está a medição válida. Uma primeira execução minha registrou códigos errados por falha do script de coleta e foi descartada.
