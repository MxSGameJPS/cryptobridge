# Evidências da avaliação Codex Astra

Os arquivos acompanham o [parecer técnico](../codex-astra.md) da revisão [fe7c82c0e05aa9b9eaedea810de2a43d9575ebe2](https://github.com/MxSGameJPS/CryptoBridge/commit/fe7c82c0e05aa9b9eaedea810de2a43d9575ebe2). O avaliador foi o modelo `gpt-6.2-astra`, com raciocínio `xhigh`, segundo os metadados do chat de avaliação. A coleta ocorreu em 8 de dezembro de 2026. A ordem das etapas e a exposição indireta a menções ao Claude constam do registro preliminar.

## Reprodução completa

A partir da raiz do checkout, execute:

```bash
bash reviews/codex-astra-evidence/reproduzir.sh
```

O roteiro cria uma pasta exclusiva em `/tmp` e imprime seu caminho no início. Extrai o SHA por `git archive`, instala as dependências dentro dessa cópia, executa as verificações e grava seis JSON em `resultados/` na área temporária. Tanto as saídas intermediárias quanto o diretório final ficam disponíveis para inspeção. A execução dos scripts históricos, inclusive a adaptação temporária do projeto para B-06, ocorre nessa cópia. O comando pode ser chamado com o checkout em outra branch desde que o SHA e os scripts de avaliação estejam disponíveis.

**Requisitos usados.** Linux x86-64 com cgroup v2, Bash, Git com o histórico da revisão, Node 24.22.3, npm 11.19.1, Python 3.12.14 e PyYAML 6.0.3, curl, tar, GNU coreutils (incluindo `timeout` e `sha256sum`), `cmp` (diffutils), grep e Docker operacional. O pacote binário `node-linux-x64@22.22.0` instalado em diretório temporário fornece o segundo Node. O Node 24 precisa admitir geração e operações PQ nativas e importação de chaves conforme os harnesses. Acesso de leitura à internet é necessário para registries npm e de imagens, GitHub/Actions, fontes oficiais e vetores públicos. O material de entrada de referência cujo digest é especificado pelo projeto é validado pelos scripts do próprio projeto.

O trabalho original usou kernel Linux 6.18.64, CPU AMD EPYC 9V74, 3 CPUs visíveis, quota de 2 CPUs e limite de memória de 8 GiB. OpenSSL 3.5.9 no Node 24 e 3.5.4 no Node 22. O orçamento efetivo do processo e os números de versão completos estão em `testes.json` e `experimentos.json`. Para uma verificação funcional, as contagens, famílias, códigos de saída e papéis são comparáveis. Tempos, consumo de memória, datas da API, HTML remoto, resultado do registro de vulnerabilidades e material efêmero podem variar. O registro de ambiente identifica a máquina da coleta, sem incluir variáveis privadas ou chaves.

## Arquivos

| Arquivo | Finalidade |
|---|---|
| [README.md](README.md) | Catálogo, requisitos, reprodução completa e comandos focados |
| [etapa-a.md](etapa-a.md) | Conclusões preliminares registradas antes de abrir os pareceres e históricos |
| [reproduzir.sh](reproduzir.sh) | Orquestra a reprodução numa cópia temporária e mantém a ordem dos ensaios |
| [corpus.mjs](corpus.mjs) | Gera as 26 fixtures anotadas e os dois programas JWS, roda controles de Guardian e resume o scanner sobre o provedor. Gera uma chave pública SPKI efêmera para a fixture |
| [fluxo.mjs](fluxo.mjs) | Exercita a CLI de plano e gate com manifesto e wrapper sintéticos. Faz a autoanálise da cópia integral da revisão |
| [suites.mjs](suites.mjs) | Compara catálogo anunciado com round trips de assinatura e KEM por suíte e por versão do Node |
| [escala.mjs](escala.mjs) | Gera topologias de 8/80/800 módulos, roda processos independentes e calcula estatísticas sobre observações brutas |
| [links.py](links.py) | Confere destinos locais de README e HTML com o manifesto de `npm pack --dry-run`. Considera pares distintos de página e destino. Não valida URLs externas ou âncoras |
| [validacao.py](validacao.py) | Reexecuta etapas selecionadas do YAML da revisão para vetores, schemas, inventário e tarballs. Registra código por etapa, saídas e produtos em JSON, inclusive amostras de import |
| [fontes.py](fontes.py) | Consulta as APIs públicas do GitHub pelo SHA, recupera jobs e histórico selecionado, identifica documentos oficiais e registra os hashes de seus corpos HTTP |
| [consolidar.py](consolidar.py) | Reúne logs e JSON intermediários nos seis arquivos de resultados. Acrescenta versões e limites de cgroup e preserva os vereditos originais |
| [testes.json](testes.json) | Instalação, audit, logs das suítes Node 22/24 e linhas, funções e ramos cobertos em `packages/**/*.js`. Os textos são saídas dos executáveis, inclusive seus símbolos próprios |
| [experimentos.json](experimentos.json) | Resultados de corpus, controles da CLI, autoanálise, transição JOSE, dependências na worklist, disponibilidade por Node e navegação nos pacotes |
| [desempenho.json](desempenho.json) | Medições brutas e resumos da escala própria, regressões de recursos do projeto, laboratório e benchmark cripto |
| [validacoes.json](validacoes.json) | Reexecução local de cinco grupos de CI com 15 etapas. Inclui schemas JSON/XML, projeção, limitação do conversor, ACVP, Noble, Wycheproof, lockfiles upstream, footprint, instalação e digests |
| [claude.json](claude.json) | Saídas originais de Discovery e CLI/Bridge, exceção de B-06, resultados das variantes adaptadas, oito disposições e sondas de desempenho originais |
| [fontes.json](fontes.json) | Metadados consultados do run 47976868910 e dos jobs, histórico por revisão e referências primárias da pesquisa |
| [repeticao.zip](repeticao.zip) | Seis JSON consolidados e log do segundo ensaio integral feito em outro diretório temporário. O corpus, a matriz original e os digests dos tarballs coincidiram nas duas execuções |

## Execuções focadas

Para refazer apenas um ensaio, prepare uma cópia de trabalho uma vez. Os comandos a seguir presumem Bash e execução inicial na raiz Git do CryptoBridge:

```bash
E="$PWD/reviews/codex-astra-evidence"
TMP=$(mktemp -d)
SRC="$TMP/src"
REV=fe7c82c0e05aa9b9eaedea810de2a43d9575ebe2
mkdir -p "$SRC"
git archive "$REV" | tar -x -C "$SRC"
export npm_config_cache="$TMP/npm-cache"
cd "$SRC"
npm ci --ignore-scripts
```

**Suíte e auditoria de dependências**

```bash
npm audit --json
npm test
node --test --experimental-test-coverage --test-coverage-include='packages/**/*.js'
npm install --prefix "$TMP/node22" --ignore-scripts --no-audit --no-fund node-linux-x64@22.22.0
R22="$TMP/node22/node_modules/node-linux-x64/bin/node"
PATH="$(dirname "$R22"):$PATH" node --test
```

**Experimentos próprios e benchmarks**

```bash
node "$E/corpus.mjs" "$SRC"
node "$E/fluxo.mjs" "$SRC"
node "$E/suites.mjs" "$SRC"
"$R22" "$E/suites.mjs" "$SRC"
node "$E/escala.mjs" "$SRC"
node scripts/discovery-resources.js
node packages/cli/index.js lab 5
node packages/cli/index.js benchmark 20 5 3 1024
python3 "$E/links.py" "$SRC"
node scripts/runtime-package.js "$TMP/runtime-doc"
python3 "$E/links.py" "$TMP/runtime-doc"
```

**Passos locais do workflow**

```bash
python3 "$E/validacao.py" "$SRC" "$TMP/ci" test cbom-schema pq-reference signature-reference package-preview
```

A seção `etapas` guarda o código de cada passo. Um código nulo representa timeout. Inspecione a saída da etapa de interoperabilidade para distinguir validação nativa de falha prevista na conversão. As instruções completas de download, digests e compilação strict são as do [workflow da revisão](../../.github/workflows/ci.yml).

**Sondas históricas e consulta de referências**

```bash
node scripts/revalidate-claude.js "$TMP/claude"
timeout 140 node reviews/claude-opus-evidence/perf-probes.mjs
timeout 140 node reviews/claude-opus-evidence/perf-probes.mjs --heavy
(cd "$E" && python3 "$E/fontes.py")
python3 -m zipfile -t "$E/repeticao.zip"
```

O script de revalidação invoca os originais. A execução direta do CLI/Bridge original termina com código 1 em B-06 na revisão atual. O JSON preserva essa saída separada das tabelas de modo investigativo e estrito. O intervalo de arquivos de versões é verificável com `git diff b2a1ae0 fe7c82c -- reviews/claude-opus.md reviews/claude-opus-evidence` na raiz Git. A soma SHA-256 dos tarballs locais encontra-se na chave `package-preview/SHA256SUMS` dentro de `validacoes.json`. A execução de branch do GitHub consultada pulou o job de empacotamento.

