# Reprodução da avaliação externa do CryptoBridge

O [parecer em Markdown](parecer.md) e o [PDF](parecer.pdf) documentam a mesma avaliação de `7e8502ad4444b7d224086b079008f152e6aa6724`. Este diretório é externo ao repositório. Os testes do projeto e os probes históricos provêm do próprio SHA. Use uma cópia descartável em uma máquina de testes, sem dados ou credenciais de produção. Não há comandos de publicação.

## Conferência offline

Na raiz descompactada, com Python 3.10 ou superior e coreutils, execute os comandos abaixo. O verificador lê as contagens das seis plataformas, os digests, as pontuações originais e a matriz diferencial. Recalcula as oito séries P-01 e valida a presença, ordem e unicidade dos 50 IDs no relatório.

```bash
sha256sum --check SHA256SUMS
python3 verificar.py > /tmp/cryptobridge-series-recalculadas.json
cmp evidencias/series.json /tmp/cryptobridge-series-recalculadas.json
```

A conferência protege contra alterações acidentais no pacote local. O manifesto não é assinado. Para consultar a fonte do CI, use os links de jobs em `evidencias/github.json`. O acesso a logs no GitHub depende de autorização e retenção. Exemplo com GitHub CLI autenticado para leitura.

```bash
python3 github.py > /tmp/cryptobridge-actions.json
gh run view 49060061430 --repo MxSGameJPS/CryptoBridge --log --job 150910110769 | grep verified-file-equality
gh run view 49060061430 --repo MxSGameJPS/CryptoBridge --log --job 150909281571 | grep 'P-01 original'
```

## Execução independente em Linux x64

Use Bash, GNU tar, timeout, Git, Python 3.12 com PyYAML e lxml, Node 24.22.3, npm 11.19.1 e Docker. A instalação de Node 22 usa o binário Linux x64 do npm em prefixo temporário. As referências externas requerem rede, espaço para imagens e caches e ferramentas de compilação/validação previstas no workflow. O ensaio de navegadores pressupõe usuário sem privilégios de root, ambiente Debian 13, biblioteca libasound2 e dependências do Chromium. As instruções devem partir da pasta deste README e continuar na mesma sessão de Bash. Os programas usam caminhos relativos à raiz do candidato.

```bash
set -eu
AV="$PWD"
W=$(mktemp -d)
export npm_config_cache="$W/cache"
export GITHUB_SHA=7e8502ad4444b7d224086b079008f152e6aa6724
git clone --no-checkout https://github.com/MxSGameJPS/CryptoBridge.git "$W/git"
umask 077
mkdir "$W/src"
git -C "$W/git" archive "$GITHUB_SHA" | tar -x -C "$W/src"
cd "$W/src"
npm ci --ignore-scripts
npm audit --json > "$W/audit.json" || echo "Consulte o resultado do audit"
npm install --prefix "$W/node22" --ignore-scripts --no-audit --no-fund node-linux-x64@22.22.0
npm test > "$W/node24.log" 2>&1
PATH="$W/node22/node_modules/node-linux-x64/bin:$PATH" node --test > "$W/node22.log" 2>&1
node --test --experimental-test-coverage --test-coverage-include='packages/**/*.js' > "$W/coverage.log" 2>&1
python3 "$AV/inventario.py" "$W/git" > "$W/inventario.json"
bash "$AV/historico.sh" "$W" > "$W/replay.log" 2>&1
python3 "$AV/matriz.py" "$W/matriz.json"
node "$AV/adicionais.mjs" > "$W/adicionais.json"
node scripts/discovery-resources.js > "$W/discovery-resources.json"
python3 "$AV/referencias.py" "$W/referencias" > "$W/ref.log" 2>&1
PATH="$W/node22/node_modules/node-linux-x64/bin:$PATH" python3 "$AV/referencias.py" "$W/wy22" signature-reference
```

`historico.sh` registra separadamente as saídas intencionais, inclusive flood 2. O gerador histórico de flood usa um diretório temporário independente. O replay de Claude registra o término original no B-06 e as versões adaptadas. `referencias.py` registra cada retorno em steps.json para que uma falha não apague as demais evidências. Confirme os códigos de cada passo. Os passos são extraídos diretamente do YAML da revisão. O ensaio cobre os comandos run selecionados, sem simular toda a infraestrutura de Actions.

### Comparações históricas e P-01

```bash
cd "$W/src"
mkdir "$W/r3" "$W/r4"
git -C "$W/git" archive 5a625ccd1341a11fe2834c8159f975869f606c62 | tar -x -C "$W/r3"
git -C "$W/git" archive 3dfc9fa032ca8dea85ba1b19a3be3ae691bcace7 | tar -x -C "$W/r4"
for r in r3 r4; do
  npm ci --prefix "$W/$r" --ignore-scripts --no-audit --no-fund
done
python3 "$AV/antes.py" > "$W/antes.json"
node scripts/compare-discovery-p01.js ../r3 ../r4 "$PWD" "$GITHUB_SHA" > "$W/p01.json"
node scripts/compare-discovery-p01.js ../r3 ../r4 "$PWD" "$GITHUB_SHA" > "$W/p01-replica.json"
```

Use a mesma máquina sem outras cargas relevantes para as três revisões. Cada execução roda seis repetições por revisão após o aquecimento. Os valores de tempo, memória, chaves temporárias, assinaturas e IDs podem variar. Compare contagens e resultados semânticos antes de comparar tempos.

### Tarballs privados e modos de arquivo

```bash
umask 022
mkdir "$W/clean"
git -C "$W/git" archive "$GITHUB_SHA" | tar -x -C "$W/clean"
cd "$W/clean"
npm pack --ignore-scripts --pack-destination .. --json > ../clean.json
node scripts/runtime-package.js "$W/clean-runtime"
npm pack "$W/clean-runtime" --ignore-scripts --pack-destination .. --json > ../clean-runtime.json
npm ci --ignore-scripts --no-audit --no-fund
python3 "$AV/referencias.py" "$W/normal" package-preview
cd "$W/src"
python3 "$AV/conferir.py" "$W" > "$W/pacotes.json"
bash "$AV/portabilidade.sh" "$W" > "$W/portabilidade.log"
sha256sum "$W"/*.tgz
```

`conferir.py` compara as fontes com os objetos Git, os .tgz sob 022 com os digests públicos registrados e os membros internos com a construção sob 077. `portabilidade.sh` usa um índice temporário e uma extração adicional com core.autocrlf=true. Cada nova execução deve usar uma área vazia.

### Navegadores e PDF

```bash
cd "$W/src"
bash "$AV/navegadores.sh" "$W"
printf 'Resultados em %s\n' "$W"
```

O script usa as referências fixadas no workflow. Chromium é executado no host. WebKitGTK e Firefox usam o contêiner Debian temporário com a imagem local cb-eval-7e8502a-webkitgtk. O Firefox usa o binário Node e a biblioteca de áudio do host montados para leitura. As execuções de contêiner usam rede desabilitada após a construção. Os resultados ficam em chromium.json, wk/webkitgtk-evidence/report.json e ff-docker/final.json. O Playwright WebKit padrão do host não dispunha de todas as bibliotecas. O resultado contabilizado para WebKit é o do ensaio WebKitGTK do CI.

`pdf.mjs` apenas formata o parecer usando Pandoc 3 e o Chromium do Playwright. Para gerar novamente em uma cópia do material, com os navegadores já instalados, execute `PLAYWRIGHT_BROWSERS_PATH="$W/pw" node "$AV/pdf.mjs" "$W/browser/node_modules/playwright-core/index.mjs"`. O PDF pode variar em metadados, fontes e paginação. Os links relativos para arquivos locais são preservados no Markdown.

## Índice de evidências

| Caminho em evidencias/ | Finalidade |
|---|---|
| inventario.json | SHA-256, linhas e índice de símbolos, testes e dependências relativas dos arquivos rastreados, títulos dos commits e referências a IDs. A busca de ciclos é limitada aos imports estáticos relativos reconhecidos. |
| github.json, plataformas.json, ci-logs.json | Metadados de execuções, resultados por job, trechos estruturados de logs e séries de desempenho. Não contêm os logs integrais dos runners. |
| node22.log, node24.log, coverage.log, audit.json | Execuções locais, instrumentação e avisos do npm na raiz. |
| replay.log e replay/ | Códigos e saídas de Claude, Codex, versões adaptadas de CLI e Bridge, round2, MCP, autoinventário, perf, heavy, P-08, escala, worker, lab e benchmark. Os arquivos .txt conservam o texto ou JSON emitido pelo programa correspondente. |
| claude/ | Veredictos originais do Discovery, resíduos, erro original CLI/Bridge e comparações por modo. |
| codex22/ e codex24/ | Corpus e fluxo brutos, suites, capabilities, comparações, relatórios normal e legado, repetição, diff, CBOM, build Runtime e validações de links. |
| matriz.json, antes.json | Duas modalidades e controles de política, mais as 30 comparações diretas entre a revisão anterior e a atual. |
| adicionais.json | Controles próprios de escopo, precisão, CBOM e consistência de revisão de migração. As fontes sintéticas estão em adicionais.mjs. |
| auto/ e flood.json | Arquivos gerados por self-inventory-gate e relatório da saturação lexical. |
| discovery-resources.json, p01.json, p01-replica.json, series.json | Recursos do scanner, duas séries locais e recálculo combinado das oito séries. |
| referencias.json, wycheproof22.json, preview.json | Nomes, saídas e códigos dos passos locais do YAML, referência de assinatura 22 e segunda instalação dos pacotes com modos normalizados. |
| chromium.json, firefox.json, webkitgtk.json | Ensaios concluídos dos três motores, com amostras de interoperabilidade e vetores públicos. |
| pacotes.json, portabilidade.log | Integridade dos blobs, índices de membros dos .tgz, diferença de modos e construção com autocrlf. |
| preview/ | Manifestos de pack, igualdade dos arquivos instalados do toolkit, parser e Runtime, tamanhos, capacidades, amostras de importação, proveniência, SDK instalado e SHA256SUMS originais da construção 022. Os tarballs não foram distribuídos. |

`SHA256SUMS` na raiz refere-se ao material desta avaliação. O arquivo homônimo em evidencias/preview/ refere-se exclusivamente aos dois .tgz privados.

