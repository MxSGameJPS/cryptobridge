# CryptoBridge · Parecer técnico externo de encerramento da Fase 1

**A — Aprovado tecnicamente para encerramento da Fase 1, no escopo de Research Preview do ecossistema JavaScript.**

Avaliação de 13 de dezembro de 2026 para Saulo Pavanello. Versão 0.1.0, Apache-2.0. [Revisão examinada](https://github.com/MxSGameJPS/CryptoBridge/tree/7e8502ad4444b7d224086b079008f152e6aa6724) `7e8502ad4444b7d224086b079008f152e6aa6724`. [CI da main #1611](https://github.com/MxSGameJPS/CryptoBridge/actions/runs/49060061430).

## 1. Decisão e alcance

As duas condições técnicas do quarto parecer foram atendidas. Na candidata, os casos de aquisição de um identificador criptográfico que antes recebiam resultado favorável produzem cobertura incompleta nos dois modos. O CI da mesma revisão terminou com 16 sucessos, incluindo a prévia privada. Reconstruí os dois pacotes e conferi os SHA-256. A publicação continua desabilitada.

A conclusão vale para experimentos supervisionados de descoberta estática, aplicação de políticas, produção de inventários e planejamento. O projeto já fornece resultados úteis, distingue evidência de hipótese em cenários importantes e mantém a execução de migrações fora da ferramenta. Ainda pode omitir operações, gerar investigação desnecessária e perder contexto em consumidores secundários. Destaco uma falha reproduzida em `diff`, a perda de informação na conversão externa de CBOM e o custo do scanner em projetos densos. Nenhum desses resultados permite usar um código de saída zero como atestado de segurança.

A avaliação foi feita por IA (OpenAI Codex, família GPT-6). O identificador fino do modelo e o nível de raciocínio desta execução não puderam ser autenticados. A designação Astra dos arquivos históricos identifica o parecer anterior. Este trabalho é uma reavaliação técnica independente das classificações anteriores. Não constitui auditoria profissional, certificação de algoritmos, validação FIPS, parecer jurídico ou autorização de distribuição. A aceitação pelo mantenedor continua sendo uma decisão separada.

## 2. Base, método e limites da revisão

- Obtive o histórico completo até o SHA e extraí os arquivos em área temporária. Conferi os 651 blobs contra a árvore Git, sem divergência. O inventário cobre 1.242 commits alcançáveis, 105 arquivos em `packages/`, 79 em `test/`, 30 em `tests/`, 326 em `reviews/`, os três workflows, documentação e demais entradas. A árvore de trabalho do usuário foi preservada.
- Li as instruções de engenharia, README e critérios de fechamento. Fiz leitura automatizada integral dos arquivos e das mensagens do histórico, com extração por blocos de símbolos, testes, vínculos, identificadores e títulos. A interpretação detalhada foi dirigida aos caminhos relevantes, relatórios, tabelas de resultados, revisões e alterações. Não houve revisão semântica manual de cada linha dos 651 arquivos ou de cada patch histórico. A distinção limita a confiança sobre áreas sem exercícios direcionados.
- Cruzei os sete relatórios e registros de remediação em Markdown com `reviews/phase-1-dispositions.json`. Para localizar as 50 linhas é preciso combinar `findings`, `secondClaudeRemediation.currentDisposition.findings`, `thirdClaudeReview.findings` e `fourthClaudeReview.findings`. Os campos de revisão no topo descrevem uma etapa antiga. Preservei os veredictos dos probes originais, distingui comparações adaptadas e acrescentei controles diferenciais próprios.
- Executei as suítes na cópia, os harnesses históricos compatíveis, os passos selecionados diretamente do YAML, as referências externas, os consumidores instalados e testes sintéticos em diretórios descartáveis. Os arquivos de entrada dos controles estáticos foram analisados como dados. Não gerei correções, commits, publicação ou mudança de fase.
- Ambiente Linux x64 Debian 13, kernel 6.18.64, AMD EPYC 9V74, três CPUs lógicas visíveis, quota equivalente a duas CPUs e 8 GiB no cgroup. Node 24.22.3/OpenSSL 3.5.9 e 22.22.0/OpenSSL 3.5.4, npm 11.19.1, TypeScript 5.8.3, Python 3.12, Docker 29.9.2. A medição comparativa P-01 foi executada separadamente das cargas principais. Houve concorrência em outras medições, que têm valor descritivo.
- Não executei Windows ou macOS localmente. Conferi os registros de Actions de ambos. Referências compartilhadas com a implementação oferecem repetibilidade e podem compartilhar erros. Não medi precisão e revocação populacionais, resistência a canais laterais, conflitos hostis de sistema de arquivos ou segurança de infraestrutura. Nenhum dado de produção foi necessário.

O [guia de reprodução](README.md) descreve os comandos e a árvore de evidências. Os caminhos curtos nas seções seguintes são relativos a `evidencias/`. Valores de saída 0, 1, 2 e 3 se referem a `check`, respectivamente sem violação detectada sob o modo escolhido, bloqueio confirmado, inconclusivo e erro de uso ou configuração. Outros subcomandos possuem contratos próprios.

## 3. Verificação do CI e dos artefatos

Conferi o SHA, ramo, conclusão e IDs dos jobs pela API e extraí as contagens dos logs de cada plataforma. A mesma combinação de resultados apareceu nos seis jobs de testes. Os dez restantes abrangeram três navegadores, duas referências de assinatura, uma referência PQ, CBOM, dois clientes MCP e a prévia. O workflow de prévia depende dos jobs de validação. Resultados em [github.json](evidencias/github.json), [plataformas.json](evidencias/plataformas.json) e [ci-logs.json](evidencias/ci-logs.json).

| Execução | Node 24 | Node 22 | Falhas / cancelamentos nos testes |
|---|---:|---:|---:|
| #1611 Linux | 779/779 | 776/779 e 3 skips | 0 / 0 |
| #1611 Windows | 779/779 | 776/779 e 3 skips | 0 / 0 |
| #1611 macOS | 779/779 | 776/779 e 3 skips | 0 / 0 |
| Reexecução Linux local | 779/779 | 776/779 e 3 skips | 0 / 0 |

Os testes omitidos no Node 22 tratam de SPKI com conjuntos pós-quânticos nativos, alteração de ciphertext ML-KEM e vínculo de contexto ML-DSA. Todos foram executados no Node 24. Durações locais sem instrumentação de 220,90 s e 334,62 s, com outras tarefas em paralelo. Não comparo a velocidade dos runtimes com base nessas durações.

### Prévia binária

| Arquivo | Bytes .tgz | Arquivos / bytes descompactados | SHA-256 local e do [job de prévia](https://github.com/MxSGameJPS/CryptoBridge/actions/runs/49060061430/job/150910110769) |
|---|---:|---:|---|
| `cryptobridge-research-0.1.0.tgz` | 207.922 | 127 / 818.277 | `32bc09ffeb760b4e4a5a5c188733baf3a5c67f3ed9c2f82bc52971d329265856` |
| `cryptobridge-runtime-research-0.1.0.tgz` | 13.305 | 14 / 39.959 | `7cdce7e64833bee0e3786b3875f205f1ba3a2f70e6d8f2960cd529befedff0ef` |

Comparei o SHA-256 dos .tgz reconstruídos com o campo `archiveSha256` da verificação de igualdade de arquivos instalados. O terceiro digest de dependência pertence ao TypeScript. O digest do ZIP de Actions é outro objeto. O download direto do ZIP pela API encontrou uma restrição de acesso no redirecionamento. A verificação independente aqui se baseia em nova construção byte a byte compatível com os hashes dos logs. Não atesto uma assinatura independente ou o ZIP retido pelo GitHub.

**Achado de reprodutibilidade.** A primeira extração sob `umask 077` produziu os prefixos `3d21b07e` e `be2cf8cc`. Nova extração limpa sob `022`, também com npm 11.19.1, reproduziu ambos os digests completos. Nomes e conteúdos internos coincidiram nas duas construções. Mudaram os modos de 127 e 14 entradas, respectivamente. A política de permissões deve integrar a receita de reprodução. Ver [pacotes.json](evidencias/pacotes.json).

## 4. Resultados experimentais e leitura dos critérios originais

**Cobertura de testes.** Uma segunda execução de Node 24 com `--experimental-test-coverage` e filtro `packages/**/*.js` passou 779/779. O agregado do Node foi 98,77% de linhas, 93,68% de ramos e 98,38% de funções nos arquivos incluídos. Isso mede execução de código dentro do filtro. Não mede capacidade de detectar toda criptografia em programas reais.

**Primeiro Claude.** O Discovery original manteve 63 PASS, 2 PARTIAL e 6 FAIL, em 71 casos. Os parciais são FN-06 e OK-24. As falhas são FN-36, FP-01, FP-02, FP-04, FP-05 e OK-28. O programa original CLI/Bridge terminou com saída 1 no B-06, ao receber rejeição antecipada do provedor incompleto. A adaptação captura a exceção, possibilitando medir B-07 a B-09. As 23 comparações explicitadas pelo projeto passaram em cada modo. Essa contagem não demonstra 23 aprovações sob as expectativas textuais antigas. Por exemplo, G-05 pedia resultado diferente de zero e o investigativo admite 0. As três versões adaptadas posteriores também foram executadas. Ver `claude/` e `replay/`.

**Codex original.** Os dois Node passaram nas 41 verificações de reconciliação. No critério original `iguais`, foram 24/26 em cada runtime. `funcao-local` esperava só SHA-384 e observou também uma operação nula no corpo. `web-unwrap` esperava só AES-KW e recebeu também AES-GCM, o algoritmo da chave recuperada. A informação adicional é útil nos dois casos se os consumidores respeitarem os papéis. O comparador em `scripts/revalidate-codex.js` usa, conforme o caso, observações históricas e expectativas novas. O número 41 não substitui os resultados brutos. Ver `codex22/` e `codex24/`.

**Rodadas 2 a 4.** O replay de 40 casos de Guardian produziu 26 bloqueios, 10 inconclusivos e 4 sem violação detectada. As 164 chamadas da matriz incluem 80 diretórios nos dois modos, três configurações inválidas e o controle com política anterior. Em `antes.json`, comparei ainda 30 fixtures com a política e a linha de comando padrão idênticas nas duas implementações. Mudaram dez conclusões de aquisição e dois controles benignos. Para os onze escapes, preservados nas duas árvores de fixtures, e1/e4 bloquearam, e10 foi 2/0 e os outros oito foram 2/2. O primeiro número é o estrito. O resultado 0 investigativo apesar de operação não resolvida é permitido por esse contrato.

**Autoinventário.** O verificador automatizado terminou com sucesso porque a incompletude esperada ficou visível. Os subcomandos de scan, CBOM JSON, CBOM XML e plano devolveram 2. Encontrei 6.208 indicadores lexicais, 212 operações, 58 registros de omissão semântica (30 escapes e 28 aquisições), nenhum corte global e nenhum salto léxico. O plano ficou em `investigation-required`. A amostra inclui os próprios testes e fixtures. Não representa 6.208 usos criptográficos de produção. Os quatro pontos do adaptador Web Crypto foram detectados com algoritmo nulo, em vez de se presumir a chave efetiva.

## 5. Reavaliação individual das 50 constatações

Classifico como **resolvida** quando o problema específico deixou de se manifestar no critério aplicável, **delimitada** quando há solução verificável para o subconjunto contratado, **parcial** quando persiste um comportamento corrigível, **limite** quando a restrição decorre do modelo de confiança ou do escopo e **melhoria** quando não identifiquei violação contratual. A classificação **monitorar** identifica sinal empírico ainda variável. A coluna final explicita o que permanece fora da conclusão. As contagens de uma suíte nunca foram usadas isoladamente para declarar uma constatação resolvida.

### 5.1 Primeiro Claude

| ID | Classificação | Evidência na candidata e risco residual |
|---|---|---|
| CB-01 | Delimitada | FN-01…05 e FN-16…19 passam para receptores idiomáticos. G-03 bloqueia o require direto. Para aquisições dinâmicas reconhecidas, R4-01 agora preserva a dúvida. Indireção arbitrária continua fora do resolvedor. |
| CB-02 | Delimitada | FN-07/08, G-09 e R-17/18 cobrem cifras, hash, PBKDF2 e HKDF. FN-06 exige DES para des-ede3-cbc, identificado mais precisamente como 3DES. FN-36 exige DES mesmo com 3DES, RC4 e Blowfish presentes. Preservo os dois veredictos e não os interpreto como perda total de detecção. A taxonomia é finita. |
| CB-03 | Delimitada | FN-23…27 reconhecem none, HMAC, curva e RSA em JWT/JOSE. R-39 bloqueia none. A suíte distingue allowlist e operação, além do cabeçalho protegido. Construtores opacos e outras bibliotecas podem escapar. |
| CB-04 | Delimitada | G-05 é 2/0, G-06 permanece 2 nos dois modos por alternativa bloqueada. R4-01 deixou de retornar 0 nas dez rotas reexecutadas. Não há garantia para operações completamente invisíveis. O modo investigativo não deve liberar CI. |
| CB-05 | Resolvida | G-00 e G-02 mantêm 1 mesmo com falta de manifesto ou erro de parse. G-10 retorna 3, p10 retorna 1. G-11 ainda usa 2 em erro de leitura de scan. Interpretar por comando. |
| CB-06 | Parcial | G-07 e G-08 detectam src/dist e .mts. R-24 torna a exclusão aninhada inconclusiva. R-33/34 não silenciam HTML e Vue. A comparação secundária ainda omite a nova exclusão em D-01. |
| CB-07 | Parcial | FP-01/02/04/05 continuam marcados no léxico, inclusive testes e declarações. FN-35 preserva múltiplas famílias. A separação de comentários melhora o gate, mas uma string de interface pode exigir revisão. |
| CB-08 | Delimitada | Flood termina em 2 com 10.000 indicadores e oito omissões léxicas. P-02/P-06/P-08 limitam trabalho e o registram. Memória máxima continua relevante e limites de V8 não equivalem a teto de RSS. |
| CB-09 | Delimitada | B-01 aceita as duas formas DER equivalentes, B-02 não aceita P1363 como DER. O formato P1363 e low-S são opções explícitas. B-03…09 confirmam controles negativos e limites de contexto. Chaves privadas Node exportáveis e DER não canônico em S exigem cuidado do consumidor. |
| CB-10 | Delimitada | G-12 aceita política personalizada, G-13 confirma que o operador pode relaxar MD5. p01…p10 verificam regras opcionais de parâmetros. A base de confiança inclui quem configura a política. |
| CB-11 | Delimitada | Esquema, CLI CycloneDX nativa e doze amostras individuais de parâmetros e papéis foram examinados. O inventário conserva distinções em propriedades próprias. A conversão externa continua perdendo informação. |
| CB-12 | Delimitada | Referências reais de Yarn Classic e Modern, pnpm 9 e Bun passaram localmente. Há traços positivos e recusas de grafos incompletos. Manifesto, lock e instalação são níveis distintos. Bun v2 fornece evidência parcial. Não generalizar para v3, binários ou todo workspace. |
| CB-13 | Limite | Testes de leitura restrita, M-03 e M-18…22 cobrem identidade, hard links, troca de diretório e registros sobrepostos. O acesso normal tem contrato diferente do restrito. Não há snapshot atômico diante de alterações concorrentes. |
| CB-14 | Parcial | Corpus determinístico, controles negativos, Wycheproof clássico, ACVP e referências cruzadas fortalecem a base. Faltam um corpus externo rotulado representativo e exploração contínua de estados. Cobertura estrutural alta não elimina lacunas. |
| CB-15 | Delimitada | Actions por SHA, instalação com lock e scripts desabilitados, hashes de vetores e referências isoladas. O npm audit da raiz reportou zero avisos conhecidos. Rede, repositórios de pacotes e ferramentas de referência permanecem dependências de confiança. |
| CB-16 | Resolvida | Apache-2.0, LICENSE e NOTICE presentes nos dois pacotes. A inspeção dos arquivos distribuídos não substitui revisão jurídica e de procedência para uma versão pública. |

### 5.2 Codex original

| ID | Classificação | Evidência na candidata e risco residual |
|---|---|---|
| CX-001 | Resolvida | `transicaoJOSE` conserva RS256 e PS512 em chamadas RSA e o diff registra a mudança. A projeção distingue esquema e digest observável. Algoritmos definidos em execução continuam incertos. |
| CX-002 | Delimitada | `web-wrap` registra AES-KW. `web-unwrap` separa a operação AES-KW da chave AES-GCM. O desacordo com a antiga lista unitária é esperado. Configuração parcial não revela todo o material de chave. |
| CX-003 | Delimitada | `fluxo.json` conserva jose em dependencies com uso e node-forge em peerDependencies sem uso detectado. Os dois são referências de manifesto, sem atribuição de versão instalada. |
| CX-004 | Delimitada | Um corpo explicado, zero operações não resolvidas no gate do wrapper fechado, saída 0. O corpus bruto retém o nulo para rastrear a origem. Um chamador aberto como a07 continua 2 no estrito e 0 no investigativo. |
| CX-005 | Resolvida | `suites.json` e `capabilities.json` concordam quando se distingue catálogo e disponibilidade operacional. Duas suítes nativas funcionaram no Node 22 e quatro no 24. A capacidade depende do build e do provedor. |
| CX-006 | Resolvida | O verificador histórico achou 190 referências locais no toolkit e 3 no Runtime, sem ausências. A travessia adicional de HTML e âncoras também não apontou quebras. Estado de links externos não garantido. |
| CX-007 | Delimitada | `scannerBuild` usa SHA-256 de fontes JS ordenadas, manifesto e versão do parser. Repetição estável e comparação com forma legada constam do replay. A impressão digital não autentica código, dados ou autor. |

### 5.3 Segunda avaliação de Claude

| ID | Classificação | Evidência na candidata e risco residual |
|---|---|---|
| N-01 | Delimitada | A fixture wc resolve as linhas 3, 4, 5, 8, 11 e 17. wcr-oc e wcr-param recuperam generateKey P-256, com omissões ainda explícitas. Em wc2 a assinatura permanece nula, enquanto wc4 resolve e bloqueia. A proveniência da chave limita a inferência. |
| N-02 | Resolvida | R-01, R-03 e R-35 retornam 0. No controle próprio, comentário é consultivo e texto literal recebe 2 no estrito. Comentários permanecem no inventário. |
| N-03 | Resolvida | `.gitattributes` fixa LF e preserva evidências históricas selecionadas. Um checkout adicional com `core.autocrlf=true` produziu os dois tarballs idênticos. Conferi também as seis execuções de SO/Node. Permissões são uma variável distinta. |
| N-04 | Delimitada | Quatro artefatos em ordem inversa verificam. Bytes alterados resultam em mismatch, conjunto incompleto em unverified e duplicata em invalid. Um digest sintaticamente válido pode ser registrado antes de fornecer os bytes. |
| N-05 | Delimitada | A suíte cobre `--include-candidate-components`, identidade separada e limite de projeção. O padrão evita promover alternativa a ativo comprovado. Um consumidor que só lê componentes pode omitir possibilidades. |
| N-06 | Parcial | Os links locais passaram. README ainda contém estados incompatíveis sobre o canal privado e a validação de documentação. O registro já ocupa 211.091 bytes. D-02 identifica a contradição sem confundir histórico com falha de código. |
| N-07 | Resolvida | A consulta autenticada do GitHub para `private-vulnerability-reporting` retornou enabled=true. Não enviei um relato de teste. Tempo de resposta e triagem humana não foram avaliados. |
| N-08 | Resolvida no gate | R-24 e o controle independente de src/node_modules devolvem 2 nos dois modos. node_modules da raiz permanece excluído por convenção. Há uma lacuna distinta em diff, D-01. |
| N-09 | Delimitada | R-21 bloqueia require relativo sem extensão. OK-24 continua parcial para import ESM e b06 mantém operação com algoritmo desconhecido. Resolução de bundlers não é presumida. |
| N-10 | Delimitada | R-27…29 reconhecem RSA-MD5, RSA-SHA1 e sha1WithRSAEncryption. As fixtures de secp256k1, DSA e padding mantêm as distinções. Não se pressupõe suporte a todos os nomes de provedores. |
| N-11 | Resolvida | M-14/15 recuperam o ping após um quadro de 20 KB. M3-03…07 encerram a sessão nos casos repetidos ou excessivos. M3-08 produziu 17 respostas. A política de recuperação é limitada, não um serviço de disponibilidade contínua. |
| N-12 | Delimitada | A suíte testa descritores de dados, chaves adicionais e acessores em opções ECDSA. B-09 confirma contexto ML-DSA em 0 e 255 bytes e rejeição em 256. A sobrecarga posicional ainda exige documentação e tipos corretos. |
| N-13 | Parcial | Identifiquei 29 arquivos JS em packages/scanner. O grafo estático de imports relativos examinados não revelou ciclos. semantic.js ainda tem 1.647 linhas. A decomposição melhorou a separação, mas a revisão local continua cara. |

### 5.4 Terceira avaliação de Claude

| ID | Classificação | Evidência na candidata e risco residual |
|---|---|---|
| R3-01 | Delimitada | Os onze controles de escape deixam de ser favoráveis no estrito. e1/e4 mantêm bloqueio confirmado e e10 conserva a diferença de modo. O marcador de escape informa onde termina a resolução. Não prova que ocorreu uma chamada. |
| R3-02 | Parcial | No próprio packages/bridge/webcrypto.js, linhas 73, 85, 103 e 114, generateKey, importKey, sign e verify têm algoritmo nulo. wc2/wc4 demonstram a diferença entre proveniência opaca e recuperada. A informação pode ser ampliada sem atribuição especulativa. |
| R3-03 | Delimitada | A cadeia revisão lida, integração e artefato pode ser reconstruída por SHA. O topo do JSON ainda remete a 7b44e31 e #1562/#1563. O bloco da quarta rodada chega às medições #1609. Este parecer vincula os dados posteriores ao SHA, sem exigir que um commit conheça o próprio CI. |
| R3-04 | Delimitada | Política opcional em p01…p10 produz, no estrito, 1, 0, 2, 1, 1, 2, 2, 1, 2, 1. Três políticas inválidas devolvem 3. A mesma p01 com política legada devolve 0. Exigir limites de parâmetros requer ativá-los. |
| R3-05 | Limite | Dois registros legítimos com revisores textualmente diferentes podem ser atuais. Mudar só o identificador após o registro o invalida. O digest detecta inconsistência, sem autenticar identidade. Cadeia de aprovação depende do operador. |
| R3-06 | Parcial | R-40, p06 e o controle de string comum mantêm o estrito inconclusivo por evidência lexical. Para p06 há SHA-256 literal residual mesmo com OAEP conhecido. A revisão de falsos positivos ainda pesa no uso cotidiano. |
| R3-07 | Melhoria | Em semantic.js, constant inicia na linha 661 e a próxima função na 799. operationArguments ocupa o trecho 829–932. Extensão e ramificações justificam extrações orientadas por testes. Não infiro erro funcional a partir de tamanho. |
| R3-08 | Resolvida | assessMigrationDecision devolve current com artifactsVerified=false. Somente a verificação separada confirmou quatro itens. Campo adicional e autorização indevida foram rejeitados e nenhum resultado autorizou execução. |
| R3-09 | Resolvida | A API retorna MxSGameJPS/cryptobridge. O endereço solicitado com capitalização CryptoBridge foi resolvido para o mesmo projeto. Registrar o nome canônico evita ambiguidade em comparações literais. |
| R3-10 | Resolvida | A opção de 1 a 50.000 operações é exercitada na suíte. Em P-08 o limite padrão corta em 10.000, o expandido obtém 48.000 sem corte. Permanecem tetos por arquivo, duração e memória. |

### 5.5 Quarta avaliação de Claude

| ID | Classificação | Evidência na candidata e risco residual |
|---|---|---|
| R4-01 | Resolvida nas rotas reportadas | a01…06, a08, b01, b02 e b04 mudaram de 0 para 2 no estrito. Também retornaram 2 no investigativo, com crypto-acquisition-unresolved, análise incompleta e zero operações inventadas. A suíte preserva precedência de MD5 confirmado. Aliases globais benignos ainda geram ruído. |
| R4-02 | Resolvida | A falha histórica de infraestrutura não foi reclassificada. A nova main #1611 passou 16/16 no SHA exato, com prévia e digests reproduzidos. A instalação externa ainda pode falhar em futuras execuções. |
| R4-03 | Resolvida nas fixtures | f02 e f05 passam de 2 a 0. Todos os sete controles fp passaram nos dois modos. A exceção aplica-se a referências nativas diretas de randomUUID/randomBytes em formas delimitadas. Não generalizar a outras transferências. |
| R4-04 | Monitorar | As seis séries de CI e duas séries locais não repetiram a magnitude de aproximadamente 25%. Todas as medianas da candidata ficaram acima de R3. A seção 7 quantifica a diferença e a incerteza. |

## 6. Resultados por área técnica

### Core, Discovery, Guardian e dependências

O núcleo separa leitura, cobertura, normalização de parâmetros e identidade de build. A análise do AST do TypeScript e os indícios léxicos alimentam decisões distintas. A configuração é de confiança. É um desenho adequado para uma ferramenta de apoio, principalmente porque as saídas mantêm causas de omissão e evidência de bloqueio coexistindo. A duplicação de predicados entre a CLI e consumidores derivados é o principal custo arquitetural observado.

Em `matriz.json`, a07, a11, a15, b03 e b06 foram 2/0. Há operações desconhecidas ou, em a11, só evidência lexical do módulo md5. No modo investigativo esse é um resultado permissivo deliberado. Recomendo usar o modo estrito em CI, revisar códigos 2 e nunca interpretar scan ou diff como decisão de política. Nos dez casos de aquisição R4 a dúvida é sobre a própria cobertura. Os dois modos agora se abstêm. O preço é mensurável em exemplos comuns. Em `adicionais.json`, `const view=window; export const title=view.document.title;` e um import dinâmico de arquivos de idioma recebem 2/2, sem operação criptográfica. O acesso simples a document.title e o import literal recebem 0/0. A documentação de [aquisição](https://github.com/MxSGameJPS/CryptoBridge/blob/7e8502ad4444b7d224086b079008f152e6aa6724/doc/security.html#crypto-acquisition) admite o custo. É oportunidade de melhorar precisão, sem remover o tratamento conservador da incerteza.

Os 13 passos específicos de referências Yarn, pnpm e Bun passaram. O npm possui evidência de manifesto e lock nas formas suportadas. A informação sobre uso e o caminho de dependência ajudam a planejar revisão. Pacote anunciado, instalado, importado e realmente usado continuam fatos diferentes. O audit da raiz cobre uma dependência de produção, TypeScript. Os SDKs e validadores usados nos ensaios têm instalações separadas.

### Bridge, Runtime, JavaScript e TypeScript

A API ESM separa provedor, propósito da suíte e autorização de uso. A negativa B-08 confirma que uma suíte KEM não serve para assinatura. B-06 impede o provedor estruturalmente incompleto, mas um provedor completo ainda é de confiança. B-07 mostra que a representação privada Node pode ser exportada. O adaptador Web Crypto permite geração privada não extraível. Não há equivalência automática entre essas garantias.

- **Wycheproof.** Ed25519 teve 210 casos, com 117 válidos, 64 inválidos e 29 aceitáveis. O Node 24 aceitou 21 dos aceitáveis e rejeitou 8. O 22 aceitou os 29. ECDSA P-256/SHA-256 teve 484 casos, 174 válidos e 310 inválidos. Nenhuma falha pelos critérios dos vetores nos dois runtimes. A divergência em aceitáveis importa em protocolos que exigem consenso byte a byte.
- **Pós-quântica.** O ACVP fixado em `975de31eb83d87039ec88934fdc47d8c312b892d` passou 25 gerações por conjunto, 150 ao todo. Para ML-DSA-44/65/87, a expansão exerceu por conjunto 15 gerações determinísticas de referência, 15 verificações nativas das assinaturas geradas e 15 vetores de verificação nas duas implementações. Para ML-KEM-512/768/1024 foram 25 encapsulamentos determinísticos de referência e 10 decapsulamentos em ambas por conjunto. Os painéis se sobrepõem. O Bridge oferece ML-DSA-65 e ML-KEM-768 nesse recorte. A comparação com @noble/post-quantum 0.7.1 reforça interoperabilidade. B-04 mostrou uma chave distinta para ciphertext alterado de tamanho válido, comportamento de rejeição implícita. Não há autenticação automática do par.
- **Navegadores.** Reexecutei Chromium 141.0.7390.37 e Firefox 142.0.1 com Playwright 1.56.1. Cada um passou os quatro controles de largura fixa, quatro amostras completas e 16 gerações por algoritmo. O Firefox no host não concluiu a inicialização. Repeti em contêiner sem rede externa, com a biblioteca de áudio ausente fornecida em modo leitura. WebKitGTK 2.54.3 foi medido com a imagem Debian e o driver da CI, com quatro controles, 28 amostras e quatro contextos de geração. O controlador dessa imagem usa Node 20.19.2. Os resultados não autorizam inferência direta sobre Safari/iOS ou PQ no navegador.
- **Tipos e instalação.** O ensaio DOM sem declarações Node e os consumidores instalados passaram com `--strict --skipLibCheck false`. A referência Node usa `@types/node@22.15.3`. A observação de Claude sobre a dependência agora está documentada em `doc/compatibility.html`. Não tratei um consumidor Node sem as respectivas declarações como uma combinação suportada. O Runtime foi instalado offline sem dependências do pacote. Acionar a raiz do toolkit importa infraestrutura muito mais pesada.

### CBOM, comparação e migração

A validação Ajv do esquema CycloneDX 1.6.2 e os controles nativos JSON/XML passaram. Em doze entradas concretas distingui AES-GCM 128/256, ML-DSA 44/87, P-256/secp256k1, RSA 1024/4096, OAEP/PKCS#1 e SHA-1 de assinatura/hash. A representação de AES e ML-DSA usa `parameterSetIdentifier`. RSA usa, entre outras, propriedades `cryptobridge:*` para módulo e padding. Preservar um bom-ref distinto é necessário mas insuficiente se o consumidor descartar essas propriedades. A família de um algoritmo tampouco identifica uma instância de chave.

**Resultado que um CI verde pode ocultar.** O passo de interoperabilidade sai com sucesso ao reproduzir uma limitação conhecida. O conversor externo XML→JSON perdeu evidência e acrescentou níveis de segurança. No sentido JSON→XML o arquivo convertido falhou na linha 34, posição 12, por uso de `xsi:nil`. A saída nativa validada continua utilizável. O round-trip pelo conversor fixado deve ser excluído do contrato de intercâmbio sem perdas. Ver `referencias.json`, passo CycloneDX CLI JSON and XML interoperability.

O fluxo de migração parte de um relatório, produz lista de trabalho e snapshot e associa registros a digests. Verifiquei recomendações, bytes reordenados, divergentes, ausentes e duplicados, referência só com zeros, decisão sem artefatos e campos incompatíveis. O registro com zeros permaneceu current, mas a verificação de bytes falhou. A decisão de adiamento sem referências resultou em unverified ao tentar verificação vazia. É necessário separar consistência estrutural, validação de conteúdo e identidade do responsável. A confirmação humana, a análise de compatibilidade e o plano de retorno continuam externos. Não houve escrita de migração.

### MCP local e isolamento

Os clientes `@modelcontextprotocol/sdk@1.25.3` e `@modelcontextprotocol/client@2.4.0` passaram nos testes de referência. O moderno foi exercitado também com a prévia instalada. Testei o transporte local, ferramentas habilitadas por configuração, IDs não cadastrados, raízes sobrepostas, validação de parâmetros e limites de volume. Em M-03 o resultado permaneceu inconclusivo com entrada ignorada. Em M-18 o diretório trocado ficou indisponível. O resultado do controle de 17 pedidos é uma observação de execução, sem promessa de capacidade ilimitada.

A política parametrizada no MCP bloqueou o caso fraco. Casos forte e dinâmico ficaram inconclusivos. `packages/agents/policy-check.js` reavalia o relatório sob a política do operador e só devolve blocked ou inconclusive, pois não revalida a fonte. É uma distinção intencional frente à CLI local. Os trabalhadores usam limites de geração antiga de 128 MiB, jovem de 16 MiB, pilha de 4 MiB e prazo de 15 s. Os quatro controles atingiram picos totais de processo entre 112,75 e 146,66 MiB. Um trabalhador restringe recursos e facilita encerramento. O isolamento contra dados hostis ainda depende do sistema operacional e de permissões mínimas.

## 7. Desempenho, memória e leveza

### R4-04 · O que a medição permite concluir

O Claude mediu a revisão `3dfc9fa` no Windows com Node 24.18.0. Os dois P-01 foram 7.749 e 6.097 ms. Contra 4.889 ms do controle `5a625cc` na mesma sessão, representam +58,50% e +24,71%. Os 4.476 ms de outra sessão não são o denominador apropriado. Uma observação individual em uma máquina é compatível com uma lentidão local real. O tamanho do efeito não se transfere automaticamente a outra revisão ou máquina.

Recalculei a mediana de cada série a partir das seis observações de `scanMs` de cada revisão, após um aquecimento por revisão, em processos novos e ordem rotativa. O denominador de cada coluna de variação é a mediana correspondente na mesma execução. Os 144 registros cronometrados das oito comparações reproduzem 2.000 arquivos lidos e interpretados, 4.000 indicadores, 2.000 operações SHA-256 e 2.000 MD5, sem saltos nem truncamento. O tempo em milissegundos exclui o carregamento inicial do processo. Memória é a mediana dos picos de RSS da candidata em MiB.

| Série | R3 ms | R4 ms | Candidata ms | R4 vs. R3 | Candidata vs. R3 | Candidata vs. R4 | MiB |
|---|---:|---:|---:|---:|---:|---:|---:|
| [#1609](https://github.com/MxSGameJPS/CryptoBridge/actions/runs/49058880293) Windows | 2.527,90 | 2.551,94 | 2.565,57 | +0,95% | +1,49% | +0,53% | 384,35 |
| #1609 Linux | 1.463,77 | 1.473,41 | 1.525,30 | +0,66% | +4,20% | +3,52% | 439,59 |
| [#1610](https://github.com/MxSGameJPS/CryptoBridge/actions/runs/49059314164) Windows | 2.461,43 | 2.506,35 | 2.524,21 | +1,83% | +2,55% | +0,71% | 383,29 |
| #1610 Linux | 1.835,17 | 1.901,03 | 1.904,08 | +3,59% | +3,76% | +0,16% | 439,23 |
| [#1611](https://github.com/MxSGameJPS/CryptoBridge/actions/runs/49060061430) Windows | 3.061,72 | 3.117,35 | 3.127,72 | +1,82% | +2,16% | +0,33% | 379,91 |
| #1611 Linux | 1.345,67 | 1.368,42 | 1.390,17 | +1,69% | +3,31% | +1,59% | 440,38 |
| Local Linux 1 | 2.263,90 | 2.204,07 | 2.405,14 | −2,64% | +6,24% | +9,12% | 422,16 |
| Local Linux 2 | 2.186,75 | 2.376,27 | 2.405,65 | +8,67% | +10,01% | +1,24% | 423,69 |

R3 é `5a625ccd1341a11fe2834c8159f975869f606c62`. R4 é `3dfc9fa032ca8dea85ba1b19a3be3ae691bcace7`. A candidata de #1609 era `1d0bff85fa7617992b08ff6b8834eecd6c8c21c6`. O diff até #1611 só altera README, três páginas HTML e o registro de disposições. #1610 e #1611 usaram o SHA solicitado. Nas duas execuções de branch, houve 15 sucessos e uma prévia pulada por condição de main. Windows usou Node 24.23.0, Linux 24.22.3. O #1608 falhou na extração antes de medir e não fornece amostra de tempo.

**Interpretação.** A comparação equivalente à pergunta histórica é R4 contra R3. No CI ela ficou entre +0,66% e +3,59%. Para a candidata final, as duas séries Windows do SHA ficaram em +2,55% e +2,16%, e Linux em +3,76% e +3,31%. Em ambas as réplicas locais o tempo da candidata ficou próximo de 2.405 ms, mas R3 e R4 variaram. A direção do custo da candidata contra R3 é consistente. Sua magnitude depende do contexto. Não reproduzi 25% nem observei evidência de ganho. Tampouco estabeleci equivalência, significância estatística ou um limite superior para produção. As séries têm poucas amostras, máquinas e versões diferentes, e o corpus é sintético. Não atribuo causalidade a um commit específico.

O registro da candidata incorpora #1609. Confirmei #1610 e #1611 nos próprios logs. Os valores brutos estão em `ci-logs.json`, `p01.json` e `p01-replica.json`. O [recálculo independente](evidencias/series.json) verifica inclusive que o trabalho realizado foi o mesmo.

### Cargas extremas e laboratório

| Prova local | Resultado | Implicação |
|---|---|---|
| P-01 original | 2.623 ms, 437 MiB | Uma amostra do harness original. A tabela acima oferece comparação mais estável. |
| P-02 e P-03 | 2.000 operações com corte no arquivo denso. Na profundidade extrema, analysis-error sem operações | Os dois resultados exigem revisão. Truncamento falso isolado não indica cobertura integral. |
| P-04 e P-05 | 1.051 vs. 610 ms, 292 vs. 225 MiB, 6.000 operações em cada | Imports cruzados aumentaram o custo neste controle. As contagens lexicais diferem. |
| P-06 e P-07 | 32 de 40 arquivos no teto agregado. No minificado, nenhum arquivo lido | P-07 não mede velocidade de análise de 100 mil declarações. O arquivo não entrou na análise. |
| P-08 original | 4.079 ms, 519 MiB, 166/800 arquivos interpretados, 10.000 operações | Termina antes de cobrir tudo. Compará-lo a 48.000 operações como se fossem iguais seria incorreto. |
| P-08 alternado, três amostras por perfil | Medianas de 4.282 e 5.175 ms, 524 e 535 MiB. Expandido lê 800/800 e resolve 48.000/48.000 | Elevar o teto custa tempo e memória e melhora o alcance neste corpus. |
| Escala histórica do Codex | Medianas de scan de 70, 174 e 1.393 ms para n de 8, 80 e 800 | Três escalas são insuficientes para provar complexidade assintótica. |

O cenário independente de recursos resolveu 6.000/6.000 tanto com constantes locais quanto com imports cruzados. Nos três controles SPKI, das 1.728 operações de cada um, foram resolvidas 1.536 com dados literais, zero com valores opacos e zero com dados malformados. Recusar atribuição sem sustentação é comportamento desejável. Em `replay/lab.txt` e `replay/benchmark.txt` passaram as quatro suítes. No benchmark com mensagens de 1.024 bytes, 5 aquecimentos e 3 rodadas de 20 iterações, as medianas em ms foram as seguintes.

| Suíte | Gerar | Assinar ou encapsular | Verificar ou decapsular | Bytes de assinatura ou ciphertext |
|---|---:|---:|---:|---:|
| Ed25519 | 0,0537 | 0,0578 | 0,1541 | 64 |
| ECDSA P-256 | 0,0386 | 0,0471 | 0,1016 | 70–72 |
| ML-DSA-65 | 0,2960 | 1,0698 | 0,3041 | 3.309 |
| ML-KEM-768 | 0,0616 | 0,0366 | 0,0517 | 1.088 |

Esses números descrevem operações diferentes. O propósito criptográfico e os requisitos do protocolo precedem a escolha por tempo.

### Custo do consumidor

O diretório node_modules da instalação integral ocupou 23.687.000 bytes, com 22.867.703 atribuídos ao TypeScript. No Runtime foram 40.425 bytes, sem dependência instalada adicional. A segunda instalação de prévia, com os digests do CI, mediu 15 processos por entrada. A mediana para a raiz completa foi 526,78 ms e incremento de RSS de 70,83 MiB. A entrada Bridge dedicada teve 11,90 ms e 5,38 MiB. A raiz Runtime teve 18,73 ms e 5,88 MiB. Os tempos absolutos são sensíveis à concorrência. A separação do Runtime traz uma vantagem clara no volume instalado. Não se deve anunciar o mesmo perfil de leveza para a análise estática integral.

## 8. Achados adicionais, severidade e reprodução

### D-01 · Média no uso automatizado de diff, baixa para uma revisão supervisionada

**Perda de aviso de exclusão não revisada.** Em [packages/reports/diff.js, linhas 73–81](https://github.com/MxSGameJPS/CryptoBridge/blob/7e8502ad4444b7d224086b079008f152e6aa6724/packages/reports/diff.js#L73-L81), a condição de aviso considera análise incompleta, fonte sem suporte e excludedScope. Em [coverage-evidence.js](https://github.com/MxSGameJPS/CryptoBridge/blob/7e8502ad4444b7d224086b079008f152e6aa6724/packages/core/coverage-evidence.js#L5-L19), uma infraestrutura aninhada aciona unreviewedExclusion, mas fica fora de excludedScope. A [CLI](https://github.com/MxSGameJPS/CryptoBridge/blob/7e8502ad4444b7d224086b079008f152e6aa6724/packages/cli/index.js#L92-L96) usa warnings para escolher o código de diff.

Reprodução com `node "$AV/adicionais.mjs"` na cópia limpa do candidato. O script cria projetos equivalentes com manifesto e uma constante exportada. A única diferença substantiva é a inclusão de um diretório com um arquivo inofensivo. O diff compara cada variante à base.

| Variante | check estrito / investigativo | diff | Observação |
|---|---|---|---|
| Base e node_modules de raiz | 0 / 0 | 0 | Controle esperado |
| src/node_modules | 2 / 2 | 0 | warnings vazio, alterações vazias, somente os dois avisos genéricos do manifesto |
| dist de raiz | 2 / 2 | 2 | Aviso de cobertura no relatório posterior |

A migração registra scope-limited na variante aninhada. O CBOM registra cobertura parcial. A comparação MCP já tinha scopeLimited=true dos dois lados pelo manifesto e não evidencia o agravamento. O esperado é tornar identificável a nova perda de escopo, como ocorre para dist. O efeito observado é um comparativo silencioso para o consumidor que só acompanha warnings ou o código. Não houve autorização de execução, declaração de segurança ou aprovação indevida em check. Por isso classifico a correção como melhoria prioritária do comparador, sem condicionar o encerramento. Até lá, consultar scopeExclusions em ambas as entradas e usar check como decisão de política.

### D-02 · Baixa, documentação de governança

A [linha 38 do README](https://github.com/MxSGameJPS/CryptoBridge/blob/7e8502ad4444b7d224086b079008f152e6aa6724/README.md#L38-L42) registra confirmação independente do canal privado. A linha 42 ainda diz que está pendente. A linha 40 deixa a correção da falha de documentação #1595 aguardando validação, embora os testes subsequentes tenham passado. Reproduzir com `sed -n '38,42p' README.md` e confrontar `github.json`, `node24.log` e a seção de readiness. O risco é levar o leitor a tomar um estado antigo por atual. É uma ocorrência concreta do resíduo N-06. Manter um resumo vigente separado da cronologia é suficiente.

### D-03 · Baixa, reprodução do pacote

A diferença de umask da seção 3 é um achado operacional de empacotamento. Para reproduzir, extrair duas árvores novas com 077 e 022, gerar ambos os pacotes e executar `conferir.py`. A igualdade dos bytes internos afasta divergência de implementação neste caso. Publicar uma receita com ambiente e permissões explícitas reduziria falsos alarmes de integridade. A constatação não justifica aceitar hashes divergentes em uma liberação.

Não identifiquei nos ensaios um defeito novo de severidade alta ou crítica. A cobertura de testes e os controles de assinatura não autorizam extrapolar essa conclusão para todos os sistemas que venham a usar a biblioteca.

## 9. Prontidão por módulo

O roadmap registra 99% para a Fase 1. Minha estimativa independente é **95% de prontidão para o escopo experimental**, com 5% residuais de maturidade. Uso julgamento técnico por área, arredondado, considerando testes em ambiente real, qualidade das saídas e consequências de falhas. Para explicitar a síntese, atribuí peso igual às doze linhas e arredondei a média ao inteiro mais próximo. A diferença para o roadmap é de −4 pontos percentuais. Reflete critérios diferentes, sem inferir regressão de implementação. As notas não são probabilidades de segurança, cobertura ou obrigação de atingir 100% antes do encerramento.

| Área | Roadmap | Externa | Diferença em p.p. | Justificativa |
|---|---:|---:|---:|---|
| Core | 96% | 96% | 0 | Identidade, leitura e normalização bem exercitadas. O sistema de arquivos não é transacional. |
| Discovery | 99% | 91% | −8 | Recuperação ampliada, limites de proveniência e ruído em padrões comuns. |
| Guardian | 98% | 95% | −3 | Precedência e abstenção nos casos críticos, regras de parâmetros opcionais. |
| CBOM e relatórios | 99% | 92% | −7 | Saídas nativas úteis. D-01, consumidores de propriedades próprias e conversão externa. |
| Bridge | 97% | 97% | 0 | Contratos de propósito, vetores e interoperabilidade. Custódia depende do provedor. |
| Runtime | 98% | 98% | 0 | Pequeno, instalável offline, sem parser. PQ depende do build de Node. |
| Migration | 98% | 96% | −2 | Artefatos verificáveis e aprovação externa obrigatória. Sem autenticação do revisor. |
| Laboratory | 93% | 93% | 0 | Medições repetíveis e saída bruta disponível. Sensibilidade a host e carga. |
| MCP local | 99% | 95% | −4 | SDKs, transporte e limites exercitados. O processo não é um isolamento de sistema operacional. |
| JavaScript e TypeScript | 98% | 97% | −1 | ESM e declarações estritas em consumidores instalados. CommonJS e bundlers dependem do ambiente. |
| Documentação | 95% | 91% | −4 | Escopo e limites bem especificados, com estados desatualizados e excesso de cronologia. |
| Remediação e aceite | 99% | 97% | −2 | As duas condições R4 foram demonstradas. Cabe ao mantenedor formalizar o encerramento. |

## 10. Confronto com os pareceres anteriores

O primeiro Claude, sobre `0c7e200`, identificou uma base de pesquisa promissora e inadequada como controle exclusivo. Essa advertência continua apropriada. O Codex original, sobre `fe7c82c`, recomendou a manutenção da fase aberta quando havia 307 testes no Node 24 e perdas concretas de informação em JOSE, wrap/unwrap e dependências. As mudanças hoje observáveis nas saídas e nas decisões justificam rever aquela conclusão. O crescimento para 779 testes é corroborativo. A evidência mais importante é a mudança observável nos mesmos casos.

O segundo Claude, em `e384cbf`, priorizou precisão, exclusões, artefatos e portabilidade. O terceiro, em `7b44e31`, exigiu tratar escapes, conciliar revisões e dispor de um canal privado. A cobertura dos escapes e a consulta ao GitHub sustentam o encerramento dessas condições no recorte avaliado. A rastreabilidade é recuperável, embora a apresentação editorial exija atenção. O quarto, em `3dfc9fa`, mostrou que reconhecer o escape de um identificador já conhecido não bastava para cobrir sua aquisição. O commit `3689d45` introduziu o tratamento e `210bc93` refinou o ruído em funções aleatórias. A comparação direta antes/depois e o CI definitivo sustentam a mudança de aprovação condicionada para aprovação técnica.

Divirjo de uma leitura excessivamente otimista da planilha de progresso. A ausência de bloqueios nas 50 linhas não significa que todas foram eliminadas. Também não considero falha da biblioteca toda diferença com o oráculo histórico. Identificar 3DES corretamente e registrar o segundo papel criptográfico em unwrap são exemplos em que a revisão técnica da evidência importa mais do que a contagem de casos aprovados.

## 11. Encerramento, possível npm e roadmap

**Para encerrar a Fase 1**, não identifiquei ação corretiva obrigatória pendente dentro do escopo declarado. O mantenedor pode registrar o aceite com o SHA, as limitações e os digests indicados. Nenhuma página pública foi atualizada, conforme o mandato exclusivo de avaliação.

**Para publicar experimentalmente**, os pacotes atuais estão explicitamente privados. Uma instalação local aceita o arquivo gerado com esse campo. A publicação normal no npm permanece impedida. Há decisões de liberação pendentes que não devem ser confundidas com a prontidão do código.

1. Definir com o mantenedor quais pacotes serão públicos, nomes disponíveis e sob controle da conta, versões, dist-tags e escopo de uso. A disponibilidade dos nomes, titularidade e credenciais do registro não foram verificadas. Não há base para afirmar que os nomes estão ocupados ou livres.
2. Obter a autorização específica exigida por `instrucao/AGENTS.md` antes de remover a trava de privacidade ou preparar uma publicação. O mandato atual exclui essa ação.
3. Quando houver autorização para preparar uma revisão publicável, repetir validação, prévia, comparação de arquivos instalados e hashes sobre essa exata revisão. A mudança de manifesto altera os bytes. Os dois SHA-256 deste parecer só identificam prévias privadas. A decisão final de publicação deve cobrir os novos artefatos, tag, CI e riscos residuais, com nova confirmação se qualquer item mudar.

**Podem permanecer no roadmap**, em ordem de utilidade prática, a propagação de exclusões em diff, a consolidação documental e a receita de permissões, a redução de ruído de strings e imports dinâmicos com controles negativos, um corpus externo rotulado, ampliação controlada de proveniência e grafos de dependências, testes de conversores CycloneDX, séries contínuas de desempenho com envelope de memória e a modularização das funções maiores. Para uso como controle de segurança de produção, recomendo avaliação humana especializada, revisão da cadeia de fornecimento e testes do protocolo consumidor antes de depender do resultado.

## 12. Parecer conclusivo

**A — Aprovado tecnicamente para encerramento da Fase 1.** O escopo JavaScript de pesquisa alcançou o patamar necessário para testes externos supervisionados. Há evidência reproduzível de que os principais resultados indevidamente favoráveis relatados na quarta rodada foram tratados e de que a revisão avaliada passa pela cadeia de validação e empacotamento privado. A precisão continua limitada e há um custo de varredura mensurável. A decisão é restrita ao SHA indicado.

A liberação pública depende das etapas específicas da seção 11. Não foi realizada publicação no npm, modificação no repositório, integração em main ou implementação da Fase 2.

