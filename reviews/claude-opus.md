# Avaliação técnica independente — CryptoBridge

| Item | Valor |
|---|---|
| Avaliador | Modelo de IA **Claude Opus 5.5** (`claude-opus-5-5`, Anthropic), executado via Claude Code. Não é auditoria humana, certificação nem parecer de conformidade. |
| Repositório | `https://github.com/MxSGameJPS/teste.git` (projeto `cryptobridge-research` 0.1.0) |
| Commit avaliado | `0c7e200d078e40b771cfe391a1d1371a4993b523` (branch padrão, 2026-12-06 22:06 -0300) |
| Data da avaliação | 2026-12-06 |
| Ambiente local | Windows 11 Pro 10.0.26300 x64, AMD Ryzen 5 5600G, Node.js v24.18.0, npm 11.17.0, OpenSSL 3.5.7 |
| Alterações no código avaliado | Nenhuma. Só foram adicionados este relatório e três scripts de evidência em `reviews/claude-opus-evidence/` (fora do glob padrão de `node --test`; `npm test` continua idêntico). |

> **Aviso de escopo.** Testes aprovados, vetores conhecidos (KAT) aprovados e ausência de achados não provam segurança. Esta avaliação documenta o comportamento observado em casos específicos, escolhidos de propósito para serem adversariais. Não é uma estimativa estatística de precisão ou revocação em código real.

---

## 1. Sumário executivo

O CryptoBridge é um *research preview* com documentação honesta. Ela declara repetidamente que o projeto é experimental, não auditado, que relatórios vazios não provam segurança e que a política só bloqueia evidências de chamadas estáticas reconhecidas. A engenharia do núcleo é cuidadosa: leitura de arquivos com limites, symlinks ignorados, guardas contra `__proto__`, política validada e congelada, allowlist explícita no Bridge, CI com actions fixadas por SHA e vetores NIST verificados por digest.

O ponto mais forte observado é a **solidez do resolvedor semântico**. Em 28 casos desenhados para induzir resolução incorreta (mutação por alias, closures, laços, `try`, setters exportados, getters, `Object.assign`, mutação entre módulos), **nenhuma resolução errada foi produzida**. Quando não tem certeza, o motor devolve `algorithm: null` ou um conjunto `possibleAlgorithms`.

O ponto mais fraco é a **revocação do Discovery**. Nos 27 casos adversariais de forma de chamada com família esperada, **nenhum** foi resolvido para a família correta. Em 10 casos a operação apareceu sem algoritmo, em 14 só houve indício léxico e em 3 o uso passou **em silêncio total** (3DES, AES-ECB e RC4 via `createCipheriv`). Padrões idiomáticos, como `require('crypto').createHash('md5')` inline, não geram operação. A própria CBOM do repositório lista **apenas SHA-256**, embora o projeto use Ed25519, ECDSA P-256, ML-DSA-65 e ML-KEM-768 via `crypto.sign`, `crypto.encapsulate` etc.

O gate `check` é **fail-open** para algoritmos desconhecidos, para evidência apenas léxica e para todos os padrões não suportados (exit 0). O código de saída 2 é sobrecarregado e tem precedência sobre um bloqueio definitivo, inclusive quando o projeto simplesmente não tem `package.json` na raiz.

**Conclusão:** adequado como protótipo de pesquisa e base de discussão. **Não é adequado como controle de segurança, gate de CI confiável ou fonte de inventário criptográfico (CBOM) completo** no estado atual, coerente com o que o próprio projeto afirma.

### Achados por severidade

| ID | Sev. | Área | Título |
|---|---|---|---|
| CB-01 | Alta | Discovery | Padrões idiomáticos de `node:crypto` e Web Crypto não geram operação (inline `require`, alias, element access, `import()`, `webcrypto`/`subtle`, `window.crypto`) |
| CB-02 | Alta | Discovery | Superfície de API e tabela de algoritmos estreitas: cifras simétricas, KDFs, `sign`/`verify` one-shot, DSA/DH, P-384/P-521 ausentes; 3DES/RC4/ECB passam em silêncio |
| CB-03 | Alta | Discovery/JWT | `alg: none`, HS*, ES384/ES512 não resolvidos; `jose` e outras bibliotecas não suportadas |
| CB-04 | Média-Alta | Política/CLI | `check` é fail-open para desconhecidos, evidência léxica e padrões não suportados |
| CB-05 | Média | CLI | Exit 2 sobrecarregado e com precedência sobre exit 1; ausência de `package.json` ou um arquivo inválido mascaram bloqueio |
| CB-06 | Média | Cobertura | Exclusões silenciosas: `dist/`, `coverage/` e `.next/` em qualquer profundidade; `.mts`, `.cts`, `.vue` etc. nem contados |
| CB-07 | Média | Léxico | Falsos positivos estruturais (comentários, strings de UI, `.d.ts`, testes) e falsos negativos (uma ocorrência por regra por linha; famílias ausentes) |
| CB-08 | Média | Recursos | Acúmulo ilimitado de achados léxicos (~1 GiB RSS com 8 MiB de entrada) e cache de resolvedor com thrash (~49 s em 28 MiB) |
| CB-09 | Média | Bridge | ECDSA aceita assinatura maleável (high-S); só DER; provider customizado sem validação; chaves exportáveis e sem zeroização |
| CB-10 | Baixa-Média | Política | Conjunto fechado de famílias (não é possível bloquear DES/RC4); política base sem gradação de risco |
| CB-11 | Baixa | CBOM | RSA e P-256 sem `primitive`; sem `metadata`, `serialNumber` nem ocorrências; evidência léxica excluída |
| CB-12 | Baixa | Inventário | Allowlist de 11 pacotes; só npm lockfile v2/v3; só `package.json` da raiz |
| CB-13 | Baixa | Plataforma | `O_NOFOLLOW` indisponível no Windows (janela TOCTOU); mensagens de erro ecoam caminhos absolutos |
| CB-14 | Baixa | Testes | Lacunas: caminhos de limite e truncamento sem teste; ausência de Wycheproof/fuzzing; amostras KAT pequenas |
| CB-15 | Info | Cadeia de suprimentos | Schemas CycloneDX baixados sem verificação de digest; `ajv-cli` via `npm exec` sem lock transitivo |
| CB-16 | Info | Governança | Sem arquivo `LICENSE` (`UNLICENSED`); impede adoção e contribuição externas |

---

## 2. Metodologia

1. Clone do commit acima; `npm ci --ignore-scripts`; `npm audit`.
2. Execução da suíte existente (`npm test`) e da cobertura (`node --test --experimental-test-coverage`).
3. Leitura integral do código de produção (`packages/**`, `index.js`, `scripts/**`, `.github/workflows/ci.yml`) e da documentação relevante (`README.md`, `doc/security.html`, `doc/architecture.html`, `doc/getting-started.html`).
4. Execução local dos harnesses de CI que não dependem de Docker: NIST ACVP keyGen/operations e interoperabilidade com `@noble/post-quantum@0.7.1`.
5. Execução da CLI (`lab`, `benchmark`, `scan`, `cbom`) inclusive sobre o próprio repositório.
6. Desenvolvimento de **102 probes adversariais** (71 + 23 + 8) em três scripts reproduzíveis:
   - [`reviews/claude-opus-evidence/discovery-probes.mjs`](claude-opus-evidence/discovery-probes.mjs): 71 casos de falso negativo, falso positivo e solidez do Discovery;
   - [`reviews/claude-opus-evidence/cli-bridge-probes.mjs`](claude-opus-evidence/cli-bridge-probes.mjs): 14 casos do gate `check` e 9 do Bridge;
   - [`reviews/claude-opus-evidence/perf-probes.mjs`](claude-opus-evidence/perf-probes.mjs): 7 cenários de recursos, mais 1 cenário `--heavy`.

Os scripts importam apenas a API pública ou executam a CLI, gravam fixtures sintéticas em diretório temporário e as removem ao final.

**Não executado / limitações desta avaliação:** Node.js 22 (só 24.18 disponível); Linux/macOS; jobs `cbom-schema` (validação ajv e Docker `cyclonedx-cli`) e `package-preview`; estado real do GitHub Actions para este commit, que não foi consultado; nenhuma análise de canal lateral ou temporização constante; nenhuma revisão do OpenSSL ou do Noble em si; corpus de código real de terceiros para estimar precisão e revocação; teste de esgotamento do limite de 50.000 entradas.

---

## 3. Testes existentes

```
npm ci --ignore-scripts   -> added 1 package; npm audit: found 0 vulnerabilities
npm test                  -> tests 101, pass 101, fail 0, skipped 0, todo 0 (duration_ms 3041.8)
```

Cobertura (`node --test --experimental-test-coverage`): **95,59% linhas, 87,92% ramos, 95,36% funções**.

| Arquivo | Linhas | Ramos | Não cobertas (relevantes) |
|---|---|---|---|
| `packages/scanner/index.js` | 81,55 | 67,74 | 29-32 (profundidade), 38-40 (erro de `readdir`), 46-49 (limite de entradas), 52 (symlink), 61-65 (orçamento de 32 MiB) |
| `packages/cli/index.js` | 86,73 | 47,83 | 38-48 (`lab` e `benchmark`: códigos de saída) |
| `packages/inventory/index.js` | 84,93 | 65,00 | ramos de aviso de lockfile e grafo |
| `packages/scanner/semantic.js` | 99,63 | 92,68 | 691-693 |

Interpretação: a cobertura de linha é alta, mas **todos os caminhos defensivos de limite do scanner (truncamento, profundidade, symlink, orçamento) estão sem teste**, justamente os que sustentam as afirmações de robustez do `doc/security.html`. A suíte é majoritariamente positiva ou de regressão para as formas suportadas. Não há fuzzing, testes por propriedade nem corpus de falsos negativos. Os testes ficam divididos entre `test/` e `tests/` sem critério aparente.

### Harnesses pós-quânticos (executados localmente)

| Harness | Resultado |
|---|---|
| `scripts/acvp-keygen.js` (NIST ACVP rev. `975de31e…`, digests conferidos) | exit 0; ML-DSA-44/65/87 e ML-KEM-512/768/1024: **25/25 casos cada**, chave pública nativa e Noble, chave privada expandida (Noble), round-trip de seed (nativo) |
| `scripts/acvp-operations.js` | exit 0; ML-DSA-65 sigVer externo puro: 15 casos (3 aceitos, 12 rejeitados) em ambos os backends; ML-KEM-768: 25 encapsulações determinísticas (Noble), 10 decapsulações (nativo e Noble) |
| `scripts/pq-interoperability.js` | exit 0; ML-DSA-65 nos dois sentidos, contextos 0/1/255 e 6 casos negativos de contexto; ML-KEM-768 nos dois sentidos, 3 casos de rejeição implícita |

Esses resultados mostram concordância entre o OpenSSL 3.5.7 do Node e o Noble 0.7.1 nas amostras. **Não constituem validação ACVP/CAVP**: as amostras são pequenas (25 casos por conjunto de parâmetros), não há KAT de geração de assinatura ML-DSA, as operações só cobrem ML-DSA-65 e ML-KEM-768, e os dois backends não são independentes do ponto de vista de especificação.

### Laboratório e benchmark (descritivo, máquina única)

`lab 5` → exit 0, as 4 suítes `passed`. `benchmark 50 10 3 1024` → exit 0. Medianas (ms): Ed25519 sign 0,041 / verify 0,097; ECDSA P-256 sign 0,056 / verify 0,069; ML-DSA-65 sign 0,671 (p95 2,086) / verify 0,158, assinatura de 3309 B; ML-KEM-768 encaps 0,030 / decaps 0,036, ciphertext de 1088 B. Números de um único processo, sem controle de GC ou CPU, como o próprio relatório declara.

---

## 4. Achados detalhados

Formato: **Evidência** (ID da probe e saída observada) → **Impacto** → **Recomendação**. Os IDs de probe se referem às tabelas da seção 6.

### CB-01 (Alta) — Formas idiomáticas de chamada não geram operação

`callee()` (`packages/scanner/semantic.js:72-82`) só reconhece:

- `X.m(...)` com `X` um identificador ligado diretamente a import/require;
- um identificador importado;
- `crypto.subtle.m` ou `globalThis.crypto.subtle.m`.

`importBinding()` só aceita `const x = require('crypto')` ou desestruturação direta.

**Evidência:** FN-01 `require('crypto').createHash('md5')`, FN-02 alias `const c = crypto`, FN-03 `crypto['createHash']`, FN-04 `const { createHash } = crypto` (de default import), FN-05 `await import('node:crypto')`, FN-16 `webcrypto.subtle`, FN-17 `subtle` importado de `node:crypto`, FN-18 `window.crypto.subtle`, FN-19 `const s = crypto.subtle`. Em todos: **0 operações**, só indício léxico. Gate: G-03 (`require` inline com MD5 bloqueado) → **exit 0**.

**Impacto:** operações ausentes de `operations`, da CBOM, do worklist de migração e do `check`. O `require` inline é um dos padrões CommonJS mais comuns em código real.

**Recomendação:** tratar `CallExpression` de `require`/`import()` como receptor válido; propagar aliases `const` de namespace (o motor já tem infraestrutura de alias de registro); reconhecer `webcrypto`, `subtle`, `self`, `window` e element access com literal; adicionar teste de regressão para cada forma.

### CB-02 (Alta) — Superfície de API e tabela de algoritmos estreitas; falsos negativos silenciosos

`argumentsFor()` (`semantic.js:644-653`) só cobre `createHash`, `createHmac`, `createECDH`, `generateKeyPair[Sync]`, `createSign` e `createVerify`. Ficam de fora `createCipheriv`/`createDecipheriv`, `pbkdf2[Sync]`, `scrypt`, `hkdf`, `sign`/`verify` one-shot, `publicEncrypt`/`privateDecrypt`, `createDiffieHellman[Group]`, `diffieHellman`, `encapsulate`/`decapsulate`. A tabela `algorithms` (`semantic.js:5-16`) e as regras léxicas (`rules.js`) não têm DES/3DES, RC4, Blowfish, AES-ECB, nomes OpenSSL de cifra (`aes-256-gcm`), P-384/P-521/`secp384r1`, ES384/ES512, HS256/384/512, DSA, DH, `RSA-SHA1` nem ChaCha20.

**Evidência:**

- FN-06/07/08 (`createCipheriv` com `des-ede3-cbc`, `aes-128-ecb`, `rc4`) → **nenhuma operação e nenhum achado léxico** (silêncio total);
- FN-09 (`pbkdf2Sync(..., 'md5')`) e FN-10 (`sign('sha1', ...)`) → só léxico;
- FN-12/13/14 (`dsa`, `ec`+`secp384r1`, `createSign('RSA-SHA1')`) → operação com `algorithm: null`;
- FN-36/37: nenhuma regra léxica para DES/RC4/BF ou P-384/ES384/P-521;
- Autoavaliação: `scan .` sobre o próprio repositório gera 5 operações (4× SHA-256 e 1 `generateKeyPairSync` não resolvida). `cbom` contém **um único componente, SHA-256**. As chamadas `crypto.sign`, `crypto.verify`, `crypto.encapsulate` e `crypto.decapsulate` em `packages/providers/node.js` são invisíveis.

**Impacto:** para um projeto de "agilidade criptográfica", ignorar cifras simétricas legadas e KDFs é a lacuna de maior risco prático. Usos de 3DES/RC4/ECB não aparecem em nenhuma camada, e a CBOM declara `no reported read or parse errors`, o que pode ser lido como completude.

**Recomendação:** ampliar `argumentsFor` e a tabela, incluindo o parsing dos nomes de cifra OpenSSL (`<alg>-<bits>-<mode>`) com o modo como atributo; adicionar regras léxicas correspondentes; publicar uma matriz "API × suportado" em `doc/`.

### CB-03 (Alta) — JWT: `none`, HMAC e curvas maiores não resolvidos; só `jsonwebtoken`

**Evidência:**

- FN-23 `jwt.sign(p, '', { algorithm: 'none' })` e FN-24 `jwt.verify(t, k, { algorithms: ['none', 'HS256'] })` → `algorithm: null`, `status: unknown`, nenhum sinal específico;
- FN-25 HS256 e FN-26 ES384 → `null`;
- `jwt.sign` sem opção (padrão HS256) também fica `null`;
- FN-27 `jose` (`setProtectedHeader({ alg: 'RS256' })`) → só léxico.

**Impacto:** aceitar `alg: none` em verificação é uma vulnerabilidade clássica e grave. A ferramenta a classifica igual a qualquer algoritmo desconhecido, e o `check` sai com 0 (ver CB-04).

**Recomendação:** mapear `none` para uma família explícita com status padrão `blocked` ou `review`; mapear HS* para HMAC e ES384/ES512 para P-384/P-521; registrar o padrão implícito de `jsonwebtoken`; suportar `jose` (`alg` em headers e `importJWK`).

### CB-04 (Média-Alta) — `check` é fail-open

`blockedOperations()` (`packages/policy/custom.js:29-31`) só considera `confidence === 'static-call' && status === 'blocked'`. Operações com `algorithm: null` sem `possibleAlgorithms`, evidências léxicas e padrões não suportados não afetam o código de saída.

**Evidência (com `package.json` presente):** G-03 `require` inline MD5 → exit 0; G-04 `CryptoJS.MD5` → exit 0; G-05 `createHash(process.env.H)` → exit 0; G-07 MD5 em `src/dist/` → exit 0; G-08 MD5 em `.mts` → exit 0; G-09 `pbkdf2Sync(..., 'md5')` → exit 0.

**Mitigação existente:** comportamento documentado ("Policy checks only block recognized static call evidence… Unknown algorithms… can escape detection"; "Zero is not proof of safety").

**Impacto:** quem usar `check` como gate de CI terá falsa sensação de proteção. Um desenvolvedor pode contornar o gate trocando `createHash('md5')` por `require('crypto').createHash('md5')`.

**Recomendação:** modo `--strict` ou `--fail-on unknown,lexical`; contar e expor no relatório `unresolvedOperations`, `lexicalOnlyFamilies` e extensões ignoradas; permitir que a política defina o status de `unknown`.

### CB-05 (Média) — Código de saída 2 sobrecarregado e com precedência sobre bloqueio

`packages/cli/index.js:84-90`: qualquer `skipped`, `semanticSkipped`, `truncated` ou `inventory.warnings` produz exit 2 **antes** de avaliar bloqueios. O mesmo código 2 também indica erro de uso, diretório inexistente, política inválida, `possibleBlocked`, erro no `cbom` ou no `diff` etc.

**Evidência:**

- G-00: `createHash('md5')` bloqueado, **sem `package.json` na raiz** → `exit 2; blocked=1` (aviso "No root package.json");
- G-01: mesmo caso com `package.json` → exit 1;
- G-02: com `package.json` mais um `broken.js` inválido → `exit 2; blocked=1`;
- G-10, G-11, G-12: erro de uso, diretório inexistente e política inválida, todos exit 2.

**Mitigação existente:** a precedência é documentada (`doc/getting-started.html`: "exit code 2 takes precedence for incomplete analysis or invalid input") e testada (`tests/cli.test.js:32-35`).

**Impacto:** pipelines que tratam 2 como "aviso" (padrão comum para "cobertura incompleta") deixam passar bloqueios definitivos. Um único arquivo `.js` propositalmente inválido no repositório, ou a falta de manifesto (monorepos, subpastas, projetos sem npm), rebaixa 1 para 2. Ausência de `package.json` não é perda de cobertura de código-fonte, mas hoje é tratada como tal.

**Recomendação:** códigos distintos (por exemplo: 1 = bloqueado, 2 = possível bloqueio ou cobertura incompleta, 3 = erro de uso ou execução); bloqueio definitivo com precedência sobre incompletude; tratar a ausência de manifesto como informativa.

### CB-06 (Média) — Exclusões e extensões ignoradas sem rastreio por caminho

`packages/scanner/index.js:7-8`: `excluded` (`node_modules`, `.git`, `.next`, `dist`, `coverage`) é aplicado pelo **nome do diretório em qualquer profundidade**. `sourceExtension` omite `.mts`, `.cts`, `.vue`, `.svelte`, `.astro`, `.html` (scripts inline) e `.json`/`.yaml` (configuração de algoritmos).

**Evidência:**

- FN-32/33: `src/dist/a.mjs` e `lib/coverage/a.mjs` → `filesRead 0`, só `excludedDirectories: 1` (contador, sem caminho);
- FN-30/31/34: `.mts`, `.cts`, `.vue` → `filesRead 0` e **nenhum contador**, `skipped` vazio;
- G-07/G-08 → exit 0; a CBOM reporta `cryptobridge:coverage = no reported read or parse errors`.

**Impacto:** o código-fonte pode ficar fora do escopo sem qualquer sinal no relatório, por acidente ou de propósito.

**Recomendação:** excluir apenas na raiz ou por configuração explícita; listar os caminhos excluídos; contar arquivos por extensão não suportada; incluir `.mts` e `.cts`, que o TypeScript já analisa.

### CB-07 (Média) — Precisão e revocação da camada léxica

`rules.js` usa regex por linha, `exec` não-global (**uma ocorrência por regra por linha**), sem contexto sintático.

**Evidência:**

- FP-01/02/04/05: comentário "RSA", texto de UI "RSA public key", tipos em `.d.ts` e fixtures de teste geram achados;
- FN-35: `// MD5 then MD5 again and SHA1` gera 2 achados, não 3;
- FN-38: `md5sum`/`sha1sum` não detectados;
- OK-20: string com escapes Unicode (`'\u006d\u0064\u0035'`) escapa do léxico (o semântico detecta);
- Auto-scan: **358 achados léxicos** (MD5: 118, ML-DSA: 50, ML-KEM: 49, Ed25519: 48, P-256: 31, SHA-1: 30, RSA: 21, X25519: 6, SLH-DSA: 5) contra 5 operações estáticas. O código de produção não usa MD5 nem SHA-1; os achados vêm de testes, fixtures e documentação em strings.

**Impacto:** relação sinal/ruído baixa em repositórios reais. O worklist marca como `lexicalOnly` famílias que só aparecem em testes.

**Recomendação:** classificar a origem do achado (comentário, string, identificador, arquivo de teste, `.d.ts`) usando o AST já disponível; contar todas as ocorrências; permitir `--exclude` e `--include-tests`.

### CB-08 (Média) — Consumo de recursos

**Evidência (`perf-probes.mjs`, Node 24.18 win32/x64):**

| Cenário | Tempo | RSS pico | Observação |
|---|---|---|---|
| P-01 2000 arquivos pequenos | 2,9 s | 402 MiB | ok |
| P-02 1 arquivo ~1 MiB, ~30k chamadas | 0,36 s | 225 MiB | `node-limit`: 11.110 operações parciais, sinalizado em `semanticSkipped` |
| P-03 1 arquivo com 450k parênteses aninhados | 9 ms | 98 MiB | estouro de pilha capturado → `analysis-error` (bom) |
| P-04 200 arquivos × 30 imports cruzados | 4,2 s | 393 MiB | **9,6×** o baseline P-05 (0,43 s / 199 MiB) |
| P-06 40 × ~1 MiB | 0,32 s | 159 MiB | orçamento de 32 MiB → `truncated: true` (bom) |
| P-07 linha minificada de 1,38 MB | 2 ms | 97 MiB | acima do limite de 1 MiB → arquivo pulado (listado em `skipped`); a chamada MD5 nele é perdida |
| P-08 (`--heavy`) 800 arquivos × 60 imports, ~28 MiB | **49,2 s** | 549 MiB | dentro de todos os limites |

Inundação léxica (comando na seção 7): 8 arquivos de 1 MiB com linhas `MD5 RSA SHA1 Ed25519 …` → **1.348.128 achados, 12,5 s, ~1017 MiB de RSS**. A CLI gera **219.845.118 bytes** de JSON em 13 s. Por extrapolação linear (não medida), os 32 MiB permitidos levariam a ~5,4 M achados e ~4 GiB, perto do limite padrão de heap do V8.

**Causas:** `findings` sem limite (`scanner/index.js:66-78`); `createSourceResolver` com cache FIFO de 16 contextos (`semantic.js:757-768`), e cada falha de cache recria um `ts.Program` completo.

**Mitigação existente:** `doc/security.html` reconhece que "accumulated findings… can still pose risks" e recomenda ambiente isolado.

**Recomendação:** limite de achados por arquivo e total, com `truncated`; cache dimensionado pelo número de arquivos ou memoização das exportações `const` por arquivo em vez do `Program`; limite de tempo global; testes de regressão de desempenho.

### CB-09 (Média) — Bridge: maleabilidade ECDSA, codificação única, provider confiável implícito, ciclo de vida de chaves

**Evidência (`cli-bridge-probes.mjs`):**

- B-01: dada uma assinatura válida `(r, s)` em P-256, `(r, n−s)` reencodada em DER também é aceita (`malleated=true`, bytes distintos). O OpenSSL não força low-S;
- B-02: assinatura IEEE-P1363 (formato JOSE/Web Crypto) → `false` (só DER), contrato não declarado na API;
- B-06: `createBridge({ provider })` aceita qualquer objeto; um provider cujo `verify` sempre retorna `true` passa sem verificação de tipo, frozen ou suites. Isso está documentado ("Custom providers must be trusted code");
- B-07: a chave privada gerada é exportável (PKCS#8 de 48 bytes); não há modo não-extraível nem zeroização de `KeyObject`;
- B-04: ML-KEM-768 com ciphertext adulterado retorna uma chave de 32 bytes diferente, sem erro. É o comportamento correto da FIPS 203 (rejeição implícita) e serve de lembrete de que o Bridge não autentica.

**Corretos:** B-03 (Ed25519 rejeita truncada, vazia, bit invertido e S não-canônico `S+L`, sem lançar exceção), B-05 (tamanho errado lança), B-08 (suite KEM rejeitada para `sign`), B-09 (contexto ML-DSA de 0/255 bytes ok, 256 → `RangeError`; assinatura vinculada ao contexto).

**Agilidade criptográfica:** o Bridge é uma allowlist fina com 4 suites fixas. Não há identificadores de algoritmo versionados nos artefatos, negociação, formato de chave serializado, modo híbrido (por exemplo, X25519+ML-KEM-768 ou Ed25519+ML-DSA), rotação nem *fallback* controlado. Esses itens constam como roadmap, mas são o núcleo de "agilidade" e ainda não existem.

**Recomendação:** documentar a maleabilidade ou oferecer verificação low-S estrita; aceitar `dsaEncoding` explícito; validar o provider (forma, `Object.isFrozen`, suites coerentes); expor metadados de algoritmo junto às saídas; projetar o modo híbrido antes de ampliar suites.

### CB-10 (Baixa-Média) — Modelo de política

`loadPolicy` rejeita famílias fora de `policy.statuses` (G-12: bloquear `DES` → "Unknown algorithm family"). A política base classifica MD5 e SHA-1 como `review`, o mesmo status de Ed25519 e P-256. Não existe `blocked` padrão nem severidade. G-13: uma política que rebaixa MD5 para `verify-context` é aceita (exit 0). Isso é coerente com "policy is trusted configuration", e o `policySha256` é registrado.

**Recomendação:** permitir famílias declaradas pelo usuário (com validação de nome); níveis de risco separados de "ação"; política base com `blocked` para MD5/SHA-1 em contextos de assinatura (separando hash não-criptográfico) e para `none` em JWT.

### CB-11 (Baixa) — CBOM incompleta frente ao CycloneDX 1.6

`packages/reports/cbom.js`: o mapa `primitives` não tem RSA nem P-256, que saem sem `algorithmProperties`. Faltam `serialNumber`, `metadata` (`timestamp`, `tools`, `component`) e `evidence.occurrences`. Parâmetros (tamanho de chave, curva, modo) não aparecem. Evidências léxicas e operações não resolvidas entram apenas como contagem. `bom-ref` é `sha256(nome)`, o que gera colisão semântica entre usos distintos da mesma família. A validação de schema ocorre no CI, mas não foi executada nesta avaliação.

**Recomendação:** incluir `metadata.tools` com versão do scanner e política, ocorrências opcionais (com opção de omitir caminhos), `primitive`/`parameterSetIdentifier`/`curve` quando conhecidos e os componentes não resolvidos com status explícito.

### CB-12 (Baixa) — Inventário de dependências

`packages/inventory/index.js:5-9`: 11 pacotes reconhecidos. Ficam de fora, entre outros, `tweetnacl`, `node-rsa`, `openpgp`, `bcryptjs`, `jwt-simple`, `sjcl`, `ssh2`, `node-jose`, `scrypt-js`, `js-sha256`, `md5`, `sha1`, `@peculiar/webcrypto` e `asn1.js`. Só npm lockfile v2/v3 (sem yarn, pnpm ou bun) e só o `package.json` da raiz (workspaces não são percorridos). O grafo é limitado e declara isso (`scope`).

### CB-13 (Baixa) — Detalhes de plataforma

- `readSource` (`packages/core/read-source.js:11`) usa `constants.O_NOFOLLOW ?? 0`. No Windows a flag é `undefined`, então a proteção depende só do `lstat` prévio (TOCTOU). Há mitigação parcial no `handle.stat().isFile()`. O risco é reconhecido genericamente na documentação ("concurrent filesystem changes").
- G-11: a mensagem de erro inclui o caminho absoluto completo (`ENOENT … lstat 'C:\Users\…'`), o que pode vazar estrutura de diretórios em logs de CI públicos.

### CB-14 (Baixa) — Lacunas de teste

- Caminhos de limite do scanner sem teste (seção 3);
- Sem Wycheproof para ECDSA/Ed25519; sem KAT de ML-DSA sigGen; sem ML-DSA-44/87 nem ML-KEM-512/1024 nas operações;
- Sem fuzzing do parser semântico, sem corpus de falsos negativos e sem teste de sinal/ruído;
- O caso `possibleBlocked` com bloqueio definitivo simultâneo não aparece testado na CLI;
- As probes desta avaliação (CB-01 a CB-07) não têm equivalente na suíte.

### CB-15 (Info) — Cadeia de suprimentos do CI

**Pontos positivos:** actions fixadas por SHA, `persist-credentials: false`, `permissions: contents: read`, imagem Docker fixada por digest e executada com `--network none --cap-drop ALL`, vetores ACVP com SHA-256 verificado, `--ignore-scripts` em todas as instalações, `npm audit` sem vulnerabilidades, uma única dependência de produção (`typescript@5.8.3`, ~23 MB instalada, separada no pacote runtime).

**Ressalvas:** schemas CycloneDX (`bom-1.6.schema.json` e outros) baixados de `raw.githubusercontent.com` por tag, sem verificação de digest; `ajv-cli@5.0.0` via `npm exec --yes` com dependências transitivas não travadas.

### CB-16 (Info) — Licenciamento

Não há arquivo `LICENSE`; `package.json` declara `UNLICENSED`, e o README diz que Apache-2.0 é apenas "proposta". Na prática, terceiros não têm direito de uso, o que contradiz o convite à colaboração e impede adoção.

---

## 5. Pontos fortes verificados

- **Solidez semântica:** 0 resoluções incorretas em 28 probes de solidez (OK-01 a OK-28). O motor recusa resolver sob mutação por alias, closure, laço, `try`, setter exportado, getter, `Object.assign` e mutação entre módulos, e usa `possibleAlgorithms` para joins `if/else` (OK-27).
- **Atribuição precisa:** distingue `require` sombreado (OK-09) e resolve corretamente escrita por alias `const` (OK-21) e ordem de escrita/leitura (OK-22).
- **Leitura defensiva:** limites de tamanho por arquivo e total, profundidade e entradas, symlinks ignorados, arquivo regular verificado antes e depois de abrir, `O_NONBLOCK` contra FIFO, estouro de pilha do parser capturado.
- **Política:** validação estrita de chaves, versão e status; resultado congelado; digest registrado; recusa de famílias desconhecidas.
- **Bridge:** allowlist obrigatória, separação de propósito (assinatura e KEM), verificação de tipo, curva e tipo de `KeyObject`, limite de contexto ML-DSA, Ed25519 estrito.
- **Laboratório e benchmark:** limites de parâmetros, `timingSafeEqual`, zeragem de segredos compartilhados, metadados de ambiente e limitações declaradas.
- **Documentação:** limitações declaradas com honestidade, sem alegações de auditoria ou certificação.

---

## 6. Evidências reproduzíveis

### 6.1 Discovery (`node reviews/claude-opus-evidence/discovery-probes.mjs`)

Saída observada (verificação: `FAIL(FN; silent)` = nenhum sinal; `FAIL(FN; lexical-only)` = só léxico; `PARTIAL(op-unresolved)` = operação com algoritmo `null`):

| ID | Caso | Veredito | Operações | Léxico |
|---|---|---|---|---|
| FN-01 | `require('crypto').createHash` inline | FAIL(FN; lexical-only) | - | MD5 |
| FN-02 | alias de namespace | FAIL(FN; lexical-only) | - | MD5 |
| FN-03 | `crypto['createHash']` | FAIL(FN; lexical-only) | - | MD5 |
| FN-04 | desestruturação de default import | FAIL(FN; lexical-only) | - | MD5 |
| FN-05 | `import()` dinâmico | FAIL(FN; lexical-only) | - | MD5 |
| FN-06 | `createCipheriv('des-ede3-cbc')` | **FAIL(FN; silent)** | - | - |
| FN-07 | `createCipheriv('aes-128-ecb')` | **FAIL(FN; silent)** | - | - |
| FN-08 | `createCipheriv('rc4')` | **FAIL(FN; silent)** | - | - |
| FN-09 | `pbkdf2Sync(..., 'md5')` | FAIL(FN; lexical-only) | - | MD5 |
| FN-10 | `sign('sha1', ...)` | FAIL(FN; lexical-only) | - | SHA-1 |
| FN-11 | `publicEncrypt` | PASS(no-op)¹ | - | - |
| FN-12 | `generateKeyPairSync('dsa')` | PARTIAL | generateKeyPairSync:null | - |
| FN-13 | `ec` + `secp384r1` | PARTIAL | generateKeyPairSync:null | - |
| FN-14 | `createSign('RSA-SHA1')` | PARTIAL | createSign:null | RSA,SHA-1 |
| FN-15 | `createDiffieHellman(512)` | PASS(no-op)¹ | - | - |
| FN-16 | `webcrypto.subtle.digest` | FAIL(FN; lexical-only) | - | SHA-1 |
| FN-17 | `subtle` de `node:crypto` | FAIL(FN; lexical-only) | - | SHA-1 |
| FN-18 | `window.crypto.subtle` | FAIL(FN; lexical-only) | - | SHA-1 |
| FN-19 | `const s = crypto.subtle` | FAIL(FN; lexical-only) | - | SHA-1 |
| FN-20 | `var alg = 'md5'` | PARTIAL | createHash:null | MD5 |
| FN-21 | helper com `function` | PARTIAL | createHash:null | MD5 |
| FN-22 | `['m','d5'].join('')` | PARTIAL | createHash:null | - |
| FN-23 | JWT `algorithm: 'none'` | PARTIAL | sign:null | - |
| FN-24 | JWT `algorithms: ['none','HS256']` | PARTIAL | verify:null ×2 | - |
| FN-25 | JWT HS256 | PARTIAL | sign:null | - |
| FN-26 | JWT ES384 | PARTIAL | sign:null | - |
| FN-27 | `jose` RS256 | FAIL(FN; lexical-only) | - | RSA |
| FN-28 | `CryptoJS.MD5` | FAIL(FN; lexical-only) | - | MD5 |
| FN-29 | `node-forge` RSA 1024 | FAIL(FN; lexical-only) | - | RSA |
| FN-30 | `.mts` | **FAIL(FN; silent)** | - | - (filesRead 0) |
| FN-31 | `.cts` | **FAIL(FN; silent)** | - | - (filesRead 0) |
| FN-32 | `src/dist/` | **FAIL(FN; silent)** | - | - (excluded 1) |
| FN-33 | `lib/coverage/` | **FAIL(FN; silent)** | - | - (excluded 1) |
| FN-34 | `.vue` | **FAIL(FN; silent)** | - | - (filesRead 0) |
| FN-35 | 3 ocorrências na mesma linha | FAIL(FN) | - | 2 achados |
| FN-36 | DES/RC4/BF léxico | FAIL(FN) | - | - |
| FN-37 | `secp384r1`/ES384/P-521 léxico | FAIL(FN) | - | - |
| FN-38 | `md5sum`/`sha1sum` | FAIL(FN) | - | - |
| FP-01 | comentário "RSA" | FAIL(FP) | - | RSA |
| FP-02 | texto de UI "RSA" | FAIL(FP) | - | RSA |
| FP-03 | `if (false) createHash('md5')` | FAIL(FP)² | createHash:MD5 | MD5 |
| FP-04 | tipos em `.d.ts` | FAIL(FP) | - | P-256,RSA,MD5 |
| FP-05 | `test/fixtures/` | FAIL(FP)² | - | SHA-1 |
| OK-01…OK-14 | mutações, closures, laços, `try`, setters, getters, entre módulos, import `const` | PASS (sem resolução errada) | null / MD5 conforme esperado | |
| OK-15 | re-export | PARTIAL | createHash:null | MD5 |
| OK-16/17/18 | `enum` TS, `as const`, `!` | PARTIAL | createHash:null | MD5 |
| OK-19 | JSX | PASS | createHash:MD5 | MD5 |
| OK-20 | escapes Unicode | PARTIAL(lex-miss) | createHash:MD5 | - |
| OK-21/22 | alias de escrita; ordem | PASS | createHash:MD5 | MD5 |
| OK-23 | TS `./c.js` → `c.ts` | PARTIAL | createHash:null | MD5 |
| OK-24 | import sem extensão | PARTIAL | createHash:null | MD5 |
| OK-25/26 | helper lendo `let` mutável; ternário | PASS | createHash:null | MD5 |
| OK-27 | join `if/else` | PASS | possible: MD5\|SHA-256 | MD5 |
| OK-28 | arquivo com erro de sintaxe | FAIL(FN; lexical-only) | - (parse-error reportado) | MD5 |

¹ Não há família específica esperada; a operação simplesmente não é reconhecida. ² Questionável: pode ser comportamento aceitável para um inventário, mas é ruído para um gate.

Contagem: `{"FAIL":32,"PASS":22,"PARTIAL":17}` em 71 casos. **Resoluções incorretas: 0.**

### 6.2 Gate `check` e Bridge (`node reviews/claude-opus-evidence/cli-bridge-probes.mjs`)

Política: `policies/example.json` (MD5 e SHA-1 `blocked`). Todas as fixtures, exceto G-00, incluem `package.json`.

| ID | Caso | Observado | Esperado |
|---|---|---|---|
| G-00 | MD5 estático, **sem** `package.json` | exit 2; blocked=1 | exit 1 |
| G-01 | MD5 estático | exit 1; blocked=1 | exit 1 |
| G-02 | MD5 estático + 1 arquivo inválido | exit 2; blocked=1 | exit 1 |
| G-03 | `require` inline MD5 | **exit 0**; blocked=0 | exit 1 |
| G-04 | `CryptoJS.MD5` | **exit 0** | ≠ 0 |
| G-05 | algoritmo vindo de env | **exit 0** | ≠ 0 |
| G-06 | possível md5\|sha256 | exit 2; possibleBlocked=1 | exit 2 |
| G-07 | MD5 em `src/dist/` | **exit 0** | ≠ 0 |
| G-08 | MD5 em `.mts` | **exit 0** | ≠ 0 |
| G-09 | `pbkdf2Sync(..., 'md5')` | **exit 0** | exit 1 |
| G-10 | `--policy` ausente | exit 2 | código distinto |
| G-11 | diretório inexistente | exit 2; caminho absoluto no stderr | código distinto |
| G-12 | política bloqueando `DES` | exit 2 ("Unknown algorithm family") | expressável |
| G-13 | política rebaixando MD5 | exit 0 | aceito (configuração confiável) |
| B-01 | ECDSA `(r, n−s)` | original=true; malleated=true | documentar ou exigir low-S |
| B-02 | ECDSA P1363 | false | contrato documentado |
| B-03 | Ed25519 malformadas e `S+L` | todas `false`, sem exceção | ok |
| B-04 | ML-KEM ciphertext adulterado | sem exceção; chave diferente (32 B) | ok (FIPS 203) |
| B-05 | ML-KEM tamanho errado | lança `ERR_CRYPTO_OPERATION_FAILED` | ok |
| B-06 | provider arbitrário | `verify(...)=true`, provider=`evil` | documentado como confiável |
| B-07 | export da chave privada | 48 bytes PKCS#8 | informativo |
| B-08 | `sign` com suite KEM | rejeitado | ok |
| B-09 | contexto ML-DSA 0/255/256 | true/true/`RangeError` | ok |

### 6.3 Recursos

Ver tabela em CB-08 (`node reviews/claude-opus-evidence/perf-probes.mjs` e `… --heavy`).

---

## 7. Como reproduzir

```bash
git clone https://github.com/MxSGameJPS/teste.git && cd teste
git checkout 0c7e200d078e40b771cfe391a1d1371a4993b523
npm ci --ignore-scripts && npm test
node --test --experimental-test-coverage
# copie reviews/claude-opus-evidence/ para o checkout e execute:
node reviews/claude-opus-evidence/discovery-probes.mjs
node reviews/claude-opus-evidence/cli-bridge-probes.mjs
node reviews/claude-opus-evidence/perf-probes.mjs
node reviews/claude-opus-evidence/perf-probes.mjs --heavy   # ~1 min, ~0,5 GiB
# Autoavaliação
node packages/cli/index.js scan . > self.json && node packages/cli/index.js cbom self.json
# Inundação léxica (8 x 1 MiB)
node -e "const fs=require('fs');fs.mkdirSync('flood');const l='MD5 RSA SHA1 Ed25519 X25519 ES256 ML-KEM ML-DSA SLH-DSA\n';const b=l.repeat(Math.floor((1048576-16)/l.length));for(let i=0;i<8;i++)fs.writeFileSync('flood/f'+i+'.js',b)"
node packages/cli/index.js scan flood > flood.json   # ~220 MB, ~1 GiB RSS
# Harnesses PQ (rede: npm e raw.githubusercontent.com)
mkdir -p /tmp/pq /tmp/acvp && cp reference/pq/package*.json /tmp/pq/ && npm ci --prefix /tmp/pq --ignore-scripts
rev=975de31eb83d87039ec88934fdc47d8c312b892d
for n in ML-DSA-keyGen-FIPS204 ML-KEM-keyGen-FIPS203 ML-DSA-sigVer-FIPS204 ML-KEM-encapDecap-FIPS203; do
  curl -fsSL "https://raw.githubusercontent.com/usnistgov/ACVP-Server/$rev/gen-val/json-files/$n/internalProjection.json" -o /tmp/acvp/$n.json; done
node scripts/acvp-keygen.js /tmp/acvp /tmp/pq/node_modules/@noble/post-quantum
node scripts/acvp-operations.js /tmp/acvp /tmp/pq/node_modules/@noble/post-quantum
node scripts/pq-interoperability.js /tmp/pq/node_modules/@noble/post-quantum
```

Os tempos variam por máquina. Os vereditos funcionais devem ser determinísticos para o mesmo commit e a mesma versão maior do Node.

---

## 8. Recomendações priorizadas

1. **Revocação do Discovery (CB-01, CB-02, CB-03):** suportar receptores `require()`/`import()`, aliases, element access, `webcrypto`/`subtle`; adicionar `createCipheriv`/KDFs/`sign`/`verify`/`publicEncrypt`/DH; ampliar a tabela (cifras OpenSSL, P-384/P-521, HS*, `none`, DSA). Transformar as probes FN-* em testes de regressão.
2. **Semântica do gate (CB-04, CB-05):** separar códigos de saída; bloqueio definitivo com precedência; modo `--strict` que falha em desconhecidos e léxicos; manifesto ausente como informativo.
3. **Transparência de cobertura (CB-06):** listar caminhos excluídos e extensões ignoradas; excluir só na raiz; incluir `.mts`/`.cts`.
4. **Limites de recursos (CB-08):** limite de achados, cache proporcional e limite de tempo; testes dos caminhos de truncamento.
5. **Bridge (CB-09):** decidir e documentar a política de maleabilidade e codificação ECDSA; validar providers; projetar modo híbrido e metadados de algoritmo para que a "agilidade" seja verificável.
6. **Política e CBOM (CB-10, CB-11):** famílias extensíveis, gradação de risco, `metadata`/ocorrências na CBOM.
7. **Governança (CB-16):** definir a licença antes de solicitar contribuições.
8. **Validação externa:** testes Wycheproof; corpus real com rótulos para medir precisão e revocação; revisão humana independente por especialista em criptografia aplicada antes de qualquer uso como controle.

---

## 9. Declaração de independência e limites

Esta avaliação foi produzida por um modelo de linguagem (Claude Opus 5.5) a pedido do mantenedor, sem acesso a informações além do repositório público, da documentação e das execuções locais descritas. Pode conter erros de interpretação. As severidades refletem o julgamento do avaliador para o uso declarado (descoberta e gate de migração criptográfica) e não uma pontuação CVSS. Nenhum achado foi corrigido, e nenhuma implementação ou política do projeto foi alterada. Testes aprovados aqui **não** equivalem a segurança comprovada, conformidade ou certificação.
