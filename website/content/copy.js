export const copy = {
  "en": {
    "recognitionAction": "View the public assessment",
    "recognitionNote": "OpenSSF Baseline 2 awarded on December 17, 2026, based on the project's public self-assessment. This is a best-practices milestone, not an independent security audit or a claim of Baseline 3. Main checkpoint c07182e: seven successful workflows; REUSE 3.3 lint passed (1,244/1,244 files). Local Scorecard diagnostic: 7.9/10, not a public rating. SCA #67: zero blocking findings within scope; SCA required on main; two negative tests verified (PR #30 and #31). Independent human review awaits formal community launch.",
    "title": "Find the cryptography in your code.",
    "description": "Explore CryptoBridge, an open-source research toolkit for cryptographic discovery, policy evaluation, CBOM, native cryptography and assisted migration in JavaScript and Node.js.",
    "skip": "Skip to content",
    "nav": [
      "Architecture",
      "Try it",
      "Evidence",
      "Roadmap"
    ],
    "language": "Language",
    "eyebrow": "Research Preview / December 2026",
    "lead": "Discover algorithms and dependencies. Evaluate their use. Prepare migrations for human review.",
    "heroText": "A modular, open-source research toolkit for JavaScript and Node.js. Built for teams investigating cryptographic agility, including the transition to post-quantum algorithms.",
    "primary": "Install from npm",
    "secondary": "Inspect the evidence",
    "status": "v0.1.1 — Apache-2.0",
    "consoleLabel": "CAPTURED TERMINAL OUTPUT",
    "consoleHint": "Real synthetic fixture · Node.js 22.16.0",
    "metrics": [
      [
        "2",
        "published npm packages"
      ],
      [
        "841",
        "Node 24 tests · source CI #1933"
      ],
      [
        "17.7 kB",
        "Runtime archive · 0 dependencies"
      ],
      [
        "5",
        "source-preview build environments"
      ]
    ],
    "problemKicker": "01 / THE PROBLEM",
    "problemTitle": "Inventory comes before migration.",
    "problem": "Replacing an algorithm is not the same as migrating a system. Dependencies, protocol constraints, unknown key provenance and existing consumers matter. CryptoBridge helps turn uncertainty into a documented review process rather than an automatic replacement.",
    "flowKicker": "02 / THE ARCHITECTURE",
    "flowTitle": "The path from code to review.",
    "flowIntro": "From source evidence to decisions that a human can review. Execution remains independent of the scanner.",
    "modules": [
      [
        "Discovery",
        "Identify bounded static calls, lexical indicators and dependency evidence."
      ],
      [
        "Guardian",
        "Evaluate versioned policy; keep unresolved evidence visible."
      ],
      [
        "CBOM",
        "Export CycloneDX 1.6 JSON/XML with explicit coverage limits."
      ],
      [
        "Migration",
        "Prepare evidence-bound worklists and review snapshots; never automatically replace cryptography."
      ],
      [
        "Bridge & Runtime",
        "Use native signature and KEM contracts with explicit suite allowlists."
      ],
      [
        "Laboratory",
        "Run reproducible reference tests and descriptive benchmarks."
      ],
      [
        "Local MCP",
        "Expose minimized, read-only reports and approved project discovery to local clients."
      ]
    ],
    "demoKicker": "03 / REPRODUCE THE EXAMPLE",
    "demoTitle": "Examine a real scan.",
    "demoIntro": "This is an interactive walkthrough of a real captured output from the exact approved Toolkit 0.1.0 archive. Historical synthetic fixture only; use Toolkit 0.1.1 for new scans. The browser does not execute or upload user code.",
    "demoTabs": [
      "01 · Source",
      "02 · Discovery & policy",
      "03 · CBOM",
      "04 · Migration"
    ],
    "sourceNote": "Save this synthetic file as demo.mjs inside an otherwise empty fixture directory. MD5 is included deliberately for review, not recommended usage.",
    "discoveryNote": "Two static calls were identified. Generic MD5 hashing is marked for review, not automatically blocked without purpose-specific evidence. SHA-256 remains verify-context. The fixture has no root package.json.",
    "cbomNote": "A shortened view of the generated CBOM, not a full CycloneDX document. An inventory is not a complete security assessment.",
    "migrationNote": "The actual plan requires approval and asks the reviewer to establish whether the digest serves a security purpose. No automatic code modification is authorized.",
    "copy": "Copy",
    "copied": "Copied",
    "copyFailed": "Copy unavailable; select the text.",
    "fixtureLink": "Download the fixture",
    "runCommands": "Run the fixture with the current Toolkit",
    "captureLabel": "Captured fields · not a live scan",
    "installKicker": "04 / INSTALL",
    "installTitle": "Two independent distributions.",
    "installIntro": "Node.js 22 or newer. Use isolated projects and exact versions when reproducing results. The Runtime does not install the parser.",
    "packageLabels": [
      [
        "Toolkit",
        "Discovery, policies, reports, migration, CLI and local MCP."
      ],
      [
        "Runtime",
        "Native Bridge and providers. Zero external npm dependencies."
      ]
    ],
    "compressed": "Compressed",
    "dependencies": "Dependencies",
    "files": "Files",
    "registry": "View on npm",
    "signatureTitle": "Sign and verify with an explicit suite",
    "signatureNote": "Run this example locally after installing the Runtime. Ephemeral test keys; no key custody or protocol assurance is implied.",
    "evidenceKicker": "05 / VERIFY THE CLAIMS",
    "evidenceTitle": "What has been verified.",
    "evidenceIntro": "Toolkit 0.1.1 was published on 17 December 2026 from source CI #1933. The maintainer verified the downloaded public tarball against both authorized hashes. Runtime remains at 0.1.0. The full source matrix was not repeated on the transformed public tarball.",
    "evidenceCards": [
      [
        "Source CI #1933",
        "17/17 jobs; 841 Node 24 tests, 838 Node 22 passes and three planned skips. Five environments reproduced private previews."
      ],
      [
        "Public registry verification",
        "Maintainer-run Windows verification: exact SHA-256 and SHA-512 matched, both Toolkit tags resolve to 0.1.1, and Runtime integrity is unchanged. Public 0.1.1 installation testing is not recorded here."
      ],
      [
        "External AI evaluations",
        "Historical findings and dispositions are preserved. AI assessments are not independent professional security audits."
      ]
    ],
    "hashTitle": "Exact public archive identities",
    "hashNote": "Compare downloaded SHA-256 and registry SHA-512 integrity. Maintainer evidence, not an independently signed attestation.",
    "limitsTitle": "Know the boundaries.",
    "limits": [
      "Bounded analysis can miss operations or produce false positives; unknown stays unknown.",
      "CBOM is partial; external conversion fidelity is not universal.",
      "Native capabilities depend on the provider and build. No automatic migration or arbitrary command execution.",
      "L01–L07 remain accepted. No human audit, certification or production assurance; no independent package signature."
    ],
    "roadmapKicker": "06 / WHAT COMES NEXT",
    "roadmapTitle": "Research roadmap.",
    "roadmap": [
      [
        "01",
        "JavaScript ecosystem",
        "Closed as Research Preview; initial npm release and public consumer smoke tests completed."
      ],
      [
        "02",
        "Multiplatform",
        "Planned, not authorized. Python first, followed by shared contracts and interoperability."
      ],
      [
        "03",
        "Validation & launch",
        "Planned professional audits, corporate pilots, broader MCP validation and PWA."
      ]
    ],
    "contributeTitle": "Review the work. Challenge the results.",
    "contribute": "Try CryptoBridge in a disposable project. Reproduce findings, report missed operations, and help validate interoperability. Security issues should follow the responsible disclosure guidance. Independent human review: awaiting the formal community launch and invitation. The public Research Preview packages and repository already exist; Saulo Pavanello has focused on conformity, validation and testing before initiating organized community review. Developers, localization contributors and application security (AppSec) specialists will be invited after that launch to review the work independently. This is not completed review, approval, certification or an audit.",
    "github": "Explore GitHub",
    "security": "Security reporting",
    "documentation": "Technical documentation",
    "footer": "Saulo Pavanello — Founder and maintainer. AI-assisted engineering with documented attribution.",
    "disclaimer": "Experimental research software. Not audited for production use. No file uploads, accounts or analytics on this site.",
    "specimen": "Example 01 / synthetic source",
    "report": "Discovery and policy result",
    "sourceLabel": "Source excerpt",
    "contributionLabel": "Community review",
    "integrityLabel": "Archive integrity",
    "navLabel": "Main navigation",
    "figureCaption": "Selected fields from a captured scan. Not a live scanner.",
    "docsKicker": "Technical documentation / 13 guides",
    "docsTitle": "Read the engineering behind the release.",
    "docsIntro": "The official documentation is available directly here, with searchable content, original evidence and reproducible examples. English remains canonical; Portuguese and Spanish reading controls are available.",
    "docsLinks": [
      [
        "getting-started",
        "Getting started",
        "Install and reproduce the examples."
      ],
      [
        "architecture",
        "Architecture",
        "Understand modules and trust boundaries."
      ],
      [
        "runtime",
        "Runtime",
        "Explore native provider contracts."
      ],
      [
        "research",
        "Research",
        "Methods, references and experimental results."
      ],
      [
        "security",
        "Security",
        "Threat model and responsible disclosure."
      ],
      [
        "external-evaluations",
        "External evaluations",
        "Read the AI assessments and their limitations."
      ]
    ]
  },
  "pt-br": {
    "recognitionAction": "Consultar avaliação pública",
    "recognitionNote": "OpenSSF Baseline 2 concedido em 17 de dezembro de 2026, com base na autoavaliação pública do projeto. É um marco de boas práticas, não uma auditoria independente de segurança nem uma declaração de Baseline 3. Checkpoint da main c07182e: sete workflows aprovados; REUSE 3.3 aprovado (1.244/1.244 arquivos). Diagnóstico local Scorecard: 7,9/10, não é nota pública. SCA #67: zero achados bloqueantes no escopo; SCA obrigatório na main; dois testes negativos verificados (PR #30 e #31). Revisão humana independente aguarda lançamento formal.",
    "title": "Encontre a criptografia no seu código.",
    "description": "Conheça o CryptoBridge, toolkit de pesquisa aberto para descoberta criptográfica, políticas, CBOM, criptografia nativa e migração assistida em JavaScript e Node.js.",
    "skip": "Ir para o conteúdo",
    "nav": [
      "Arquitetura",
      "Experimente",
      "Evidências",
      "Roadmap"
    ],
    "language": "Idioma",
    "eyebrow": "Research Preview / dezembro de 2026",
    "lead": "Descubra algoritmos e dependências. Avalie seu uso. Prepare migrações para revisão humana.",
    "heroText": "Toolkit modular de pesquisa e código aberto para JavaScript e Node.js. Voltado a equipes que investigam agilidade criptográfica, incluindo a transição para algoritmos pós-quânticos.",
    "primary": "Instalar pelo NPM",
    "secondary": "Consultar evidências",
    "status": "v0.1.1 — Apache-2.0",
    "consoleLabel": "SAÍDA REAL CAPTURADA DO TERMINAL",
    "consoleHint": "Fixture sintética real · Node.js 22.16.0",
    "metrics": [
      [
        "2",
        "pacotes publicados no NPM"
      ],
      [
        "841",
        "testes Node 24 · CI #1933 de origem"
      ],
      [
        "17,7 kB",
        "Runtime compactado · 0 dependências"
      ],
      [
        "5",
        "ambientes de build dos previews de origem"
      ]
    ],
    "problemKicker": "01 / O PROBLEMA",
    "problemTitle": "O inventário vem antes da migração.",
    "problem": "Trocar um algoritmo não é o mesmo que migrar um sistema. Dependências, restrições de protocolos, proveniência desconhecida de chaves e consumidores existentes importam. O CryptoBridge ajuda a transformar incerteza em um processo documentado de revisão, em vez de substituição automática.",
    "flowKicker": "02 / A ARQUITETURA",
    "flowTitle": "Do código à revisão.",
    "flowIntro": "Da evidência no código à decisão revisável por uma pessoa. A execução permanece independente do scanner.",
    "modules": [
      [
        "Discovery",
        "Identifica chamadas estáticas delimitadas, indicadores lexicais e evidências de dependências."
      ],
      [
        "Guardian",
        "Avalia políticas versionadas e mantém visíveis as evidências não resolvidas."
      ],
      [
        "CBOM",
        "Exporta CycloneDX 1.6 em JSON/XML com limites explícitos de cobertura."
      ],
      [
        "Migration",
        "Prepara listas de revisão e snapshots vinculados a evidências, sem substituir criptografia automaticamente."
      ],
      [
        "Bridge & Runtime",
        "Usa contratos nativos de assinatura e KEM com listas explícitas de suites permitidas."
      ],
      [
        "Laboratory",
        "Executa testes de referência reproduzíveis e benchmarks descritivos."
      ],
      [
        "MCP local",
        "Expõe relatórios minimizados, somente leitura, e descoberta de projetos autorizados a clientes locais."
      ]
    ],
    "demoKicker": "03 / REPRODUZA O EXEMPLO",
    "demoTitle": "Examine um scan real.",
    "demoIntro": "Esta é uma demonstração interativa de uma saída real capturada com o artefato exato aprovado do Toolkit 0.1.0. Fixture sintética histórica; use Toolkit 0.1.1 para novas análises. O navegador não executa nem envia código do visitante.",
    "demoTabs": [
      "01 · Código-fonte",
      "02 · Discovery e política",
      "03 · CBOM",
      "04 · Migração"
    ],
    "sourceNote": "Salve este arquivo sintético como demo.mjs em um diretório de fixture vazio. MD5 foi incluído deliberadamente para revisão, não como recomendação de uso.",
    "discoveryNote": "Duas chamadas estáticas foram identificadas. O hash MD5 genérico exige revisão, não bloqueio automático sem evidência da finalidade. SHA-256 permanece em verify-context. A fixture não tem package.json na raiz.",
    "cbomNote": "Visão resumida do CBOM gerado, não um documento CycloneDX completo. Inventário não é uma avaliação integral de segurança.",
    "migrationNote": "O plano real exige aprovação e pede que o revisor determine se o digest tem finalidade de segurança. Nenhuma alteração automática de código está autorizada.",
    "copy": "Copiar",
    "copied": "Copiado",
    "copyFailed": "Cópia indisponível; selecione o texto.",
    "fixtureLink": "Baixar fixture",
    "runCommands": "Executar a fixture com o Toolkit atual",
    "captureLabel": "Campos capturados · não é scan ao vivo",
    "installKicker": "04 / INSTALAÇÃO",
    "installTitle": "Duas distribuições independentes.",
    "installIntro": "Node.js 22 ou superior. Use projetos isolados e versões exatas ao reproduzir resultados. O Runtime não instala o analisador.",
    "packageLabels": [
      [
        "Toolkit",
        "Discovery, políticas, relatórios, migração, CLI e MCP local."
      ],
      [
        "Runtime",
        "Bridge e provedores nativos. Zero dependências NPM externas."
      ]
    ],
    "compressed": "Compactado",
    "dependencies": "Dependências",
    "files": "Arquivos",
    "registry": "Ver no NPM",
    "signatureTitle": "Assine e verifique com uma suite explícita",
    "signatureNote": "Execute localmente após instalar o Runtime. Chaves de teste efêmeras; não implica custódia de chaves nem garantia de protocolo.",
    "evidenceKicker": "05 / VERIFIQUE AS AFIRMAÇÕES",
    "evidenceTitle": "O que foi verificado.",
    "evidenceIntro": "O Toolkit 0.1.1 foi publicado em 17 de dezembro de 2026 a partir do CI #1933 de origem. O mantenedor verificou o tarball público baixado contra os dois hashes autorizados. O Runtime permanece em 0.1.0. A matriz completa de origem não foi repetida no tarball público transformado.",
    "evidenceCards": [
      [
        "CI #1933 de origem",
        "17/17 jobs; 841 testes Node 24, 838 aprovados Node 22 e três skips previstos. Cinco ambientes reproduziram os previews privados."
      ],
      [
        "Verificação do registro público",
        "Verificação Windows pelo mantenedor: SHA-256 e SHA-512 exatos, ambas as tags do Toolkit em 0.1.1 e integridade do Runtime preservada. Não há aqui registro de teste de instalação pública da versão 0.1.1."
      ],
      [
        "Avaliações externas por IA",
        "Achados e disposições históricos preservados. Avaliações por IA não são auditorias profissionais independentes de segurança."
      ]
    ],
    "hashTitle": "Identidades exatas dos artefatos públicos",
    "hashNote": "Compare o SHA-256 baixado e a integridade SHA-512 do registro. Evidência do mantenedor, não atestação assinada independentemente.",
    "limitsTitle": "Conheça os limites.",
    "limits": [
      "A análise delimitada pode perder operações ou gerar falsos positivos; o desconhecido permanece desconhecido.",
      "O CBOM é parcial; a fidelidade de conversão externa não é universal.",
      "Capacidades nativas dependem do provedor e do build. Sem migração automática ou execução arbitrária de comandos.",
      "L01–L07 continuam aceitas. Sem auditoria humana, certificação, garantia de produção ou assinatura independente do pacote."
    ],
    "roadmapKicker": "06 / PRÓXIMAS ETAPAS",
    "roadmapTitle": "Roadmap de pesquisa.",
    "roadmap": [
      [
        "01",
        "Ecossistema JavaScript",
        "Encerrado como Research Preview; publicação inicial e testes públicos concluídos."
      ],
      [
        "02",
        "Multiplataforma",
        "Planejada, não autorizada. Python primeiro, depois contratos compartilhados e interoperabilidade."
      ],
      [
        "03",
        "Validação e lançamento",
        "Planejadas auditorias profissionais, pilotos corporativos, validação MCP ampliada e PWA."
      ]
    ],
    "contributeTitle": "Revise o trabalho. Questione os resultados.",
    "contribute": "Experimente o CryptoBridge em um projeto descartável. Reproduza achados, relate operações não identificadas e ajude a validar a interoperabilidade. Problemas de segurança devem seguir a orientação de divulgação responsável. Revisão humana independente: aguardando o lançamento oficial e o convite à comunidade. Os pacotes Research Preview e o repositório já são públicos; Saulo Pavanello priorizou conformidade, validações e testes antes de iniciar a revisão comunitária organizada. Após o lançamento, desenvolvedores, colaboradores de localização e especialistas em segurança de aplicações (AppSec) serão convidados a revisar o trabalho de forma independente. A revisão ainda não foi realizada e não constitui certificação ou auditoria.",
    "github": "Explorar GitHub",
    "security": "Relatar segurança",
    "documentation": "Documentação técnica",
    "footer": "Saulo Pavanello — Idealizador e mantenedor. Engenharia assistida por IA com atribuição documentada.",
    "disclaimer": "Software experimental de pesquisa. Não auditado para produção. Este site não recebe arquivos, não tem contas nem analytics.",
    "specimen": "Exemplo 01 / fonte sintética",
    "report": "Resultado de descoberta e política",
    "sourceLabel": "Trecho de código",
    "contributionLabel": "Revisão da comunidade",
    "integrityLabel": "Integridade do artefato",
    "navLabel": "Navegação principal",
    "figureCaption": "Campos selecionados de uma execução capturada. Não é um scanner ao vivo.",
    "docsKicker": "Documentação técnica / 13 guias",
    "docsTitle": "Conheça a engenharia por trás da versão.",
    "docsIntro": "A documentação oficial está disponível aqui, com busca, evidências originais e exemplos reproduzíveis. O inglês permanece canônico; há controles de leitura em português e espanhol.",
    "docsLinks": [
      [
        "getting-started",
        "Primeiros passos",
        "Instale e reproduza os exemplos."
      ],
      [
        "architecture",
        "Arquitetura",
        "Entenda os módulos e fronteiras de confiança."
      ],
      [
        "runtime",
        "Runtime",
        "Explore os contratos dos provedores nativos."
      ],
      [
        "research",
        "Pesquisa",
        "Métodos, referências e resultados experimentais."
      ],
      [
        "security",
        "Segurança",
        "Modelo de ameaças e divulgação responsável."
      ],
      [
        "external-evaluations",
        "Avaliações externas",
        "Leia as avaliações por IA e seus limites."
      ]
    ]
  },
  "es": {
    "recognitionAction": "Consultar la evaluación pública",
    "recognitionNote": "OpenSSF Baseline 2 otorgado el 17 de diciembre de 2026, según la autoevaluación pública del proyecto. Es un hito de buenas prácticas, no una auditoría independiente de seguridad ni una declaración de Baseline 3. Checkpoint de main c07182e: siete workflows aprobados; REUSE 3.3 aprobado (1.244/1.244 archivos). Diagnóstico local Scorecard: 7,9/10, no es una puntuación pública. SCA #67: cero hallazgos bloqueantes en el alcance; SCA obligatorio en main; dos pruebas negativas verificadas (PR #30 y #31). La revisión humana independiente espera el lanzamiento formal.",
    "title": "Encuentra la criptografía en tu código.",
    "description": "Conoce CryptoBridge, un toolkit abierto de investigación para descubrimiento criptográfico, políticas, CBOM, criptografía nativa y migración asistida en JavaScript y Node.js.",
    "skip": "Ir al contenido",
    "nav": [
      "Arquitectura",
      "Prueba",
      "Evidencias",
      "Hoja de ruta"
    ],
    "language": "Idioma",
    "eyebrow": "Research Preview / diciembre de 2026",
    "lead": "Descubre algoritmos y dependencias. Evalúa su uso. Prepara migraciones para revisión humana.",
    "heroText": "Toolkit modular de investigación y código abierto para JavaScript y Node.js. Dirigido a equipos que investigan la agilidad criptográfica, incluida la transición a algoritmos poscuánticos.",
    "primary": "Instalar desde npm",
    "secondary": "Consultar evidencias",
    "status": "v0.1.1 — Apache-2.0",
    "consoleLabel": "SALIDA REAL CAPTURADA",
    "consoleHint": "Fixture sintética real · Node.js 22.16.0",
    "metrics": [
      [
        "2",
        "paquetes publicados en npm"
      ],
      [
        "841",
        "pruebas Node 24 · CI #1933 de origen"
      ],
      [
        "17,7 kB",
        "Runtime comprimido · 0 dependencias"
      ],
      [
        "5",
        "entornos de compilación de previews de origen"
      ]
    ],
    "problemKicker": "01 / EL PROBLEMA",
    "problemTitle": "El inventario precede a la migración.",
    "problem": "Sustituir un algoritmo no equivale a migrar un sistema. Importan las dependencias, restricciones de protocolos, procedencia desconocida de claves y consumidores existentes. CryptoBridge ayuda a convertir la incertidumbre en un proceso documentado de revisión, no en una sustitución automática.",
    "flowKicker": "02 / LA ARQUITECTURA",
    "flowTitle": "Del código a la revisión.",
    "flowIntro": "De la evidencia en el código a decisiones revisables por una persona. La ejecución sigue siendo independiente del escáner.",
    "modules": [
      [
        "Discovery",
        "Identifica llamadas estáticas acotadas, indicadores léxicos y evidencias de dependencias."
      ],
      [
        "Guardian",
        "Evalúa políticas versionadas y mantiene visibles las evidencias no resueltas."
      ],
      [
        "CBOM",
        "Exporta CycloneDX 1.6 JSON/XML con límites explícitos de cobertura."
      ],
      [
        "Migration",
        "Prepara listas y snapshots de revisión vinculados a evidencias, sin sustituir criptografía automáticamente."
      ],
      [
        "Bridge & Runtime",
        "Usa contratos nativos de firma y KEM con listas explícitas de suites permitidas."
      ],
      [
        "Laboratory",
        "Ejecuta pruebas de referencia reproducibles y benchmarks descriptivos."
      ],
      [
        "MCP local",
        "Expone informes minimizados de solo lectura y descubrimiento de proyectos autorizados a clientes locales."
      ]
    ],
    "demoKicker": "03 / REPRODUCE EL EJEMPLO",
    "demoTitle": "Examina un escaneo real.",
    "demoIntro": "Este recorrido interactivo muestra una salida real capturada con el artefacto exacto aprobado del Toolkit 0.1.0. Fixture sintética histórica; usa Toolkit 0.1.1 para nuevos análisis. El navegador no ejecuta ni envía código del visitante.",
    "demoTabs": [
      "01 · Código fuente",
      "02 · Discovery y política",
      "03 · CBOM",
      "04 · Migración"
    ],
    "sourceNote": "Guarda este archivo sintético como demo.mjs en un directorio de fixture vacío. MD5 se incluye deliberadamente para revisión, no como recomendación de uso.",
    "discoveryNote": "Se identificaron dos llamadas estáticas. El hash MD5 genérico requiere revisión, no bloqueo automático sin evidencia del propósito. SHA-256 conserva verify-context. La fixture no tiene package.json raíz.",
    "cbomNote": "Vista resumida del CBOM generado, no un documento CycloneDX completo. Un inventario no es una evaluación integral de seguridad.",
    "migrationNote": "El plan real exige aprobación y solicita al revisor determinar si el digest tiene un fin de seguridad. No se autoriza modificar código automáticamente.",
    "copy": "Copiar",
    "copied": "Copiado",
    "copyFailed": "Copia no disponible; selecciona el texto.",
    "fixtureLink": "Descargar fixture",
    "runCommands": "Ejecutar la fixture con el Toolkit actual",
    "captureLabel": "Campos capturados · no es un escaneo en vivo",
    "installKicker": "04 / INSTALACIÓN",
    "installTitle": "Dos distribuciones independientes.",
    "installIntro": "Node.js 22 o posterior. Usa proyectos aislados y versiones exactas para reproducir resultados. Runtime no instala el analizador.",
    "packageLabels": [
      [
        "Toolkit",
        "Discovery, políticas, informes, migración, CLI y MCP local."
      ],
      [
        "Runtime",
        "Bridge y proveedores nativos. Cero dependencias npm externas."
      ]
    ],
    "compressed": "Comprimido",
    "dependencies": "Dependencias",
    "files": "Archivos",
    "registry": "Ver en npm",
    "signatureTitle": "Firma y verifica con una suite explícita",
    "signatureNote": "Ejecuta localmente tras instalar Runtime. Claves de prueba efímeras; no implica custodia de claves ni garantía de protocolo.",
    "evidenceKicker": "05 / VERIFICA LAS AFIRMACIONES",
    "evidenceTitle": "Qué se ha verificado.",
    "evidenceIntro": "Toolkit 0.1.1 se publicó el 17 de diciembre de 2026 desde el CI #1933 de origen. El mantenedor verificó el tarball público descargado frente a ambos hashes autorizados. Runtime permanece en 0.1.0. La matriz completa de origen no se repitió sobre el tarball público transformado.",
    "evidenceCards": [
      [
        "CI #1933 de origen",
        "17/17 trabajos; 841 pruebas Node 24, 838 aprobadas Node 22 y tres omisiones previstas. Cinco entornos reprodujeron previews privados."
      ],
      [
        "Verificación del registro público",
        "Verificación Windows por el mantenedor: SHA-256 y SHA-512 exactos, ambas etiquetas de Toolkit en 0.1.1 e integridad de Runtime intacta. Aquí no consta una prueba de instalación pública de 0.1.1."
      ],
      [
        "Evaluaciones externas por IA",
        "Hallazgos y disposiciones históricas preservados. Las evaluaciones por IA no son auditorías profesionales independientes de seguridad."
      ]
    ],
    "hashTitle": "Identidades exactas de los artefactos públicos",
    "hashNote": "Compara el SHA-256 descargado y la integridad SHA-512 del registro. Evidencia del mantenedor, no una atestación firmada independientemente.",
    "limitsTitle": "Conoce los límites.",
    "limits": [
      "El análisis acotado puede omitir operaciones o producir falsos positivos; lo desconocido sigue siendo desconocido.",
      "El CBOM es parcial; la fidelidad de conversión externa no es universal.",
      "Las capacidades nativas dependen del proveedor y la compilación. Sin migración automática ni ejecución arbitraria de comandos.",
      "L01–L07 siguen aceptadas. Sin auditoría humana, certificación, garantía de producción ni firma independiente del paquete."
    ],
    "roadmapKicker": "06 / PRÓXIMOS PASOS",
    "roadmapTitle": "Hoja de ruta de investigación.",
    "roadmap": [
      [
        "01",
        "Ecosistema JavaScript",
        "Cerrado como Research Preview; publicación inicial y pruebas públicas completadas."
      ],
      [
        "02",
        "Multiplataforma",
        "Planificada, no autorizada. Python primero, después contratos compartidos e interoperabilidad."
      ],
      [
        "03",
        "Validación y lanzamiento",
        "Planificadas auditorías profesionales, pilotos corporativos, validación MCP ampliada y PWA."
      ]
    ],
    "contributeTitle": "Revisa el trabajo. Cuestiona los resultados.",
    "contribute": "Prueba CryptoBridge en un proyecto desechable. Reproduce hallazgos, informa operaciones omitidas y ayuda a validar la interoperabilidad. Los problemas de seguridad deben seguir la guía de divulgación responsable. Revisión humana independiente: a la espera del lanzamiento oficial y la invitación a la comunidad. Los paquetes Research Preview y el repositorio ya son públicos; Saulo Pavanello priorizó la conformidad, las validaciones y las pruebas antes de iniciar una revisión comunitaria organizada. Tras el lanzamiento se invitará a desarrolladores, colaboradores de localización y especialistas en seguridad de aplicaciones (AppSec) a revisar el trabajo de forma independiente. La revisión aún no se ha realizado y no constituye certificación ni auditoría.",
    "github": "Explorar GitHub",
    "security": "Informar de seguridad",
    "documentation": "Documentación técnica",
    "footer": "Saulo Pavanello — Fundador y mantenedor. Ingeniería asistida por IA con atribución documentada.",
    "disclaimer": "Software experimental de investigación. No auditado para producción. Este sitio no recibe archivos, no tiene cuentas ni analítica.",
    "specimen": "Ejemplo 01 / fuente sintética",
    "report": "Resultado de descubrimiento y política",
    "sourceLabel": "Fragmento de código",
    "contributionLabel": "Revisión de la comunidad",
    "integrityLabel": "Integridad del artefacto",
    "navLabel": "Navegación principal",
    "figureCaption": "Campos seleccionados de una ejecución capturada. No es un escáner en vivo.",
    "docsKicker": "Documentación técnica / 13 guías",
    "docsTitle": "Conoce la ingeniería detrás de la versión.",
    "docsIntro": "La documentación oficial está disponible aquí, con búsqueda, evidencias originales y ejemplos reproducibles. El inglés sigue siendo canónico; hay controles de lectura en portugués y español.",
    "docsLinks": [
      [
        "getting-started",
        "Primeros pasos",
        "Instala y reproduce los ejemplos."
      ],
      [
        "architecture",
        "Arquitectura",
        "Comprende módulos y límites de confianza."
      ],
      [
        "runtime",
        "Runtime",
        "Explora contratos de proveedores nativos."
      ],
      [
        "research",
        "Investigación",
        "Métodos, referencias y resultados experimentales."
      ],
      [
        "security",
        "Seguridad",
        "Modelo de amenazas y divulgación responsable."
      ],
      [
        "external-evaluations",
        "Evaluaciones externas",
        "Lee las evaluaciones por IA y sus límites."
      ]
    ]
  }
};
