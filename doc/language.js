(() => {
  'use strict';
  const header = document.querySelector('header');
  const main = document.querySelector('main');
  const heading = main?.querySelector('h1');
  if (!header || !heading) return;

  const pages = {
    'index.html': ['Documentação', 'Documentación', 'Visão geral do projeto experimental, módulos, evidências e limitações.', 'Visión general del proyecto experimental, módulos, evidencias y limitaciones.'],
    'getting-started.html': ['Primeiros passos', 'Primeros pasos', 'Requisitos, comandos, relatórios e exemplos de uso da prévia de pesquisa.', 'Requisitos, comandos, informes y ejemplos de uso de la versión preliminar de investigación.'],
    'architecture.html': ['Arquitetura', 'Arquitectura', 'Componentes, fluxo de dados e fronteiras entre análise, políticas, migração e execução.', 'Componentes, flujo de datos y límites entre análisis, políticas, migración y ejecución.'],
    'compatibility.html': ['Compatibilidade', 'Compatibilidad', 'Plataformas testadas, interfaces e limites da compatibilidade demonstrada.', 'Plataformas probadas, interfaces y límites de la compatibilidad demostrada.'],
    'runtime.html': ['Runtime', 'Runtime', 'Provedor nativo independente para operações criptográficas; consulte os contratos e limites.', 'Proveedor nativo independiente para operaciones criptográficas; consulte los contratos y límites.'],
    'agents.html': ['Integração de agentes', 'Integración de agentes', 'Ferramentas MCP locais, autorizações do operador e limites de acesso.', 'Herramientas MCP locales, autorizaciones del operador y límites de acceso.'],
    'mcp-setup.html': ['Configuração do MCP', 'Configuración de MCP', 'Instalação e configuração local do MCP sob revisão do operador.', 'Instalación y configuración local de MCP bajo revisión del operador.'],
    'security.html': ['Segurança', 'Seguridad', 'Modelo de ameaças, limitações e comunicação responsável de vulnerabilidades.', 'Modelo de amenazas, limitaciones y comunicación responsable de vulnerabilidades.'],
    'research.html': ['Pesquisa', 'Investigación', 'Referências, métodos, testes reproduzíveis e evidências históricas.', 'Referencias, métodos, pruebas reproducibles y evidencias históricas.'],
    'external-evaluations.html': ['Avaliações externas', 'Evaluaciones externas', 'Avaliações por IA e remediações documentadas; não equivalem a auditoria humana profissional.', 'Evaluaciones por IA y correcciones documentadas; no equivalen a una auditoría humana profesional.'],
    'openssf-compliance.html': ['Análise OpenSSF', 'Análisis OpenSSF', 'Ferramentas, resultados, triagem e limitações da análise de segurança.', 'Herramientas, resultados, clasificación y limitaciones del análisis de seguridad.'],
    'phase-1-readiness.html': ['Prontidão da Fase 1', 'Preparación de la Fase 1', 'Critérios de aceite, resultados de validação e limitações residuais da prévia de pesquisa.', 'Criterios de aceptación, resultados de validación y límites residuales de la versión preliminar de investigación.'],
    'roadmap.html': ['Roadmap', 'Hoja de ruta', 'Etapas de desenvolvimento e condições de aceite e publicação.', 'Etapas de desarrollo y condiciones de aceptación y publicación.'],
    'contributing.html': ['Contribuição', 'Contribución', 'Práticas de contribuição, reprodução de resultados e atribuição de autoria.', 'Prácticas de contribución, reproducción de resultados y atribución de autoría.']
  };
  const messages = {
    en: ['English is canonical. Automatic translation is optional and may be inaccurate.'],
    pt: [
      'O inglês é canônico. A tradução automática é opcional e pode conter erros.',
      'Traduzindo neste dispositivo. O navegador pode precisar baixar um modelo de idioma.',
      'Somente a navegação, o título e o resumo estão traduzidos. A tradução local completa está indisponível ou falhou; use a tradução de páginas do navegador, se disponível.',
      'Tradução automática em português; a variante brasileira não é garantida pelo modelo. O inglês é canônico. Código e resumos existentes permanecem inalterados.',
      'Tradução automática parcial: alguns trechos foram mantidos em inglês. A variante brasileira não é garantida pelo modelo. O inglês é canônico.'
    ],
    es: [
      'El inglés es canónico. La traducción automática es opcional y puede contener errores.',
      'Traduciendo en este dispositivo. El navegador puede necesitar descargar un modelo de idioma.',
      'Solo se han traducido la navegación, el título y el resumen. La traducción local completa no está disponible o falló; use la traducción de páginas del navegador, si está disponible.',
      'Traducción automática; el inglés es canónico. El código y los resúmenes existentes en portugués permanecen intactos.',
      'Traducción automática parcial: algunos fragmentos se conservaron en inglés para preservar valores técnicos. El inglés es canónico.'
    ]
  };
  const page = pages[location.pathname.split('/').pop() || 'index.html'] ?? pages['index.html'];
  const originalTitle = document.title;
  const originalHeading = heading.textContent;
  const nav = header.querySelector('nav');
  const links = [...(nav?.querySelectorAll('a') ?? [])].map(node => ({ node, value: node.textContent }));
  const records = [];
  const walker = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
  for (let node = walker.nextNode(); node; node = walker.nextNode()) {
    if (!node.nodeValue.trim() || !/\p{L}/u.test(node.nodeValue)) continue;
    if (node.parentElement?.closest('nav,h1,code,pre,kbd,samp,script,style,[translate="no"],[lang]:not([lang="en"])')) continue;
    records.push({ node, value: node.nodeValue });
  }
  const control = document.createElement('div');
  control.className = 'language-control';
  control.setAttribute('role', 'group');
  control.setAttribute('aria-label', 'Language / Idioma');
  const buttons = new Map();
  for (const [lang, label] of [['en', 'English'], ['pt', 'Português (Brasil)'], ['es', 'Español']]) {
    const button = document.createElement('button');
    button.type = 'button';
    button.lang = lang === 'pt' ? 'pt-BR' : lang;
    button.textContent = label;
    button.dataset.language = lang;
    button.setAttribute('aria-pressed', String(lang === 'en'));
    button.addEventListener('click', () => select(lang));
    buttons.set(lang, button);
    control.append(button);
  }
  const status = document.createElement('p');
  status.className = 'language-status';
  status.setAttribute('role', 'status');
  status.lang = 'en';
  status.textContent = messages.en[0];
  const summary = document.createElement('p');
  summary.className = 'language-summary';
  summary.hidden = true;
  header.append(control, status, summary);
  let generation = 0;
  let active;

  function restore() {
    for (const { node, value } of records) node.nodeValue = value;
    document.documentElement.lang = 'en';
    heading.textContent = originalHeading;
    heading.removeAttribute('lang');
    document.title = originalTitle;
    nav?.removeAttribute('lang');
    for (const { node, value } of links) node.textContent = value;
    summary.hidden = true;
  }
  function localizeShell(lang) {
    const index = lang === 'pt' ? 0 : 1;
    heading.textContent = page[index];
    heading.lang = lang === 'pt' ? 'pt-BR' : lang;
    document.title = page[index] + ' | CryptoBridge';
    if (nav) nav.lang = lang === 'pt' ? 'pt-BR' : lang;
    for (const { node, value } of links) {
      const href = node.getAttribute('href');
      const labels = href === 'index.html' ? ['Início', 'Inicio']
        : href === '../SECURITY.md' ? ['Política de segurança', 'Política de seguridad']
        : value === 'Full documentation (online)' ? ['Documentação completa (online)', 'Documentación completa (en línea)']
        : pages[href];
      node.textContent = labels?.[index] ?? value;
    }
    summary.lang = lang === 'pt' ? 'pt-BR' : lang;
    summary.textContent = page[index + 2];
    summary.hidden = false;
  }
  function technicalTokens(value) {
    return (value.match(/https?:\/\/[^\s]+|\bCryptoBridge\b|\b[a-f0-9]{12,64}\b|\b(?:[A-Z]{2,}[A-Z0-9-]*|[A-Za-z]*\d[A-Za-z0-9._-]*)\b/g) ?? []).sort();
  }
  function safeTranslation(source, result) {
    if (typeof result !== 'string' || !result.trim()) return false;
    const before = technicalTokens(source);
    const after = technicalTokens(result);
    return before.length === after.length && before.every((token, index) => token === after[index]);
  }
  async function select(lang) {
    const current = ++generation;
    active?.abort();
    active = undefined;
    restore();
    for (const [key, button] of buttons) button.setAttribute('aria-pressed', String(key === lang));
    status.lang = lang === 'pt' ? 'pt-BR' : lang;
    status.textContent = messages[lang][0];
    if (lang === 'en') return;
    localizeShell(lang);
    const api = globalThis.Translator;
    if (typeof api?.availability !== 'function' || typeof api?.create !== 'function') {
      status.textContent = messages[lang][2];
      return;
    }
    const controller = new AbortController();
    active = controller;
    const options = { sourceLanguage: 'en', targetLanguage: lang };
    let translator;
    let retained = 0;
    const cache = new Map();
    const translated = [];
    status.textContent = messages[lang][1];
    try {
      if (await api.availability(options) === 'unavailable') throw new Error('Unavailable');
      if (current !== generation) return;
      translator = await api.create({ ...options, signal: controller.signal });
      for (let offset = 0; offset < records.length; offset += 4) {
        if (current !== generation) return;
        const values = await Promise.all(records.slice(offset, offset + 4).map(async ({ value }) => {
          const source = value.trim();
          if (!cache.has(source)) cache.set(source, translator.translate(source, { signal: controller.signal }));
          const result = await cache.get(source);
          if (!safeTranslation(source, result)) {
            retained++;
            return value;
          }
          return value.slice(0, value.indexOf(source)) + result.trim() + value.slice(value.indexOf(source) + source.length);
        }));
        translated.push(...values);
      }
      if (current !== generation) return;
      for (let index = 0; index < records.length; index++) records[index].node.nodeValue = translated[index];
      document.documentElement.lang = lang;
      summary.hidden = true;
      status.textContent = messages[lang][retained ? 4 : 3];
    } catch {
      if (current === generation) {
        restore();
        localizeShell(lang);
        status.textContent = messages[lang][2];
      }
    } finally {
      controller.abort();
      try { translator?.destroy(); } catch {}
      if (current === generation) active = undefined;
    }
  }
})();
