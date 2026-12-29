import { dirname } from 'node:path';
import { pathToFileURL } from 'node:url';
import { attentionGroups, headline, reportView, visibleText } from '../reports/html.js';
import { translator } from '../reports/html-text.js';

export function detectLanguage(locale = Intl.DateTimeFormat().resolvedOptions().locale) {
  return locale.startsWith('pt') ? 'pt' : locale.startsWith('es') ? 'es' : 'en';
}

// EN: Always the last output: the reader never has to search for the file. The link target is only the file URL.
// ES: Siempre es lo último: nadie tiene que buscar el archivo. El destino del enlace es solo la URL del archivo.
// PT: Sempre o último texto: ninguém precisa procurar o arquivo. O destino do link é só a URL do arquivo.
export function locationBlock(path, lang, isTTY) {
  const t = translator(lang);
  const url = pathToFileURL(path).href;
  return ['', t('sumSaved'), '  ' + (isTTY ? '\x1b]8;;' + url + '\x1b\\' + url + '\x1b]8;;\x1b\\' : url),
    t('sumFolder', { path: visibleText(dirname(path)) }), t('sumCopy')];
}

export function summaryLines(report, { lang, project, path, ownOutput, version, packageName = 'cryptobridge-research', isTTY = false, color = false }) {
  const t = translator(lang);
  const view = reportView(report, ownOutput);
  const names = attentionGroups(view, t).map(group => group.name + ' (' + group.items.length + ')');
  const listed = names.slice(0, 5).join(', ') + (names.length > 5 ? ', +' + (names.length - 5) : '');
  const paint = (code, text) => color ? '\x1b[' + code + 'm' + text + '\x1b[0m' : text;
  const tests = view.attentionInTests ? ' (' + t('inTests', { n: view.attentionInTests }) + ')' : '';
  return [
    paint(1, 'CryptoBridge ' + version),
    visibleText(t('sumProject', { name: project })),
    '',
    paint(1, visibleText(headline(view, t))),
    '',
    t('sumConfirmed', { n: view.used.length }),
    t('sumReview', { n: view.attention.length }) + tests,
    ...(names.length ? ['  ' + visibleText(listed)] : []),
    t('sumUnread', { n: view.unread }),
    '',
    t('sumAuxiliary', { n: report.auxiliaryOperations?.length ?? 0 }),
    ...(report.auxiliaryOperationsTruncated ? [t('auxiliaryLimit')] : []),
    '',
    paint(90, t('sumPdf')),
    paint(90, t('sumUpdate', { name: packageName })),
    ...locationBlock(path, lang, isTTY)
  ];
}
