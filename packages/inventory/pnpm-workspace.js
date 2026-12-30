import { workspacePatterns } from './workspaces.js';

const topKey = /^([A-Za-z][A-Za-z0-9]*):(?: (.*))?$/;
const listItem = /^( *)- +(?:(['"])([^'"\\]*)\2|([A-Za-z0-9._\/][A-Za-z0-9@._\/*-]*))(?:[ \t]+#.*|[ \t]*)$/;

// EN: A restricted reader of the `packages` list, not a YAML parser; anything ambiguous refuses the whole list.
// ES: Lector restringido de la lista `packages`, no un analizador YAML; cualquier ambigüedad rechaza toda la lista.
// PT: Leitor restrito da lista `packages`, não um parser YAML; qualquer ambiguidade recusa a lista inteira.
export function pnpmWorkspacePatterns(source) {
  const lines = source.split(/\r?\n/);
  if (lines.length > 20000) return;
  const keys = new Set();
  const items = [];
  let section;
  let block = false;
  let indent;
  for (const line of lines) {
    if (line.length > 8192 || line.includes('\r')) return;
    if (/^[ \t]*(?:#|$)/.test(line)) continue;
    if (/^ *\t/.test(line)) return;
    if (!line.startsWith(' ') && !/^-(?: |$)/.test(line)) {
      const match = topKey.exec(line);
      if (!match || keys.has(match[1])) return;
      section = match[1];
      keys.add(section);
      block = /^(?:#.*)?$/.test((match[2] ?? '').trim());
      if (section === 'packages' && !block) return;
      continue;
    }
    if (section === undefined || line.startsWith('-') && !block) return;
    if (section !== 'packages') continue;
    const item = listItem.exec(line);
    if (!item || (indent ??= item[1].length) !== item[1].length) return;
    items.push(item[3] ?? item[4]);
  }
  const { patterns, unsupported } = workspacePatterns(items);
  if (items.length && !unsupported) return patterns;
}
