import ts from 'typescript';
import { rules } from './rules.js';

export function fileRole(file, kind) {
  if (kind === 'configuration') return 'configuration';
  if (kind === 'source-format') return 'markup';
  if (/\.d\.(?:ts|mts|cts)$/i.test(file)) return 'declaration';
  if (/(?:^|\/)(?:test|tests|__tests__|fixtures|__fixtures__)(?:\/|$)/i.test(file) ||
      /\.(?:test|spec)\.(?:[cm]?js|jsx|[cm]?ts|tsx)$/i.test(file)) return 'test';
  return 'source';
}

export function lexicalFindings(file, source, limit, role, expired = () => false) {
  const patterns = rules.map(({ algorithm, pattern }) => ({
    algorithm, pattern: new RegExp(pattern.source, pattern.flags + 'g')
  }));
  const findings = [];
  let line = 0;
  let offset = 0;
  const endings = /\r\n|[\n\r\u2028\u2029]/g;
  let ending;
  do {
    ending = endings.exec(source);
    const text = source.slice(offset, ending?.index ?? source.length);
    line++;
    if ((line & 127) === 0 && expired()) return { findings, truncated: true, reason: 'time-limit' };
    for (const { algorithm, pattern } of patterns) {
      pattern.lastIndex = 0;
      let match;
      while ((match = pattern.exec(text))) {
        if (findings.length >= limit) return { findings, truncated: true };
        findings.push({
          file, line, column: match.index + 1, algorithm, confidence: 'lexical',
          context: 'unknown', fileRole: role, offset: offset + match.index
        });
      }
    }
    offset = ending ? endings.lastIndex : source.length;
  } while (ending);
  return { findings, truncated: false };
}

export function classifyFindings(source, parsed, findings, expired = () => false) {
  if (!parsed || !findings.length) return;
  findings.sort((a, b) => a.offset - b.offset);
  function mark(start, end, kind) {
    if (start >= end) return;
    let low = 0;
    let high = findings.length;
    while (low < high) {
      const mid = (low + high) >>> 1;
      if (findings[mid].offset < start) low = mid + 1;
      else high = mid;
    }
    for (let i = low; i < findings.length && findings[i].offset < end; i++) {
      if (kind === 'comment' || findings[i].context === 'unknown') findings[i].context = kind;
    }
  }

  const pending = [parsed];
  const leading = new Set();
  const trailing = new Set();
  let visited = 0;
  while (pending.length) {
    if (++visited > 100000 || ((visited & 255) === 0 && expired())) return;
    const node = pending.pop();
    if (!leading.has(node.pos)) {
      leading.add(node.pos);
      for (const range of ts.getLeadingCommentRanges(source, node.pos) ?? []) {
        mark(range.pos, range.end, 'comment');
      }
    }
    if (!trailing.has(node.end)) {
      trailing.add(node.end);
      for (const range of ts.getTrailingCommentRanges(source, node.end) ?? []) {
        mark(range.pos, range.end, 'comment');
      }
    }
    if (ts.isStringLiteral(node) || ts.isNoSubstitutionTemplateLiteral(node) ||
        ts.isTemplateHead(node) || ts.isTemplateMiddle(node) || ts.isTemplateTail(node) ||
        ts.isJsxText(node)) {
      mark(node.getStart(parsed), node.end, 'string');
    } else if (ts.isIdentifier(node)) {
      mark(node.getStart(parsed), node.end, 'identifier');
    }
    ts.forEachChild(node, child => { pending.push(child); });
  }
  for (const finding of findings) {
    if (finding.context === 'unknown') finding.context = 'code';
  }
}

const literalRules = rules.filter(rule => rule.algorithm !== 'none').map(({ algorithm, pattern }) => ({
  algorithm, exact: new RegExp('^(?:' + pattern.source + ')$', pattern.flags), raw: pattern
}));

export function escapedLiteralFindings(file, source, parsed, limit, role, expired = () => false) {
  const findings = [];
  if (!parsed) return { findings, truncated: false };
  const pending = [parsed];
  let visited = 0;
  while (pending.length) {
    if (++visited > 100000) return { findings, truncated: true, reason: 'node-limit' };
    if ((visited & 255) === 0 && expired()) return { findings, truncated: true, reason: 'time-limit' };
    const node = pending.pop();
    if ((ts.isStringLiteral(node) || ts.isNoSubstitutionTemplateLiteral(node)) &&
        !ts.isTaggedTemplateExpression(node.parent) && !ts.isJsxAttribute(node.parent) &&
        node.text.length > 0 && node.text.length <= 128) {
      const start = node.getStart(parsed);
      if (node.end - start <= 1024) {
        const raw = source.slice(start + 1, node.end - 1);
        if (/\\(?:u|x)/.test(raw) && raw !== node.text) {
          for (const { algorithm, exact, raw: pattern } of literalRules) {
            if (!exact.test(node.text) || pattern.test(raw)) continue;
            if (findings.length >= limit) return { findings, truncated: true, reason: 'finding-limit' };
            const pos = parsed.getLineAndCharacterOfPosition(start + 1);
            findings.push({ file, line: pos.line + 1, column: pos.character + 1, algorithm,
              confidence: 'lexical', context: 'string', fileRole: role, offset: start + 1 });
          }
        }
      }
    }
    const children = [];
    ts.forEachChild(node, child => { children.push(child); });
    for (let i = children.length - 1; i >= 0; i--) pending.push(children[i]);
  }
  return { findings, truncated: false };
}
