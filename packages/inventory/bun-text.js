import ts from 'typescript';
import { safeLocation } from './workspaces.js';

const locator = /^((?:@[a-z0-9._-]+\/)?[a-z0-9._-]+)@((?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?)$/;
const kinds = ts.SyntaxKind;
const punctuation = new Set([kinds.OpenBraceToken, kinds.CloseBraceToken, kinds.OpenBracketToken,
  kinds.CloseBracketToken, kinds.ColonToken, kinds.CommaToken, kinds.MinusToken,
  kinds.TrueKeyword, kinds.FalseKeyword, kinds.NullKeyword]);

function parseJsonc(source) {
  if (Buffer.byteLength(source, 'utf8') > 8 * 1024 * 1024) throw new Error('Bun lockfile byte limit');
  let invalid = false;
  const scanner = ts.createScanner(ts.ScriptTarget.Latest, true, ts.LanguageVariant.Standard, source, () => { invalid = true; });
  let depth = 0;
  let tokens = 0;
  for (let kind = scanner.scan(); kind !== kinds.EndOfFileToken; kind = scanner.scan()) {
    if (invalid) throw new Error('Invalid Bun lockfile token');
    if (++tokens > 400000) throw new Error('Bun lockfile token limit');
    if (kind === kinds.OpenBraceToken || kind === kinds.OpenBracketToken) {
      if (++depth > 64) throw new Error('Bun lockfile nesting limit');
    } else if (kind === kinds.CloseBraceToken || kind === kinds.CloseBracketToken) {
      if (--depth < 0) throw new Error('Invalid Bun lockfile nesting');
    } else if (kind === kinds.StringLiteral) {
      JSON.parse(scanner.getTokenText());
    } else if (kind === kinds.NumericLiteral) {
      if (!/^(?:0|[1-9]\d*)(?:\.\d+)?(?:[eE][+-]?\d+)?$/.test(scanner.getTokenText())) throw new Error('Invalid Bun lockfile number');
    } else if (!punctuation.has(kind)) {
      throw new Error('Invalid Bun lockfile token');
    }
  }
  if (invalid || depth !== 0) throw new Error('Invalid Bun lockfile token');
  const parsed = ts.parseJsonText('bun.lock.json', source);
  if (parsed.parseDiagnostics.length || parsed.statements.length !== 1 ||
      !ts.isExpressionStatement(parsed.statements[0])) throw new Error('Invalid Bun lockfile structure');
  const root = parsed.statements[0].expression;
  const queue = [root];
  for (let i = 0; i < queue.length; i++) {
    const node = queue[i];
    if (ts.isObjectLiteralExpression(node)) {
      const names = new Set();
      for (const property of node.properties) {
        if (!ts.isPropertyAssignment(property) || !ts.isStringLiteral(property.name) ||
            names.has(property.name.text)) throw new Error('Invalid or duplicate Bun lockfile property');
        names.add(property.name.text);
        queue.push(property.initializer);
      }
    } else if (ts.isArrayLiteralExpression(node)) {
      for (const item of node.elements) queue.push(item);
    } else if (ts.isStringLiteral(node) || ts.isNumericLiteral(node) ||
      [kinds.TrueKeyword, kinds.FalseKeyword, kinds.NullKeyword].includes(node.kind)) {
      continue;
    } else if (!ts.isPrefixUnaryExpression(node) || node.operator !== kinds.MinusToken || !ts.isNumericLiteral(node.operand)) {
      throw new Error('Invalid Bun lockfile value');
    }
  }
  return { root, parsed };
}

function field(object, name) {
  return object.properties.find(item => item.name.text === name)?.initializer;
}

function canonicalSha512(value) {
  if (!/^sha512-[A-Za-z0-9+/]{86}==$/.test(value)) return false;
  const encoded = value.slice(7);
  return Buffer.from(encoded, 'base64').toString('base64') === encoded;
}

export function readBunText(source, known) {
  const { root, parsed } = parseJsonc(source);
  if (!ts.isObjectLiteralExpression(root)) return undefined;
  const version = field(root, 'lockfileVersion');
  const mapping = field(root, 'packages');
  const versionLiteral = version && ts.isNumericLiteral(version) ? version.getText(parsed) : undefined;
  if (!['1', '2'].includes(versionLiteral) || !mapping || !ts.isObjectLiteralExpression(mapping)) return undefined;
  if (mapping.properties.length > 20000) throw new Error('Bun lockfile package limit');
  const packages = new Map();
  const records = new Map();
  for (const property of mapping.properties) {
    const key = property.name.text;
    const tuple = property.initializer;
    records.set(key, null);
    if (!safeLocation(key) || !ts.isArrayLiteralExpression(tuple) || tuple.elements.length !== 4) continue;
    const [resolution, registry, info, integrity] = tuple.elements;
    if (!ts.isStringLiteral(resolution) || !ts.isStringLiteral(registry) ||
        !ts.isObjectLiteralExpression(info) || !ts.isStringLiteral(integrity)) continue;
    if (versionLiteral === '2' && (registry.text !== '' || !canonicalSha512(integrity.text))) continue;
    const match = locator.exec(resolution.text);
    if (!match || match[2].length > 100) continue;
    const [name, exact] = [match[1], match[2]];
    if (key !== name && !key.endsWith('/' + name)) continue;
    records.set(key, { name, version: exact, info, origin: registry.text });
    if (!known.has(name)) continue;
    packages.set(name + '@' + exact, { name, version: exact, file: 'bun.lock', status: 'review-usage' });
  }
  const evidence = [...packages.values()].sort((a, b) => {
    const left = a.name + '@' + a.version;
    const right = b.name + '@' + b.version;
    return left < right ? -1 : left > right ? 1 : 0;
  });
  const config = field(root, 'configVersion');
  const configVersionLiteral = config && ts.isNumericLiteral(config) ? config.getText(parsed) : undefined;
  return { root, parsed, records, packages: evidence, configVersionLiteral, versionLiteral };
}

export function bunTextPackages(source, known) {
  return readBunText(source, known)?.packages;
}
