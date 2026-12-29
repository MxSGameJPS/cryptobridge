import ts from 'typescript';
import { posix } from 'node:path';
import { createHash } from 'node:crypto';
import { publicSpkiType } from './public-key-metadata.js';
import { commonjsTarget } from './commonjs-literal.js';
import { memberAccess } from './module-binding.js';
import { markSharedScript } from './var-binding.js';
import { stringLiteralValue, unwrapKeyExpression } from './ast-values.js';

function exportedConstant(context, name) {
  const { parsed, checker } = context;
  const symbol = checker.getSymbolAtLocation(parsed);
  if (!symbol) return;
  const exported = checker.getExportsOfModule(symbol).find(item => item.name === name);
  const declarations = exported?.declarations;
  const declaration = declarations?.length === 1 ? declarations[0] : undefined;
  if (!declaration || !ts.isVariableDeclaration(declaration) ||
      !ts.isIdentifier(declaration.name) ||
      !ts.isVariableDeclarationList(declaration.parent) ||
      !(declaration.parent.flags & ts.NodeFlags.Const) ||
      !ts.isVariableStatement(declaration.parent.parent) ||
      declaration.parent.parent.parent !== parsed ||
      !declaration.parent.parent.modifiers?.some(modifier => modifier.kind === ts.SyntaxKind.ExportKeyword)) return;
  return declaration.initializer;
}

const sourceExtensions = ['.js', '.jsx', '.mjs', '.cjs', '.ts', '.tsx', '.mts', '.cts'];

function relativeSourceTarget(file, specifier, lookup) {
  if (!specifier || !ts.isStringLiteral(specifier) ||
      !/^\.\.?\//.test(specifier.text) ||
      /[\\?#]/.test(specifier.text)) return;
  const target = posix.normalize(posix.join(posix.dirname(file), specifier.text));
  if (target === '..' || target.startsWith('../') || posix.isAbsolute(target)) return;
  if (sourceExtensions.includes(posix.extname(target).toLowerCase())) {
    return lookup?.typescriptTarget?.(file, target) ?? target;
  }
  if (posix.extname(target) || target === '.' || target.endsWith('/')) return;
  return lookup?.extensionlessTarget?.(target);
}

export function importedConstant(declaration, file, lookup, reexportKind = 'literal') {
  if (!lookup || !ts.isImportSpecifier(declaration) || declaration.isTypeOnly ||
      declaration.parent.parent.isTypeOnly) return;
  const statement = ts.findAncestor(declaration, ts.isImportDeclaration);
  const target = relativeSourceTarget(file, statement?.moduleSpecifier, lookup);
  if (!target) return;
  const name = (declaration.propertyName ?? declaration.name).text;
  if (lookup.exported) return lookup.exported(target, name, new Set(), reexportKind);
  const context = lookup(target);
  if (!context) return;
  const initializer = exportedConstant(context, name);
  if (initializer) return { context, initializer, target };
}

function namedReexport(context, name) {
  const matches = [];
  for (const statement of context.parsed.statements) {
    if (!ts.isExportDeclaration(statement) || statement.isTypeOnly ||
        !statement.exportClause || !ts.isNamedExports(statement.exportClause)) continue;
    for (const item of statement.exportClause.elements) {
      if (item.isTypeOnly || item.name.text !== name) continue;
      const target = relativeSourceTarget(context.file, statement.moduleSpecifier, context.lookup);
      matches.push({ target,
        name: (item.propertyName ?? item.name).text });
    }
  }
  return matches.length === 1 && matches[0].target ? matches[0] : undefined;
}

export function recordReferences(context) {
  if (context.recordReferences !== undefined) return context.recordReferences;
  const references = new Map();
  const pending = [context.parsed];
  let visited = 0;
  while (pending.length) {
    const node = pending.pop();
    if (++visited > 100000 || ts.isWithStatement(node) ||
        (ts.isIdentifier(node) && node.text === 'eval')) {
      context.recordReferences = null;
      return null;
    }
    if (ts.isIdentifier(node)) {
      let symbol;
      if (ts.isExportSpecifier(node.parent) && (node.parent.propertyName ?? node.parent.name) === node) {
        symbol = context.checker.getExportSpecifierLocalTargetSymbol(node.parent);
      } else {
        symbol = ts.isShorthandPropertyAssignment(node.parent) && node.parent.name === node
          ? context.checker.getShorthandAssignmentValueSymbol(node.parent)
          : context.checker.getSymbolAtLocation(node);
      }
      if (symbol) {
        if (!references.has(symbol)) references.set(symbol, []);
        references.get(symbol).push(node);
      }
    }
    ts.forEachChild(node, child => { pending.push(child); });
  }
  context.recordReferences = references;
  return references;
}

export function createContext(file, source, lookup) {
  const extension = file.split('.').pop().toLowerCase();
  const filename = 'input.' + (['vue', 'svelte', 'astro', 'html', 'htm'].includes(extension) ? 'ts' : extension);
  const parsed = ts.createSourceFile(filename, source, ts.ScriptTarget.Latest, true);
  if (parsed.parseDiagnostics.length) return null;
  if (['html', 'htm'].includes(extension)) markSharedScript(parsed);

  const options = { allowJs: true, noLib: true, noResolve: true, types: [], target: ts.ScriptTarget.Latest };
  const host = {
    getSourceFile: name => name === filename ? parsed : undefined,
    getDefaultLibFileName: () => '',
    writeFile() {},
    getCurrentDirectory: () => '',
    getDirectories: () => [],
    fileExists: name => name === filename,
    readFile: name => name === filename ? source : undefined,
    getCanonicalFileName: name => name,
    useCaseSensitiveFileNames: () => true,
    getNewLine: () => '\n'
  };
  const program = ts.createProgram([filename], options, host);
  return { file, parsed, checker: program.getTypeChecker(), lookup };
}

export function createSourceResolver(sources, expired = () => false, directories) {
  const cache = new Map();
  const literals = new Map();
  const publicSpkiMemo = new Map();
  const stats = { contextsBuilt: 0, contextHits: 0, literalHits: 0, literalEntries: 0, peakCachedContexts: 0,
    publicSpkiAttempts: 0, publicSpkiContextLimitHits: 0, publicSpkiScanLimitHits: 0,
    publicSpkiParserCalls: 0, publicSpkiMemoHits: 0, publicSpkiMemoEntries: 0 };
  let cachedBytes = 0;

  function lookup(file) {
    if (!sources.has(file) || expired()) return;
    if (cache.has(file)) {
      const entry = cache.get(file);
      cache.delete(file);
      cache.set(file, entry);
      stats.contextHits++;
      return entry.context;
    }
    const source = sources.get(file);
    const bytes = Buffer.byteLength(source, 'utf8');
    stats.contextsBuilt++;
    const context = createContext(file, source, lookup);
    while (cache.size >= 16 || cachedBytes + bytes > 4 * 1024 * 1024) {
      const oldest = cache.keys().next().value;
      if (oldest === undefined) break;
      cachedBytes -= cache.get(oldest).bytes;
      cache.delete(oldest);
    }
    if (bytes <= 4 * 1024 * 1024) {
      cache.set(file, { context, bytes });
      cachedBytes += bytes;
      stats.peakCachedContexts = Math.max(stats.peakCachedContexts, cache.size);
    }
    return context;
  }

  lookup.commonjsTarget = (file, specifier) => expired() ? undefined : commonjsTarget(file, specifier, sources, directories);
  lookup.extensionlessTarget = target => {
    const names = directories?.get(posix.dirname(target));
    const folder = directories?.get(target);
    if (directories && (!names || names.has(posix.basename(target).toLowerCase()) && !folder ||
        folder?.has('package.json') || folder?.has('index'))) return;
    let found;
    for (const base of [target, target + '/index']) {
      const entries = base === target ? names : folder;
      for (const extension of sourceExtensions) {
        if (expired()) return;
        const candidate = base + extension;
        if (!sources.has(candidate)) {
          if (entries?.has(posix.basename(candidate).toLowerCase())) return;
          continue;
        }
        if (found) return;
        found = candidate;
      }
    }
    return found;
  };
  lookup.typescriptTarget = (file, target) => {
    if (!/\.(?:ts|tsx|mts|cts)$/i.test(file) || sources.has(target)) return target;
    const extensions = /\.js$/i.test(target) ? ['.ts', '.tsx'] :
      /\.mjs$/i.test(target) ? ['.mts'] : /\.cjs$/i.test(target) ? ['.cts'] : [];
    const candidates = extensions.map(extension => target.replace(/\.[^.]+$/, extension))
      .filter(candidate => sources.has(candidate));
    return candidates.length === 1 ? candidates[0] : target;
  };
  lookup.exported = (target, name, trail = new Set(), reexportKind = 'literal') => {
    const id = JSON.stringify([target, name]);
    if (expired() || trail.size >= 8 || trail.has(id)) return;
    trail.add(id);
    const memo = literals.get(target);
    if (memo?.has(name)) {
      stats.literalHits++;
      return { literal: memo.get(name), target };
    }
    const context = lookup(target);
    if (!context) return;
    const initializer = exportedConstant(context, name);
    if (!initializer) {
      const forwarded = namedReexport(context, name);
      if (!forwarded) return;
      if (reexportKind === 'key' && !recordReferences(context)) return;
      const resolved = lookup.exported(forwarded.target, forwarded.name, trail, reexportKind);
      if (!resolved) return;
      if (!Object.hasOwn(resolved, 'literal')) {
        const initializer = unwrapKeyExpression(resolved.initializer);
        const member = initializer && memberAccess(initializer);
        const supported = reexportKind === 'factory' && initializer && ts.isArrowFunction(initializer) ||
          reexportKind === 'key' && member && ['privateKey', 'publicKey'].includes(member.name) &&
            ts.isCallExpression(member.receiver);
        if (!supported) return;
      }
      return { ...resolved, sources: [target, ...(resolved.sources ?? [])] };
    }
    const literal = stringLiteralValue(initializer);
    if (literal !== undefined && name.length <= 128) {
      if (stats.literalEntries < 20000) {
        const entries = memo ?? new Map();
        if (!memo) literals.set(target, entries);
        entries.set(name, literal);
        stats.literalEntries++;
      }
      return { literal, target };
    }
    return { context, initializer, target };
  };
  lookup.notePublicSpkiLimit = () => { stats.publicSpkiContextLimitHits++; };
  lookup.reservePublicSpkiAttempt = () => {
    if (stats.publicSpkiAttempts >= 4096) {
      stats.publicSpkiScanLimitHits++;
      return false;
    }
    stats.publicSpkiAttempts++;
    return true;
  };
  lookup.memoPublicSpki = (literal, encoding) => {
    const digest = createHash('sha256').update(encoding).update('\0').update(literal, 'utf16le').digest('hex');
    if (publicSpkiMemo.has(digest)) {
      stats.publicSpkiMemoHits++;
      return publicSpkiMemo.get(digest);
    }
    stats.publicSpkiParserCalls++;
    const type = publicSpkiType(literal, encoding);
    if (publicSpkiMemo.size >= 256) publicSpkiMemo.delete(publicSpkiMemo.keys().next().value);
    publicSpkiMemo.set(digest, type);
    stats.publicSpkiMemoEntries = publicSpkiMemo.size;
    return type;
  };
  lookup.expired = expired;
  lookup.statistics = () => ({ ...stats });
  return lookup;
}
