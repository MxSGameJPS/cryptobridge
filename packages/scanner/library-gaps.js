import ts from 'typescript';
import { dynamicModule, importBinding, memberAccess, requireModule } from './module-binding.js';
import { erasedExpression, stringLiteralValue } from './ast-values.js';
import { fileRole } from './lexical.js';
import { recordReferences } from './source-resolver.js';

const libraries = new Set(['jsonwebtoken', 'jws', 'jose', 'crypto-js', 'node-forge']);
const jwtErrors = new Set(['JsonWebTokenError', 'TokenExpiredError', 'NotBeforeError']);

function allowed(library, path, invoke, construct) {
  if (path.includes(undefined)) return false;
  const [a, b, c] = path;
  const n = path.length;
  switch (library) {
    case 'jsonwebtoken':
      return n === 1 && (a === 'decode' && invoke && !construct || jwtErrors.has(a) && (!invoke || construct));
    case 'jws':
      return n === 1 && (!construct && (a === 'isValid' || a === 'decode' && invoke) || !invoke && a === 'ALGORITHMS');
    case 'jose':
      return !construct && (n === 1 && invoke && ['decodeJwt', 'decodeProtectedHeader'].includes(a) ||
        n === 2 && a === 'base64url' && ['encode', 'decode'].includes(b)) ||
        a === 'errors' && (!invoke || construct && n === 2) || !invoke && n === 1 && a === 'cryptoRuntime';
    case 'crypto-js':
      return !construct && n === 3 && (['enc', 'format'].includes(a) && ['parse', 'stringify'].includes(c) ||
        a === 'lib' && b === 'WordArray' && c === 'create') ||
        !invoke && n === 2 && ['enc', 'mode', 'pad', 'format'].includes(a);
    case 'node-forge':
      return n >= 2 && ['util', 'asn1'].includes(a) ||
        !construct && n === 2 && a === 'pem' && ['encode', 'decode'].includes(b) ||
        !invoke && n <= 3 && a === 'pki' && b === 'oids';
  }
}

function member(node) {
  if (ts.isPropertyAccessExpression(node)) return [node.expression, node.name.text];
  if (ts.isElementAccessExpression(node)) return [node.expression,
    stringLiteralValue(node.argumentExpression)];
}

function bindingKey(element) {
  const key = element.propertyName ?? element.name;
  return ts.isIdentifier(key) ? key.text : stringLiteralValue(ts.isComputedPropertyName(key) ? key.expression : key);
}

function reference(checker, node) {
  const parent = node.parent;
  if (ts.isShorthandPropertyAssignment(parent)) return checker.getShorthandAssignmentValueSymbol(parent);
  if (ts.isExportSpecifier(parent) && (parent.propertyName ?? parent.name) === node) {
    if (!parent.isTypeOnly && !parent.parent.parent.isTypeOnly) return checker.getExportSpecifierLocalTargetSymbol(parent);
    return;
  }
  if (parent.name !== node && parent.propertyName !== node) return checker.getSymbolAtLocation(node);
}

export function libraryGaps(context, file, source, safeAlias, singleUseBuilder, names) {
  if (!/jsonwebtoken|jws|jose|crypto-js|node-forge|\\/.test(source) || fileRole(file) === 'declaration') return;
  const { checker } = context;
  const imports = new WeakMap();
  const covered = new WeakSet();
  const ignored = new WeakSet();
  const candidates = [];

  function origin(node, depth = 0) {
    if (!node || depth >= 8) return;
    if (erasedExpression(node)) return origin(node.expression, depth + 1);
    const library = requireModule(checker, node) ?? dynamicModule(node);
    if (libraries.has(library)) return { library, path: [] };
    const access = member(node);
    if (access) {
      const base = origin(access[0], depth + 1);
      if (base) return { library: base.library, path: [...base.path, access[1]] };
      return;
    }
    if (!ts.isIdentifier(node)) return;
    const symbol = reference(checker, node);
    const declaration = symbol?.declarations?.[0];
    if (!declaration || declaration.name === node) return;
    if (!imports.has(declaration)) imports.set(declaration, importBinding(checker, declaration.name ?? node));
    const binding = imports.get(declaration);
    if (libraries.has(binding?.library)) return {
      library: binding.library, path: binding.method && binding.method !== 'default' ? [binding.method] : []
    };
    if (symbol.declarations.length !== 1) return;
    let alias = declaration;
    const path = [];
    while (ts.isBindingElement(alias) && ts.isObjectBindingPattern(alias.parent)) {
      if (++depth >= 8 || alias.dotDotDotToken) return;
      path.unshift(bindingKey(alias));
      alias = alias.parent.parent;
    }
    if (!ts.isVariableDeclaration(alias) || !ts.isVariableDeclarationList(alias.parent) ||
        !(alias.parent.flags & ts.NodeFlags.Const) || alias.getStart() >= node.getStart()) return;
    const base = origin(alias.initializer, depth + 1);
    if (base) return { library: base.library, path: [...base.path, ...path] };
  }

  // EN: Coverage follows actual emitted calls, not a duplicate operation catalogue.
  // ES: La cobertura sigue las llamadas emitidas, no un catálogo duplicado.
  // PT: A cobertura segue as chamadas emitidas, não um catálogo duplicado.
  function read(node, binding) {
    if (!libraries.has(binding.library)) return;
    covered.add(node);
    if (binding.library !== 'jose' || !binding.method.includes('.')) return;
    if (binding.construct) {
      covered.add(binding.construct);
      return;
    }
    let receiver = memberAccess(node.expression)?.receiver;
    for (let depth = 0; receiver && depth <= 8; depth++) {
      if (ts.isNewExpression(receiver)) {
        covered.add(receiver);
        return;
      }
      if (erasedExpression(receiver)) receiver = receiver.expression;
      else if (ts.isIdentifier(receiver)) receiver = singleUseBuilder(context, receiver);
      else if (ts.isCallExpression(receiver)) receiver = memberAccess(receiver.expression)?.receiver;
      else return;
    }
  }

  function observe(node) {
    if (ignored.has(node.parent) || ts.isTypeNode(node) ||
        ts.isModuleDeclaration(node) && node.modifiers?.some(m => m.kind === ts.SyntaxKind.DeclareKeyword)) {
      ignored.add(node);
      return;
    }
    if (ts.isIdentifier(node) || ts.isCallExpression(node) || ts.isAwaitExpression(node)) candidates.push(node);
  }

  function selectedMembers(library, path, pattern, depth = 0) {
    if (depth >= 8 || !ts.isObjectBindingPattern(pattern)) return false;
    return pattern.elements.every(element => {
      const key = bindingKey(element);
      if (element.dotDotDotToken || key === undefined) return false;
      const selected = [...path, key];
      if (ts.isObjectBindingPattern(element.name)) return selectedMembers(library, selected, element.name, depth + 1);
      return ts.isIdentifier(element.name) && (allowed(library, selected, false, false) || !path.length ||
        recordReferences(context)?.get(checker.getSymbolAtLocation(element.name))?.length > 1);
    });
  }

  function visit(node) {
    const bound = origin(node);
    if (!bound || names.has(bound.library)) return;
    const { library, path } = bound;
    let use = node;
    for (let depth = 0; depth < 8; depth++) {
      const parent = use.parent;
      const access = member(parent);
      if (access?.[0] === use) path.push(access[1]);
      else if (!erasedExpression(parent) || parent.expression !== use) break;
      use = parent;
      if (depth === 7) { names.add(library); return; }
    }
    const parent = use.parent;
    if (ts.isVariableDeclaration(parent) && parent.initializer === use && !ts.isIdentifier(parent.name)) {
      if (!(parent.parent.flags & ts.NodeFlags.Const)) { names.add(library); return; }
      if (ts.isObjectBindingPattern(parent.name)) {
        if (!selectedMembers(library, path, parent.name)) names.add(library);
        return;
      }
    }
    if (!path.length) return;
    const construct = ts.isNewExpression(parent) && parent.expression === use;
    const invoke = construct || ts.isCallExpression(parent) && parent.expression === use ||
      ts.isTaggedTemplateExpression(parent) && parent.tag === use;
    if (invoke && covered.has(parent) || allowed(library, path, invoke, construct)) return;
    if (!invoke && ts.isVariableDeclaration(parent) && parent.initializer === use && safeAlias(parent)) return;
    names.add(library);
  }

  function finish() {
    for (let index = 0; index < candidates.length; index++) {
      if ((index & 255) === 0 && context.lookup?.expired?.()) return;
      visit(candidates[index]);
    }
  }
  return { read, observe, finish };
}
