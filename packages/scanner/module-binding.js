import ts from 'typescript';
import { unchangedVar } from './var-binding.js';
import { apiClassification } from './crypto-api-catalog.js';

const modules = new Set(['crypto', 'node:crypto', 'jsonwebtoken', 'jws', 'jose', 'crypto-js', 'node-forge',
  'tls', 'node:tls', 'https', 'node:https', 'http2', 'node:http2']);
export const varLibraries = new Set(['jsonwebtoken', 'jose', 'crypto-js', 'node-forge']);
function moduleName(node, allowed) {
  const declaration = ts.findAncestor(node, ts.isImportDeclaration);
  const name = declaration?.moduleSpecifier;
  return name && ts.isStringLiteral(name) && allowed.has(name.text) ? name.text : undefined;
}

export function requireModule(checker, expression, allowed = modules) {
  if (!expression || !ts.isCallExpression(expression) ||
      !ts.isIdentifier(expression.expression) || expression.expression.text !== 'require' ||
      locallyDeclared(checker.getSymbolAtLocation(expression.expression)) ||
      expression.questionDotToken || expression.arguments.length !== 1) return;
  const name = expression.arguments[0];
  if (ts.isStringLiteral(name) && allowed.has(name.text)) return name.text;
}

function commonBinding(checker, declaration, allowed) {
  if (ts.isVariableDeclaration(declaration) && ts.isVariableDeclarationList(declaration.parent)) {
    const library = requireModule(checker, declaration.initializer, allowed);
    if (library && (library === 'jws' || declaration.parent.flags & ts.NodeFlags.Const ||
        (cryptoBinding({ library }) || varLibraries.has(library) || tlsLibrary(library)) && unchangedVar(checker, declaration))) return { library };
  }
  if (ts.isBindingElement(declaration) && !declaration.initializer && !declaration.dotDotDotToken &&
      ts.isObjectBindingPattern(declaration.parent)) {
    const variable = declaration.parent.parent;
    if (!ts.isVariableDeclaration(variable) || !ts.isVariableDeclarationList(variable.parent) ||
        !variable.initializer) return;
    const library = requireModule(checker, variable.initializer, allowed);
    const name = declaration.propertyName ?? declaration.name;
    if (library && (ts.isIdentifier(name) || ts.isStringLiteral(name)) &&
        (variable.parent.flags & ts.NodeFlags.Const ||
          tlsLibrary(library) && unchangedVar(checker, declaration))) return { library, method: name.text };
  }
}

export function importEqualsModule(declaration, allowed = modules) {
  if (!ts.isImportEqualsDeclaration(declaration) || declaration.isTypeOnly ||
      !ts.isExternalModuleReference(declaration.moduleReference)) return;
  const name = declaration.moduleReference.expression;
  if (name && ts.isStringLiteral(name) && allowed.has(name.text)) return name.text;
}

export function importBinding(checker, identifier, allowed = modules) {
  const declaration = checker.getSymbolAtLocation(identifier)?.declarations?.[0];
  if (!declaration) return;
  const external = importEqualsModule(declaration, allowed);
  if (external) return { library: external };
  const library = moduleName(declaration, allowed);
  if (!library) return commonBinding(checker, declaration, allowed);
  if (ts.isImportSpecifier(declaration) && !declaration.isTypeOnly && !declaration.parent.parent.isTypeOnly) {
    return { library, method: (declaration.propertyName ?? declaration.name).text };
  }
  if (ts.isNamespaceImport(declaration) || ts.isImportClause(declaration)) {
    if (ts.findAncestor(declaration, ts.isImportClause)?.isTypeOnly || declaration.isTypeOnly) return;
    return { library };
  }
}

export function memberAccess(expression) {
  if (ts.isPropertyAccessExpression(expression) && !expression.questionDotToken) {
    return { receiver: expression.expression, name: expression.name.text };
  }
  if (ts.isElementAccessExpression(expression) && !expression.questionDotToken &&
      ts.isStringLiteral(expression.argumentExpression)) {
    return { receiver: expression.expression, name: expression.argumentExpression.text };
  }
}

const globalThisDeclarations = new WeakMap();

function hasGlobalThisDeclaration(source) {
  if (globalThisDeclarations.has(source)) return globalThisDeclarations.get(source);
  const pending = [source];
  let visited = 0;
  let found = false;
  while (pending.length) {
    const node = pending.pop();
    if (++visited > 100000) { found = true; break; }
    const parent = node.parent;
    if (ts.isIdentifier(node) && node.text === 'globalThis' && parent?.name === node &&
        (ts.isVariableDeclaration(parent) || ts.isBindingElement(parent) || ts.isParameter(parent) ||
         ts.isFunctionDeclaration(parent) || ts.isFunctionExpression(parent) ||
         ts.isClassDeclaration(parent) || ts.isClassExpression(parent) ||
         ts.isImportClause(parent) || ts.isImportSpecifier(parent) || ts.isNamespaceImport(parent) ||
         ts.isImportEqualsDeclaration(parent) || ts.isEnumDeclaration(parent) || ts.isModuleDeclaration(parent))) {
      found = true;
      break;
    }
    ts.forEachChild(node, child => { pending.push(child); });
  }
  globalThisDeclarations.set(source, found);
  return found;
}

// EN: `declare` variables or functions and `declare global` describe a global value; they create no local one.
// ES: Las variables o funciones `declare` y `declare global` describen un valor global; no crean uno local.
// PT: Variáveis ou funções `declare` e `declare global` descrevem um valor global; elas não criam um valor local.
function describesGlobal(node) {
  const statement = ts.isVariableDeclaration(node) ? node.parent.parent : ts.isFunctionDeclaration(node) && !node.body ? node : undefined;
  return Boolean(statement) && (Boolean(ts.getCombinedModifierFlags(node) & ts.ModifierFlags.Ambient) ||
    Boolean(statement.parent?.parent?.flags & ts.NodeFlags.GlobalAugmentation));
}

// EN: In JavaScript, TypeScript lists writes such as `crypto.x = y` as declarations; they declare no local name.
// ES: En JavaScript, TypeScript lista escrituras como `crypto.x = y` como declaraciones; no declaran un nombre local.
// PT: Em JavaScript, o TypeScript lista escritas como `crypto.x = y` como declarações; elas não declaram um nome local.
export function locallyDeclared(symbol) {
  return Boolean(symbol?.declarations?.some(node => !(ts.isIdentifier(node) || ts.isPropertyAccessExpression(node) ||
    ts.isElementAccessExpression(node) || ts.isBinaryExpression(node) || ts.isCallExpression(node) || describesGlobal(node))));
}

export function unbound(checker, expression, names) {
  if (!ts.isIdentifier(expression) || !names.includes(expression.text) ||
      locallyDeclared(checker.getSymbolAtLocation(expression))) return false;
  // EN: TypeScript may expose a synthetic globalThis symbol without local declarations.
  // ES: TypeScript puede exponer un símbolo globalThis sintético sin declaraciones locales.
  // PT: TypeScript pode expor um símbolo globalThis sintético sem declarações locais.
  return expression.text !== 'globalThis' || !hasGlobalThisDeclaration(expression.getSourceFile());
}

const tlsLibraries = new Set(['tls', 'node:tls', 'https', 'node:https', 'http2', 'node:http2']);

export function tlsLibrary(library) {
  return tlsLibraries.has(library);
}

export function cryptoBinding(binding) {
  return binding?.library === 'crypto' || binding?.library === 'node:crypto';
}

export function dynamicModule(expression) {
  if (!ts.isAwaitExpression(expression) || !ts.isCallExpression(expression.expression)) return;
  const call = expression.expression;
  if (call.expression.kind !== ts.SyntaxKind.ImportKeyword || call.arguments.length !== 1) return;
  const name = call.arguments[0];
  if (ts.isStringLiteral(name) && modules.has(name.text)) return name.text;
}

export function memberBinding(binding, name) {
  if (!binding || ['__proto__', 'prototype', 'constructor'].includes(name)) return;
  if (cryptoBinding(binding) && !binding.method && name === 'webcrypto') return { library: 'webcrypto-root' };
  if (!binding.method && (cryptoBinding(binding) || binding.library === 'webcrypto-root') &&
      name === 'subtle') return { library: 'webcrypto' };
  if (binding.library === 'webcrypto-root' && !binding.method && apiClassification(binding.library, name)) {
    return { ...binding, method: name };
  }
  if (cryptoBinding(binding) && binding.method && apiClassification(binding.library, binding.method + '.' + name)) {
    return { ...binding, method: binding.method + '.' + name };
  }
  if (binding.library === 'node-forge' && ['pki', 'pki.rsa'].includes(binding.method)) return { ...binding, method: binding.method + '.' + name };
  if (!binding.method && binding.library !== 'webcrypto-root') return { ...binding, method: name };
}

export function normalizeBinding(binding) {
  if (cryptoBinding(binding) && binding.method === 'webcrypto') return { library: 'webcrypto-root' };
  if (cryptoBinding(binding) && binding.method === 'subtle') return { library: 'webcrypto' };
  return binding;
}
