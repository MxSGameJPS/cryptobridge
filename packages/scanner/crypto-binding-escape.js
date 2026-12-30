import ts from 'typescript';
import { cryptoBinding, dynamicModule, importBinding, locallyDeclared, normalizeBinding, requireModule, unbound, varLibraries } from './module-binding.js';
import { unchangedVar } from './var-binding.js';
import { promisifiedArgument } from './binding-flow.js';

function member(node) {
  if (ts.isPropertyAccessExpression(node)) return { receiver: node.expression, name: node.name.text };
  if (ts.isElementAccessExpression(node)) return {
    receiver: node.expression,
    name: ts.isStringLiteral(node.argumentExpression) ? node.argumentExpression.text : undefined
  };
}

const bindingCache = new WeakMap();
const randomFunctions = new Set(['randomBytes', 'randomUUID']);

function cachedBinding(checker, declaration, node) {
  if (!declaration) return normalizeBinding(importBinding(checker, node));
  if (!bindingCache.has(declaration)) {
    bindingCache.set(declaration, normalizeBinding(importBinding(checker, declaration.name ?? node)));
  }
  return bindingCache.get(declaration);
}

function exportedConst(declaration) {
  return ts.isVariableDeclaration(declaration) && ts.isVariableDeclarationList(declaration.parent) &&
    Boolean(declaration.parent.flags & ts.NodeFlags.Const) && ts.isVariableStatement(declaration.parent.parent) &&
    declaration.parent.parent.modifiers?.some(modifier => modifier.kind === ts.SyntaxKind.ExportKeyword);
}

function exportedRandomReference(node, binding) {
  if (!cryptoBinding(binding) || !randomFunctions.has(binding.method)) return false;
  const parent = node.parent;
  if (exportedConst(parent) && parent.initializer === node) return true;
  if (!(ts.isPropertyAssignment(parent) && parent.initializer === node ||
        ts.isShorthandPropertyAssignment(parent) && parent.name === node)) return false;
  const object = parent.parent;
  return ts.isObjectLiteralExpression(object) && exportedConst(object.parent) &&
    object.parent.initializer === object;
}

function trackedBinding(context, node) {
  const { checker } = context;
  if (ts.isIdentifier(node)) {
    const parent = node.parent;
    const shorthand = ts.isShorthandPropertyAssignment(parent) && parent.name === node;
    const exported = ts.isExportSpecifier(parent) && (parent.propertyName ?? parent.name) === node;
    if (!shorthand && !exported && (parent.name === node || parent.propertyName === node)) return;
    const symbol = shorthand ? checker.getShorthandAssignmentValueSymbol(parent)
      : exported ? checker.getExportSpecifierLocalTargetSymbol(parent) : checker.getSymbolAtLocation(node);
    const declaration = symbol?.declarations?.[0];
    if (declaration?.name === node) return;
    const binding = cachedBinding(checker, declaration, node);
    if (cryptoBinding(binding) || ['webcrypto', 'webcrypto-root', 'jws'].includes(binding?.library)) return binding;
    if (node.text === 'crypto' && !locallyDeclared(symbol)) return { library: 'webcrypto-root' };
    return;
  }
  const access = member(node);
  if (access?.name === 'crypto' && unbound(checker, access.receiver, ['globalThis', 'window', 'self', 'global'])) {
    return { library: 'webcrypto-root' };
  }
  const library = requireModule(checker, node) ?? dynamicModule(node);
  if (['crypto', 'node:crypto', 'jws'].includes(library)) return { library };
}

function resolvedDeclaration(checker, declaration) {
  if (!ts.isVariableDeclarationList(declaration.parent)) return false;
  const constant = Boolean(declaration.parent.flags & ts.NodeFlags.Const);
  if (ts.isIdentifier(declaration.name)) return constant || unchangedVar(checker, declaration);
  return constant && ts.isObjectBindingPattern(declaration.name) && declaration.name.elements.every(element => {
    const name = element.propertyName ?? element.name;
    return !element.initializer && !element.dotDotDotToken && ts.isIdentifier(element.name) &&
      (ts.isIdentifier(name) || ts.isStringLiteral(name));
  });
}

// EN: A used require of these libraries in a form that is not read is coverage uncertainty.
// ES: Un require usado de estas bibliotecas en una forma no leída implica incertidumbre de cobertura.
// PT: Um require usado dessas bibliotecas numa forma não lida indica incerteza de cobertura.
function unresolvedLibraryRequire(context, node, safeAlias) {
  if (!ts.isCallExpression(node) || !varLibraries.has(requireModule(context.checker, node))) return false;
  let use = node;
  let last;
  for (let depth = 0; use.parent; depth++) {
    const access = member(use.parent);
    if (access?.receiver === use) {
      if (access.name === undefined || use.parent.questionDotToken) return true;
      last = access.name;
    } else if (!(ts.isParenthesizedExpression(use.parent) && use.parent.expression === use)) break;
    if (depth >= 8) return true;
    use = use.parent;
  }
  const parent = use.parent;
  if (ts.isExpressionStatement(parent) || ts.isTypeOfExpression(parent) || ts.isBinaryExpression(parent) &&
      parent.operatorToken.kind === ts.SyntaxKind.InstanceOfKeyword && parent.right === use) return false;
  if ((ts.isCallExpression(parent) || ts.isNewExpression(parent)) && parent.expression === use) {
    return Boolean(parent.questionDotToken || !last || ['bind', 'call', 'apply'].includes(last));
  }
  if (ts.isVariableDeclaration(parent) && parent.initializer === use) {
    return use === node ? !resolvedDeclaration(context.checker, parent) : !safeAlias(parent);
  }
  return true;
}

export function hasEscapedCryptoBinding(context, node, safeAlias) {
  const binding = trackedBinding(context, node);
  if (!binding) return unresolvedLibraryRequire(context, node, safeAlias);
  if (binding.method === 'constants') return false;
  for (let parent = node.parent; parent && !ts.isStatement(parent); parent = parent.parent) {
    if (ts.isTypeNode(parent)) return false;
  }

  let use = node;
  let last = binding.method;
  let optional = false;
  let depth = 0;
  while (use.parent) {
    const access = member(use.parent);
    if (access?.receiver === use) {
      if (++depth > 8 || access.name === undefined) return true;
      if (depth === 1 && cryptoBinding(binding) && !binding.method && access.name === 'constants') return false;
      optional ||= Boolean(use.parent.questionDotToken);
      last = access.name;
      use = use.parent;
    } else if (ts.isParenthesizedExpression(use.parent) && use.parent.expression === use) {
      if (++depth > 8) return true;
      use = use.parent;
    } else break;
  }
  const parent = use.parent;
  if (!parent) return true;
  if (ts.isTypeOfExpression(parent) || ts.isBinaryExpression(parent) &&
      parent.operatorToken.kind === ts.SyntaxKind.InstanceOfKeyword && parent.right === use) return false;
  // EN: An escaped handle is coverage uncertainty, never a fabricated operation.
  // ES: Una referencia escapada implica incertidumbre de cobertura, nunca una operación inventada.
  // PT: Uma referência que escapa indica incerteza de cobertura, nunca uma operação inventada.
  if (optional) return true;
  if (promisifiedArgument(context, use)) return false;
  if (use === node && exportedRandomReference(node, binding)) return false;
  if ((ts.isCallExpression(parent) || ts.isNewExpression(parent)) && parent.expression === use) {
    return Boolean(parent.questionDotToken || ['bind', 'call', 'apply'].includes(last) || !last);
  }
  if (ts.isVariableDeclaration(parent) && parent.initializer === use) return !safeAlias(parent);
  return true;
}
