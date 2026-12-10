import ts from 'typescript';

const modules = new Set(['crypto', 'node:crypto', 'jsonwebtoken', 'jose', 'crypto-js', 'node-forge']);
function moduleName(node) {
  const declaration = ts.findAncestor(node, ts.isImportDeclaration);
  const name = declaration?.moduleSpecifier;
  return name && ts.isStringLiteral(name) && modules.has(name.text) ? name.text : undefined;
}

export function requireModule(checker, expression) {
  if (!expression || !ts.isCallExpression(expression) ||
      !ts.isIdentifier(expression.expression) || expression.expression.text !== 'require' ||
      checker.getSymbolAtLocation(expression.expression)?.declarations?.length ||
      expression.questionDotToken || expression.arguments.length !== 1) return;
  const name = expression.arguments[0];
  if (ts.isStringLiteral(name) && modules.has(name.text)) return name.text;
}

function commonBinding(checker, declaration) {
  if (ts.isVariableDeclaration(declaration) && ts.isVariableDeclarationList(declaration.parent) &&
      (declaration.parent.flags & ts.NodeFlags.Const)) {
    const library = requireModule(checker, declaration.initializer);
    if (library) return { library };
  }
  if (ts.isBindingElement(declaration) && !declaration.initializer && !declaration.dotDotDotToken &&
      ts.isObjectBindingPattern(declaration.parent)) {
    const variable = declaration.parent.parent;
    if (!ts.isVariableDeclaration(variable) || !ts.isVariableDeclarationList(variable.parent) ||
        !(variable.parent.flags & ts.NodeFlags.Const)) return;
    const library = requireModule(checker, variable.initializer);
    const name = declaration.propertyName ?? declaration.name;
    if (library && (ts.isIdentifier(name) || ts.isStringLiteral(name))) return { library, method: name.text };
  }
}

export function importBinding(checker, identifier) {
  const declaration = checker.getSymbolAtLocation(identifier)?.declarations?.[0];
  if (!declaration) return;
  const library = moduleName(declaration);
  if (!library) return commonBinding(checker, declaration);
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

export function unbound(checker, expression, names) {
  return ts.isIdentifier(expression) && names.includes(expression.text) &&
    !checker.getSymbolAtLocation(expression)?.declarations?.length;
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
  if ((cryptoBinding(binding) && !binding.method || binding.library === 'webcrypto-root') &&
      name === 'subtle') return { library: 'webcrypto' };
  if (binding.library === 'node-forge' && ['pki', 'pki.rsa'].includes(binding.method)) return { ...binding, method: binding.method + '.' + name };
  if (!binding.method && binding.library !== 'webcrypto-root') return { ...binding, method: name };
}

export function normalizeBinding(binding) {
  if (cryptoBinding(binding) && binding.method === 'webcrypto') return { library: 'webcrypto-root' };
  if (cryptoBinding(binding) && binding.method === 'subtle') return { library: 'webcrypto' };
  return binding;
}
