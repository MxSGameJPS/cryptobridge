import ts from 'typescript';
import { importEqualsModule, locallyDeclared, unbound } from './module-binding.js';

const roots = ['globalThis', 'window', 'self', 'global'];
const cryptoModules = new Set(['crypto', 'node:crypto']);
const moduleModules = new Set(['module', 'node:module']);
const loaders = new WeakMap();

function reference(node) {
  const parent = node.parent;
  if (!parent) return false;
  if (ts.isShorthandPropertyAssignment(parent)) return parent.name === node;
  if (parent.name === node || parent.propertyName === node || ts.isImportSpecifier(parent)) return false;
  for (let current = parent; current && !ts.isStatement(current); current = current.parent) {
    if (ts.isTypeNode(current)) return false;
  }
  return true;
}

function loaderNames(parsed) {
  if (loaders.has(parsed)) return loaders.get(parsed);
  const names = new Set();
  for (const statement of parsed.statements) {
    if (!ts.isImportDeclaration(statement) || !ts.isStringLiteral(statement.moduleSpecifier) ||
        !moduleModules.has(statement.moduleSpecifier.text)) continue;
    const clause = statement.importClause;
    if (!clause || clause.isTypeOnly) continue;
    if (clause.name) names.add(clause.name.text);
    const bindings = clause.namedBindings;
    if (!bindings) continue;
    if (ts.isNamespaceImport(bindings)) names.add(bindings.name.text);
    else for (const element of bindings.elements) {
      if (!element.isTypeOnly && (element.propertyName ?? element.name).text === 'createRequire') names.add(element.name.text);
    }
  }
  loaders.set(parsed, names);
  return names;
}

function moduleImport(context, node, method) {
  if (!ts.isIdentifier(node) || !loaderNames(context.parsed).has(node.text)) return false;
  const declaration = context.checker.getSymbolAtLocation(node)?.declarations?.[0];
  if (!declaration) return false;
  const imported = ts.findAncestor(declaration, ts.isImportDeclaration);
  const name = imported?.moduleSpecifier;
  if (!name || !ts.isStringLiteral(name) || !moduleModules.has(name.text) || imported.importClause?.isTypeOnly) return false;
  if (method === undefined) return ts.isNamespaceImport(declaration) ||
    ts.isImportClause(declaration) && !declaration.isTypeOnly;
  return ts.isImportSpecifier(declaration) && !declaration.isTypeOnly &&
    (declaration.propertyName ?? declaration.name).text === method;
}

function memberName(node) {
  if (ts.isPropertyAccessExpression(node)) return node.name.text;
  if (ts.isElementAccessExpression(node) && ts.isStringLiteral(node.argumentExpression)) return node.argumentExpression.text;
}

function globalValue(checker, node) {
  if (!roots.includes(node.text) || !reference(node) || !unbound(checker, node, roots)) return false;
  let use = node;
  while (ts.isParenthesizedExpression(use.parent) && use.parent.expression === use) use = use.parent;
  const parent = use.parent;
  if (ts.isTypeOfExpression(parent)) return false;
  if (ts.isPropertyAccessExpression(parent) && parent.expression === use) return false;
  if (ts.isElementAccessExpression(parent) && parent.expression === use) return !ts.isStringLiteral(parent.argumentExpression);
  return true;
}

function processBinding(checker, node) {
  if (unbound(checker, node, ['process'])) return true;
  if (!ts.isIdentifier(node)) return false;
  const declaration = checker.getSymbolAtLocation(node)?.declarations?.[0];
  if (!declaration || !(ts.isImportClause(declaration) || ts.isNamespaceImport(declaration))) return false;
  const imported = ts.findAncestor(declaration, ts.isImportDeclaration);
  const name = imported?.moduleSpecifier;
  return Boolean(name && ts.isStringLiteral(name) && ['process', 'node:process'].includes(name.text) &&
    !imported.importClause?.isTypeOnly);
}

function uncertainCall(context, node) {
  const { checker } = context;
  const callee = node.expression;
  if (callee.kind === ts.SyntaxKind.ImportKeyword) {
    const specifier = node.arguments[0];
    if (node.arguments.length !== 1 || !specifier || !ts.isStringLiteral(specifier)) return true;
    return cryptoModules.has(specifier.text) &&
      (!ts.isAwaitExpression(node.parent) || node.parent.expression !== node);
  }
  if (ts.isIdentifier(callee)) {
    if (callee.text === 'eval' && unbound(checker, callee, ['eval'])) return true;
    if (callee.text === 'require' && unbound(checker, callee, ['require'])) {
      return node.arguments.length !== 1 || !ts.isStringLiteral(node.arguments[0]);
    }
    return moduleImport(context, callee, 'createRequire');
  }
  const name = memberName(callee);
  if (name === 'getBuiltinModule' && processBinding(checker, callee.expression)) return true;
  return name === 'createRequire' && moduleImport(context, callee.expression);
}

// EN: A new value for the Node.js `require` may load anything; writes to its properties keep the loader.
// ES: Un nuevo valor para el `require` de Node.js puede cargar cualquier cosa; escribir en sus propiedades conserva el cargador.
// PT: Um novo valor para o `require` do Node.js pode carregar qualquer coisa; escrever em suas propriedades mantém o carregador.
function replacedLoader(checker, node) {
  if (node.text !== 'require' || !ts.isWriteAccess(node)) return false;
  const parent = node.parent;
  if (ts.isShorthandPropertyAssignment(parent)) return !locallyDeclared(checker.getShorthandAssignmentValueSymbol(parent));
  return !(ts.isPropertyAccessExpression(parent) && parent.name === node) && unbound(checker, node, ['require']);
}

export function hasUnresolvedCryptoAcquisition(context, node) {
  if (ts.isIdentifier(node)) return globalValue(context.checker, node) || replacedLoader(context.checker, node);
  if (ts.isCallExpression(node)) return uncertainCall(context, node);
  if (ts.isImportEqualsDeclaration(node) && importEqualsModule(node) &&
      node.modifiers?.some(modifier => modifier.kind === ts.SyntaxKind.ExportKeyword)) return true;
  if (ts.isExportDeclaration(node) && !node.isTypeOnly && node.moduleSpecifier &&
      ts.isStringLiteral(node.moduleSpecifier) && cryptoModules.has(node.moduleSpecifier.text)) {
    return !node.exportClause || !ts.isNamedExports(node.exportClause) ||
      node.exportClause.elements.some(element => !element.isTypeOnly);
  }
  return false;
}
