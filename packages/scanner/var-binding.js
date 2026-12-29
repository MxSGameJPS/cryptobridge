import ts from 'typescript';

const maxNodes = 100000;
const maxChecks = 100000;
const indexes = new WeakMap();
const verdicts = new WeakMap();
const sharedScripts = new WeakSet();

// EN: A top-level var in an HTML script is a page global that other scripts can replace.
// ES: Un var de nivel superior en un script HTML es global de la página y otros scripts pueden reemplazarlo.
// PT: Um var no topo de um script HTML é global da página e outros scripts podem substituí-lo.
export function markSharedScript(source) {
  sharedScripts.add(source);
}

function identifierIndex(source) {
  if (indexes.has(source)) return indexes.get(source);
  const index = { names: new Map(), dynamic: false, remaining: maxChecks };
  const pending = [source];
  let visited = 0;
  while (pending.length) {
    const node = pending.pop();
    if (++visited > maxNodes || ts.isWithStatement(node) || ts.isIdentifier(node) && node.text === 'eval') {
      index.dynamic = true;
      break;
    }
    if (ts.isIdentifier(node)) {
      if (!index.names.has(node.text)) index.names.set(node.text, []);
      index.names.get(node.text).push(node);
    }
    ts.forEachChild(node, child => { pending.push(child); });
  }
  indexes.set(source, index);
  return index;
}

function container(node) {
  return ts.findAncestor(node, item => ts.isFunctionLike(item) || ts.isSourceFile(item));
}

function plainStatement(declaration) {
  if (!ts.isVariableDeclaration(declaration) ||
      !ts.isVariableDeclarationList(declaration.parent) ||
      declaration.parent.flags & ts.NodeFlags.BlockScoped) return false;
  const statement = declaration.parent.parent;
  if (!ts.isVariableStatement(statement) || statement.modifiers?.length) return false;
  const scope = statement.parent;
  return ts.isSourceFile(scope) && !sharedScripts.has(scope) || ts.isBlock(scope) && ts.isFunctionLike(scope.parent);
}

function declares(node) {
  const parent = node.parent;
  return parent.name === node && (ts.isVariableDeclaration(parent) || ts.isBindingElement(parent) ||
    ts.isParameter(parent) || ts.isFunctionDeclaration(parent) || ts.isClassDeclaration(parent) ||
    ts.isImportClause(parent) || ts.isImportSpecifier(parent) || ts.isNamespaceImport(parent) ||
    ts.isImportEqualsDeclaration(parent) || ts.isEnumDeclaration(parent) || ts.isModuleDeclaration(parent));
}

function competes(node, scope) {
  const owner = ts.isFunctionDeclaration(node.parent) ? node.parent.parent : node.parent;
  return container(owner) === scope;
}

function propertyName(node) {
  const parent = node.parent;
  return !ts.isShorthandPropertyAssignment(parent) && !ts.isExportSpecifier(parent) &&
    (parent.name === node || parent.propertyName === node);
}

function referencedSymbol(checker, node) {
  const parent = node.parent;
  if (ts.isShorthandPropertyAssignment(parent)) return checker.getShorthandAssignmentValueSymbol(parent);
  if (ts.isExportSpecifier(parent)) return checker.getExportSpecifierLocalTargetSymbol(parent);
  return checker.getSymbolAtLocation(node);
}

function wrapper(node) {
  return ts.isParenthesizedExpression(node) || ts.isAsExpression(node) || ts.isSatisfiesExpression(node) ||
    ts.isTypeAssertionExpression(node) || ts.isNonNullExpression(node);
}

export function writeTarget(node) {
  let use = node;
  while (use.parent) {
    const parent = use.parent;
    if (ts.isBinaryExpression(parent)) {
      const operator = parent.operatorToken.kind;
      return parent.left === use && operator >= ts.SyntaxKind.FirstAssignment && operator <= ts.SyntaxKind.LastAssignment;
    }
    if (ts.isPrefixUnaryExpression(parent) || ts.isPostfixUnaryExpression(parent)) {
      return parent.operator === ts.SyntaxKind.PlusPlusToken || parent.operator === ts.SyntaxKind.MinusMinusToken;
    }
    if (ts.isDeleteExpression(parent)) return true;
    if (ts.isForInStatement(parent) || ts.isForOfStatement(parent)) return parent.initializer === use;
    const access = (ts.isPropertyAccessExpression(parent) || ts.isElementAccessExpression(parent)) && parent.expression === use;
    const pattern = ts.isArrayLiteralExpression(parent) || ts.isObjectLiteralExpression(parent) ||
      ts.isPropertyAssignment(parent) && parent.initializer === use ||
      ts.isSpreadElement(parent) || ts.isSpreadAssignment(parent);
    if (!access && !pattern && !wrapper(parent)) return false;
    use = parent;
  }
  return false;
}

function readOnlyReceiver(node) {
  const parent = node.parent;
  return (ts.isPropertyAccessExpression(parent) || ts.isElementAccessExpression(parent)) &&
    parent.expression === node && !writeTarget(parent);
}

function verify(checker, declaration) {
  const selected = ts.isBindingElement(declaration);
  const variable = selected && ts.isObjectBindingPattern(declaration.parent)
    ? declaration.parent.parent : declaration;
  if (!ts.isIdentifier(declaration.name) || !plainStatement(variable) ||
      selected && (declaration.initializer || declaration.dotDotDotToken)) return false;
  const symbol = checker.getSymbolAtLocation(declaration.name);
  if (symbol?.declarations?.length !== 1 || symbol.declarations[0] !== declaration) return false;
  const index = identifierIndex(declaration.getSourceFile());
  if (index.dynamic) return false;
  const scope = container(declaration);
  for (const node of index.names.get(declaration.name.text) ?? []) {
    if (--index.remaining < 0) return false;
    if (node === declaration.name) continue;
    if (declares(node)) {
      // EN: TypeScript may hide a conflicting declaration of the same var, so compare the syntax, not only the symbol.
      // ES: TypeScript puede ocultar una declaración en conflicto del mismo var; comparar la sintaxis, no solo el símbolo.
      // PT: O TypeScript pode ocultar uma declaração conflitante do mesmo var; comparar a sintaxe, não só o símbolo.
      if (competes(node, scope)) return false;
      continue;
    }
    if (propertyName(node)) continue;
    const target = referencedSymbol(checker, node);
    if (target !== symbol) {
      if (target?.declarations?.length) continue;
      return false;
    }
    const parent = node.parent;
    const read = selected
      ? (ts.isCallExpression(parent) || ts.isNewExpression(parent)) && parent.expression === node && !parent.questionDotToken
      : readOnlyReceiver(node);
    if (node.getStart() <= declaration.getStart() || !read) return false;
  }
  return true;
}

export function unchangedVar(checker, declaration) {
  if (!verdicts.has(declaration)) verdicts.set(declaration, verify(checker, declaration));
  return verdicts.get(declaration);
}
