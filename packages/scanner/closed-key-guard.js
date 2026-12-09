import ts from 'typescript';

function unwrap(node) {
  while (node && ts.isParenthesizedExpression(node)) node = node.expression;
  return node;
}

function binary(node, operator) {
  node = unwrap(node);
  return node && ts.isBinaryExpression(node) && node.operatorToken.kind === operator ? node : undefined;
}

function identifier(context, node, declaration) {
  return node && ts.isIdentifier(node) &&
    context.checker.getSymbolAtLocation(node) === context.checker.getSymbolAtLocation(declaration);
}

function field(context, node, declaration, name) {
  return node && ts.isPropertyAccessExpression(node) && !node.questionDotToken &&
    node.name.text === name && identifier(context, node.expression, declaration) ? node.expression : undefined;
}

function exactReferences(context, references, declaration, uses) {
  const symbol = context.checker.getSymbolAtLocation(declaration);
  const refs = symbol && references.get(symbol);
  return refs?.length === uses.length + 1 && refs.includes(declaration) &&
    uses.every(use => refs.includes(use));
}

export function nativeNamespaceMember(context, node) {
  if (!node || !ts.isPropertyAccessExpression(node) || node.questionDotToken ||
      !ts.isIdentifier(node.expression)) return;
  const symbol = context.checker.getSymbolAtLocation(node.expression);
  const declaration = symbol?.declarations?.length === 1 ? symbol.declarations[0] : undefined;
  if (!declaration || !ts.isNamespaceImport(declaration) || declaration.parent.isTypeOnly) return;
  const source = declaration.parent.parent.moduleSpecifier;
  if (source && ts.isStringLiteral(source) && ['crypto', 'node:crypto'].includes(source.text)) return node.name.text;
}

function roleComparison(context, node, key, role) {
  const comparison = binary(node, ts.SyntaxKind.ExclamationEqualsEqualsToken);
  const use = comparison && field(context, comparison.left, key, 'type');
  if (use && identifier(context, comparison.right, role)) return { key: use, role: comparison.right };
}

function typeComparison(context, node, key, suite) {
  const comparison = binary(node, ts.SyntaxKind.ExclamationEqualsEqualsToken);
  const keyUse = comparison && field(context, comparison.left, key, 'asymmetricKeyType');
  const suiteUse = comparison && field(context, comparison.right, suite, 'type');
  if (keyUse && suiteUse) return { key: keyUse, suite: suiteUse };
}

function curveComparison(context, node, key, suite) {
  const condition = binary(node, ts.SyntaxKind.AmpersandAmpersandToken);
  const left = condition && field(context, condition.left, suite, 'curve');
  const comparison = condition && binary(condition.right, ts.SyntaxKind.ExclamationEqualsEqualsToken);
  const access = comparison?.left;
  const details = access && ts.isPropertyAccessExpression(access) && access.questionDotToken &&
    access.name.text === 'namedCurve' ? field(context, access.expression, key, 'asymmetricKeyDetails') : undefined;
  const right = comparison && field(context, comparison.right, suite, 'curve');
  if (left && details && right) return { key: details, suite: [left, right] };
}

export function checkedKeyHelper(context, call, references) {
  if (!ts.isCallExpression(call) || call.questionDotToken || !ts.isIdentifier(call.expression) ||
      call.arguments.length !== 3 || !ts.isStringLiteral(call.arguments[2])) return;
  const symbol = context.checker.getSymbolAtLocation(call.expression);
  const fn = symbol?.declarations?.length === 1 ? symbol.declarations[0] : undefined;
  if (!fn || !ts.isFunctionDeclaration(fn) || fn.parent !== context.parsed ||
      fn.modifiers?.length || fn.asteriskToken || !fn.body || fn.body.statements.length !== 1 ||
      fn.parameters.length !== 3 || fn.parameters.some(p => !ts.isIdentifier(p.name) ||
        p.initializer || p.dotDotDotToken || p.questionToken)) return;
  const [key, suite, role] = fn.parameters.map(p => p.name);
  if (new Set([key.text, suite.text, role.text]).size !== 3) return;
  const guard = fn.body.statements[0];
  if (!ts.isIfStatement(guard) || guard.elseStatement) return;
  const rejection = ts.isBlock(guard.thenStatement) && guard.thenStatement.statements.length === 1
    ? guard.thenStatement.statements[0] : guard.thenStatement;
  if (!ts.isThrowStatement(rejection) || !rejection.expression ||
      !ts.isNewExpression(rejection.expression) || !ts.isIdentifier(rejection.expression.expression) ||
      rejection.expression.expression.text !== 'Error' ||
      context.checker.getSymbolAtLocation(rejection.expression.expression)?.declarations?.length ||
      rejection.expression.arguments?.length !== 1 || !ts.isStringLiteral(rejection.expression.arguments[0])) return;
  let chain = binary(guard.expression, ts.SyntaxKind.BarBarToken);
  if (!chain) return;
  const curve = curveComparison(context, chain.right, key, suite);
  if (curve) chain = binary(chain.left, ts.SyntaxKind.BarBarToken);
  if (!chain) return;
  const type = typeComparison(context, chain.right, key, suite);
  const prefix = binary(chain.left, ts.SyntaxKind.BarBarToken);
  if (!type || !prefix) return;
  const roleCheck = roleComparison(context, prefix.right, key, role);
  const negative = unwrap(prefix.left);
  const instance = negative && ts.isPrefixUnaryExpression(negative) &&
    negative.operator === ts.SyntaxKind.ExclamationToken
    ? binary(negative.operand, ts.SyntaxKind.InstanceOfKeyword) : undefined;
  if (!roleCheck || !instance || !identifier(context, instance.left, key) ||
      nativeNamespaceMember(context, instance.right) !== 'KeyObject') return;
  if (!exactReferences(context, references, key, [instance.left, roleCheck.key, type.key, ...(curve ? [curve.key] : [])]) ||
      !exactReferences(context, references, suite, [type.suite, ...(curve?.suite ?? [])]) ||
      !exactReferences(context, references, role, [roleCheck.role])) return;
  return fn;
}
