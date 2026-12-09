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

function directLocalHelper(context, call, references, arity) {
  if (!ts.isCallExpression(call) || call.questionDotToken || !ts.isIdentifier(call.expression) ||
      call.arguments.length !== arity || call.arguments.some(ts.isSpreadElement)) return;
  const symbol = context.checker.getSymbolAtLocation(call.expression);
  const fn = symbol?.declarations?.length === 1 ? symbol.declarations[0] : undefined;
  if (!fn || !ts.isFunctionDeclaration(fn) || fn.parent !== context.parsed ||
      fn.modifiers?.length || fn.asteriskToken || !fn.body || fn.parameters.length !== arity ||
      fn.parameters.some(p => !ts.isIdentifier(p.name) || p.initializer || p.dotDotDotToken || p.questionToken) ||
      new Set(fn.parameters.map(p => p.name.text)).size !== arity) return;
  const uses = references.get(symbol);
  if (!uses || uses.length > 32 || !uses.includes(fn.name) || !uses.includes(call.expression) ||
      uses.some(use => use !== fn.name && (!ts.isCallExpression(use.parent) ||
        use.parent.expression !== use || use.parent.questionDotToken))) return;
  return fn;
}

function unboundIdentifier(context, node, name) {
  return node && ts.isIdentifier(node) && node.text === name &&
    !context.checker.getSymbolAtLocation(node)?.declarations?.length;
}

function negated(node) {
  node = unwrap(node);
  if (node && ts.isPrefixUnaryExpression(node) && node.operator === ts.SyntaxKind.ExclamationToken)
    return unwrap(node.operand);
}

function throwsError(context, statement, name) {
  const rejection = ts.isBlock(statement) && statement.statements.length === 1
    ? statement.statements[0] : statement;
  return ts.isThrowStatement(rejection) && rejection.expression &&
    ts.isNewExpression(rejection.expression) && unboundIdentifier(context, rejection.expression.expression, name) &&
    rejection.expression.arguments?.length === 1 && ts.isStringLiteral(rejection.expression.arguments[0]);
}

export function checkedBytesHelper(context, call, references) {
  const fn = directLocalHelper(context, call, references, 1);
  if (!fn || fn.body.statements.length !== 1) return false;
  const guard = fn.body.statements[0];
  if (!ts.isIfStatement(guard) || guard.elseStatement ||
      !throwsError(context, guard.thenStatement, 'TypeError')) return false;
  const condition = binary(guard.expression, ts.SyntaxKind.AmpersandAmpersandToken);
  const buffer = condition && negated(condition.left);
  const bytes = condition && binary(negated(condition.right), ts.SyntaxKind.InstanceOfKeyword);
  const parameter = fn.parameters[0].name;
  if (!buffer || !ts.isCallExpression(buffer) || buffer.questionDotToken || buffer.arguments.length !== 1 ||
      !ts.isPropertyAccessExpression(buffer.expression) || buffer.expression.questionDotToken ||
      buffer.expression.name.text !== 'isBuffer' || !unboundIdentifier(context, buffer.expression.expression, 'Buffer') ||
      !identifier(context, buffer.arguments[0], parameter) || !bytes ||
      !identifier(context, bytes.left, parameter) || !unboundIdentifier(context, bytes.right, 'Uint8Array')) return false;
  return exactReferences(context, references, parameter, [buffer.arguments[0], bytes.left]);
}

export function nativeAvailabilityGuard(context, statement, nativeCall) {
  if (!ts.isIfStatement(statement) || statement.elseStatement ||
      !throwsError(context, statement.thenStatement, 'Error')) return false;
  const condition = binary(statement.expression, ts.SyntaxKind.ExclamationEqualsEqualsToken);
  const test = condition?.left;
  if (!test || !ts.isTypeOfExpression(test) || !ts.isStringLiteral(condition.right) ||
      condition.right.text !== 'function' || !nativeNamespaceMember(context, test.expression) ||
      nativeNamespaceMember(context, test.expression) !== nativeNamespaceMember(context, nativeCall.expression)) return false;
  return context.checker.getSymbolAtLocation(test.expression.expression) ===
    context.checker.getSymbolAtLocation(nativeCall.expression.expression);
}

export function readOnlySignatureHelper(context, call, references) {
  const fn = directLocalHelper(context, call, references, 3);
  if (!fn) return false;
  const parameter = fn.parameters[0].name;
  const refs = references.get(context.checker.getSymbolAtLocation(parameter));
  if (refs?.length !== 2 || !refs.includes(parameter)) return false;
  const use = refs.find(ref => ref !== parameter);
  const member = use.parent;
  if (!field(context, member, parameter, 'type')) return false;
  const comparison = binary(member.parent, ts.SyntaxKind.ExclamationEqualsEqualsToken);
  return !!comparison && comparison.left === member && ts.isStringLiteral(comparison.right) &&
    comparison.right.text === 'ml-dsa-65' && ts.isIfStatement(comparison.parent) &&
    comparison.parent.expression === comparison &&
    throwsError(context, comparison.parent.thenStatement, 'Error');
}

export function checkedKeyHasCurve(context, fn) {
  const guard = fn.body.statements[0];
  const chain = binary(guard.expression, ts.SyntaxKind.BarBarToken);
  return !!chain && !!curveComparison(context, chain.right, fn.parameters[0].name, fn.parameters[1].name);
}

export function identitySignatureHelper(context, call, references) {
  const fn = directLocalHelper(context, call, references, 3);
  if (!fn || !readOnlySignatureHelper(context, call, references)) return false;
  const [suite, key, options] = fn.parameters.map(p => p.name);
  const statements = fn.body.statements;
  if (statements.length < 3 || statements.length > 8) return false;
  const first = statements[0];
  const condition = ts.isIfStatement(first) && !first.elseStatement &&
    binary(first.expression, ts.SyntaxKind.EqualsEqualsEqualsToken);
  if (!condition || !identifier(context, condition.left, options) ||
      !unboundIdentifier(context, condition.right, 'undefined') ||
      !ts.isReturnStatement(first.thenStatement) ||
      !identifier(context, first.thenStatement.expression, key)) return false;
  const second = statements[1];
  const rejection = ts.isIfStatement(second) && !second.elseStatement &&
    binary(second.expression, ts.SyntaxKind.ExclamationEqualsEqualsToken);
  if (!rejection || !field(context, rejection.left, suite, 'type') ||
      !ts.isStringLiteral(rejection.right) || rejection.right.text !== 'ml-dsa-65' ||
      !throwsError(context, second.thenStatement, 'Error')) return false;
  const last = statements[statements.length - 1];
  if (!ts.isReturnStatement(last) || !last.expression || !ts.isObjectLiteralExpression(last.expression) ||
      last.expression.properties.length !== 2) return false;
  const [keyProperty, contextProperty] = last.expression.properties;
  if (!ts.isShorthandPropertyAssignment(keyProperty) || keyProperty.name.text !== 'key' ||
      keyProperty.objectAssignmentInitializer ||
      context.checker.getShorthandAssignmentValueSymbol(keyProperty) !== context.checker.getSymbolAtLocation(key) ||
      !ts.isShorthandPropertyAssignment(contextProperty) || contextProperty.name.text !== 'context' ||
      contextProperty.objectAssignmentInitializer ||
      context.checker.getShorthandAssignmentValueSymbol(contextProperty) !== context.checker.getSymbolAtLocation(options)) return false;
  if (!exactReferences(context, references, key, [first.thenStatement.expression, keyProperty.name])) return false;
  const pending = [...statements.slice(2, -1)];
  let visited = 0;
  while (pending.length) {
    const node = pending.pop();
    if (++visited > 256 || ts.isReturnStatement(node) || ts.isFunctionLike(node) ||
        ts.isTryStatement(node) || ts.isWithStatement(node)) return false;
    ts.forEachChild(node, child => { pending.push(child); });
  }
  return true;
}
