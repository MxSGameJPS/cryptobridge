import ts from 'typescript';

export function literal(node) {
  return node && ts.isStringLiteral(node) && node.text.length <= 128 ? node.text : undefined;
}

export function selectedKeys(node) {
  const key = literal(node);
  if (key !== undefined) return [key];
  if (!node || !ts.isConditionalExpression(node) || !ts.isIdentifier(node.condition)) return;
  const left = literal(node.whenTrue);
  const right = literal(node.whenFalse);
  if (left !== undefined && right !== undefined) return [left, right];
}

export function recordFields(node, allowNull = false) {
  if (!ts.isObjectLiteralExpression(node) || node.properties.length > 16) return;
  const fields = new Map();
  for (const property of node.properties) {
    if (!ts.isPropertyAssignment(property) ||
        (!ts.isIdentifier(property.name) && !ts.isStringLiteral(property.name))) return;
    const key = property.name.text;
    const value = allowNull && property.initializer.kind === ts.SyntaxKind.NullKeyword ? null : literal(property.initializer);
    if (fields.has(key) || ['__proto__', 'constructor', 'prototype'].includes(key) ||
        value === undefined) return;
    fields.set(key, value);
  }
  return fields;
}

export function recordField(node, name) {
  return recordFields(node)?.get(name);
}

export function directLookup(node) {
  if (!node) return;
  const field = ts.isPropertyAccessExpression(node) && !node.questionDotToken ? node.name.text : undefined;
  const call = field === undefined ? node : node.expression;
  if (!ts.isCallExpression(call) || call.questionDotToken || call.arguments.length !== 1 ||
      !ts.isPropertyAccessExpression(call.expression) || call.expression.questionDotToken ||
      call.expression.name.text !== 'get' || !ts.isIdentifier(call.expression.expression)) return;
  return { field, receiver: call.expression.expression, key: call.arguments[0] };
}

export function singleUse(context, references, identifier, declarationName) {
  const refs = references.get(context.checker.getSymbolAtLocation(identifier));
  return refs?.length === 2 && refs.includes(identifier) && refs.includes(declarationName);
}

export function unwrapParens(node) {
  while (node && ts.isParenthesizedExpression(node)) node = node.expression;
  return node;
}

export function exactUses(context, references, declarationName, uses) {
  const refs = references.get(context.checker.getSymbolAtLocation(declarationName));
  return refs?.length === uses.length + 1 && refs.includes(declarationName) &&
    uses.every(use => refs.includes(use));
}

export function freezeArgument(context, node) {
  if (!node || !ts.isCallExpression(node) || node.questionDotToken ||
      node.arguments.length !== 1 || ts.isSpreadElement(node.arguments[0]) ||
      !ts.isPropertyAccessExpression(node.expression) || node.expression.questionDotToken ||
      node.expression.name.text !== 'freeze' || !ts.isIdentifier(node.expression.expression) ||
      node.expression.expression.text !== 'Object' ||
      context.checker.getSymbolAtLocation(node.expression.expression)?.declarations?.length) return;
  return node.arguments[0];
}

export function constBinding(statement) {
  if (!ts.isVariableStatement(statement) || statement.modifiers?.length ||
      !(statement.declarationList.flags & ts.NodeFlags.Const) ||
      statement.declarationList.declarations.length !== 1) return;
  const declaration = statement.declarationList.declarations[0];
  if (ts.isIdentifier(declaration.name) && declaration.initializer) return declaration;
}

export function sameIdentifier(context, node, declaration) {
  return !!node && ts.isIdentifier(node) &&
    context.checker.getSymbolAtLocation(node) === context.checker.getSymbolAtLocation(declaration);
}