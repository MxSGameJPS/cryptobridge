import ts from 'typescript';

function literal(node) {
  return node && ts.isStringLiteral(node) && node.text.length <= 128 ? node.text : undefined;
}

function selectedKeys(node) {
  const key = literal(node);
  if (key !== undefined) return [key];
  if (!node || !ts.isConditionalExpression(node) || !ts.isIdentifier(node.condition)) return;
  const left = literal(node.whenTrue);
  const right = literal(node.whenFalse);
  if (left !== undefined && right !== undefined) return [left, right];
}

function recordField(node, name) {
  if (!ts.isObjectLiteralExpression(node) || node.properties.length > 16) return;
  const fields = new Map();
  for (const property of node.properties) {
    if (!ts.isPropertyAssignment(property) ||
        (!ts.isIdentifier(property.name) && !ts.isStringLiteral(property.name))) return;
    const key = property.name.text;
    const value = literal(property.initializer);
    if (fields.has(key) || ['__proto__', 'constructor', 'prototype'].includes(key) ||
        value === undefined) return;
    fields.set(key, value);
  }
  return fields.get(name);
}

function directLookup(node) {
  if (!node) return;
  const field = ts.isPropertyAccessExpression(node) && !node.questionDotToken ? node.name.text : undefined;
  const call = field === undefined ? node : node.expression;
  if (!ts.isCallExpression(call) || call.questionDotToken || call.arguments.length !== 1 ||
      !ts.isPropertyAccessExpression(call.expression) || call.expression.questionDotToken ||
      call.expression.name.text !== 'get' || !ts.isIdentifier(call.expression.expression)) return;
  return { field, receiver: call.expression.expression, key: call.arguments[0] };
}

function singleUse(context, references, identifier, declarationName) {
  const refs = references.get(context.checker.getSymbolAtLocation(identifier));
  return refs?.length === 2 && refs.includes(identifier) && refs.includes(declarationName);
}

function helperLookup(context, node, references) {
  const field = ts.isPropertyAccessExpression(node) && !node.questionDotToken ? node.name.text : undefined;
  const call = field === undefined ? node : node.expression;
  if (!ts.isCallExpression(call) || call.questionDotToken || call.arguments.length !== 1 ||
      !ts.isIdentifier(call.expression)) return;
  const symbol = context.checker.getSymbolAtLocation(call.expression);
  const declaration = symbol?.declarations?.length === 1 ? symbol.declarations[0] : undefined;
  if (!declaration || !ts.isFunctionDeclaration(declaration) || !declaration.name ||
      declaration.parent !== context.parsed || declaration.modifiers?.length || declaration.asteriskToken ||
      declaration.parameters.length !== 1 || declaration.body?.statements.length !== 1 ||
      !singleUse(context, references, call.expression, declaration.name)) return;
  const parameter = declaration.parameters[0];
  const returned = declaration.body.statements[0];
  if (!ts.isIdentifier(parameter.name) || parameter.initializer || parameter.dotDotDotToken ||
      parameter.questionToken || !ts.isReturnStatement(returned)) return;
  const lookup = directLookup(returned.expression);
  if (!lookup || !ts.isIdentifier(lookup.key) ||
      context.checker.getSymbolAtLocation(lookup.key) !== context.checker.getSymbolAtLocation(parameter.name) ||
      !singleUse(context, references, lookup.key, parameter.name) ||
      (field !== undefined && lookup.field !== undefined)) return;
  return { ...lookup, field: field ?? lookup.field, key: call.arguments[0], helper: declaration };
}

export function closedMapLiteral(context, node, state, referencesFor) {
  const parent = node.parent;
  if (!ts.isCallExpression(parent) || parent.questionDotToken || !parent.arguments.includes(node) ||
      parent.arguments.some(ts.isSpreadElement) || !ts.isExpressionStatement(parent.parent) ||
      parent.parent.parent !== context.parsed || !ts.isExternalModule(context.parsed)) return;
  const references = referencesFor(context);
  if (!references) return;
  const lookup = directLookup(node) ?? helperLookup(context, node, references);
  if (!lookup) return;
  const { field, receiver, key, helper } = lookup;
  const symbol = context.checker.getSymbolAtLocation(receiver);
  const declaration = symbol?.declarations?.length === 1 ? symbol.declarations[0] : undefined;
  if (!declaration || !ts.isVariableDeclaration(declaration) || !ts.isIdentifier(declaration.name) ||
      !ts.isVariableDeclarationList(declaration.parent) || !(declaration.parent.flags & ts.NodeFlags.Const) ||
      declaration.parent.declarations.length !== 1 || !ts.isVariableStatement(declaration.parent.parent) ||
      declaration.parent.parent.modifiers?.length || declaration.parent.parent.parent !== context.parsed) return;
  const statement = declaration.parent.parent;
  const statements = context.parsed.statements;
  const index = statements.indexOf(statement);
  if (index < 0 || statements.slice(0, index).some(item => !ts.isImportDeclaration(item))) return;
  if (helper) {
    if (statements[index + 1] !== helper || statements[index + 2] !== parent.parent) return;
  } else if (statements[index + 1] !== parent.parent) return;
  const init = declaration.initializer;
  if (!init || !ts.isNewExpression(init) || !ts.isIdentifier(init.expression) ||
      init.expression.text !== 'Map' || context.checker.getSymbolAtLocation(init.expression)?.declarations?.length ||
      init.arguments?.length !== 1 || !ts.isArrayLiteralExpression(init.arguments[0])) return;
  const entries = init.arguments[0].elements;
  if (!entries.length || entries.length > 16 || /\b(?:eval|globalThis|window|self|Reflect)\b/.test(context.parsed.text)) return;
  if (!singleUse(context, references, receiver, declaration.name)) return;
  const keys = selectedKeys(key);
  if (!keys) return;
  const values = new Map();
  for (const entry of entries) {
    if (--state.remaining < 0 || !ts.isArrayLiteralExpression(entry) || entry.elements.length !== 2) return;
    const key = literal(entry.elements[0]);
    const value = field === undefined ? literal(entry.elements[1]) : recordField(entry.elements[1], field);
    if (key === undefined || value === undefined || values.has(key)) return;
    values.set(key, value);
  }
  const selected = keys.map(key => values.get(key));
  if (selected.every(value => value === undefined)) return;
  return selected.length === 1 || selected[0] === selected[1] ? selected[0] : { alternatives: selected };
}
