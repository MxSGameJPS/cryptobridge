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

export function closedMapLiteral(context, node, state, referencesFor) {
  const field = ts.isPropertyAccessExpression(node) && !node.questionDotToken ? node.name.text : undefined;
  const lookup = field !== undefined ? node.expression : node;
  if (!ts.isCallExpression(lookup) || lookup.questionDotToken || lookup.arguments.length !== 1 ||
      !ts.isPropertyAccessExpression(lookup.expression) || lookup.expression.questionDotToken ||
      lookup.expression.name.text !== 'get' || !ts.isIdentifier(lookup.expression.expression)) return;
  const receiver = lookup.expression.expression;
  const parent = node.parent;
  if (!ts.isCallExpression(parent) || parent.questionDotToken || !parent.arguments.includes(node) ||
      parent.arguments.some(ts.isSpreadElement) || !ts.isExpressionStatement(parent.parent) ||
      parent.parent.parent !== context.parsed || !ts.isExternalModule(context.parsed)) return;
  const symbol = context.checker.getSymbolAtLocation(receiver);
  const declaration = symbol?.declarations?.length === 1 ? symbol.declarations[0] : undefined;
  if (!declaration || !ts.isVariableDeclaration(declaration) || !ts.isIdentifier(declaration.name) ||
      !ts.isVariableDeclarationList(declaration.parent) || !(declaration.parent.flags & ts.NodeFlags.Const) ||
      declaration.parent.declarations.length !== 1 || !ts.isVariableStatement(declaration.parent.parent) ||
      declaration.parent.parent.modifiers?.length || declaration.parent.parent.parent !== context.parsed) return;
  const statement = declaration.parent.parent;
  const statements = context.parsed.statements;
  const index = statements.indexOf(statement);
  if (index < 0 || statements[index + 1] !== parent.parent ||
      statements.slice(0, index).some(item => !ts.isImportDeclaration(item))) return;
  const init = declaration.initializer;
  if (!init || !ts.isNewExpression(init) || !ts.isIdentifier(init.expression) ||
      init.expression.text !== 'Map' || context.checker.getSymbolAtLocation(init.expression)?.declarations?.length ||
      init.arguments?.length !== 1 || !ts.isArrayLiteralExpression(init.arguments[0])) return;
  const entries = init.arguments[0].elements;
  if (!entries.length || entries.length > 16 || /\b(?:eval|globalThis|window|self|Reflect)\b/.test(context.parsed.text)) return;
  const refs = referencesFor(context)?.get(symbol);
  if (refs?.length !== 2 || !refs.includes(declaration.name) || !refs.includes(receiver)) return;
  const keys = selectedKeys(lookup.arguments[0]);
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
