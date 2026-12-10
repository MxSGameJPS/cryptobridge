import ts from 'typescript';

export function stringLiteralValue(node) {
  return node && (ts.isStringLiteral(node) || ts.isNoSubstitutionTemplateLiteral(node)) &&
    node.text.length <= 128 ? node.text : undefined;
}

export function property(object, name) {
  if (!object || !ts.isObjectLiteralExpression(object)) return;
  if (object.properties.some(p => (!ts.isPropertyAssignment(p) && !ts.isShorthandPropertyAssignment(p)) || ts.isComputedPropertyName(p.name) || p.name.text === '__proto__')) return;
  const matches = object.properties.filter(p => p.name.text === name);
  if (matches.length !== 1) return;
  return ts.isShorthandPropertyAssignment(matches[0]) ? matches[0].name : matches[0].initializer;
}

export function plainOptions(record) {
  if (!record || !ts.isObjectLiteralExpression(record) || record.properties.length > 64) return false;
  const names = new Set();
  for (const item of record.properties) {
    if ((!ts.isPropertyAssignment(item) && !ts.isShorthandPropertyAssignment(item)) ||
        (!ts.isIdentifier(item.name) && !ts.isStringLiteral(item.name)) ||
        ['__proto__', 'constructor', 'prototype'].includes(item.name.text) ||
        names.has(item.name.text)) return false;
    names.add(item.name.text);
  }
  return true;
}

export function erasedExpression(node) {
  return ts.isParenthesizedExpression(node) || ts.isAsExpression(node) ||
    ts.isTypeAssertionExpression(node) || ts.isNonNullExpression(node) ||
    ts.isSatisfiesExpression(node);
}

export function unwrapKeyExpression(key) {
  if (!key) return;
  let wrappers = 0;
  while (erasedExpression(key)) {
    if (++wrappers > 8) return;
    key = key.expression;
  }
  return key;
}
