import ts from 'typescript';
import { closedInstances, localClass, returnExpression } from './class-value.js';

function thisField(node) {
  if (node && ts.isPropertyAccessExpression(node) && !node.questionDotToken &&
      node.expression.kind === ts.SyntaxKind.ThisKeyword &&
      (ts.isPrivateIdentifier(node.name) || ts.isIdentifier(node.name)) &&
      !['constructor', 'prototype', '__proto__'].includes(node.name.text)) return node.name.text;
}

const maxParameters = 8;

function constructorAssignments(context, constructor, fields) {
  const parameters = constructor.parameters;
  if (constructor.modifiers?.length || parameters.length < 1 || parameters.length > maxParameters ||
      constructor.body?.statements.length !== fields.size || fields.size !== parameters.length) return;
  const indices = new Map();
  for (const [index, parameter] of parameters.entries()) {
    if (!ts.isIdentifier(parameter.name) || parameter.modifiers?.length ||
        parameter.initializer || parameter.dotDotDotToken || parameter.questionToken) return;
    const symbol = context.checker.getSymbolAtLocation(parameter.name);
    if (!symbol || indices.has(symbol)) return;
    indices.set(symbol, index);
  }
  const assignments = new Map();
  const used = new Set();
  for (const statement of constructor.body.statements) {
    if (!ts.isExpressionStatement(statement)) return;
    const assignment = statement.expression;
    if (!ts.isBinaryExpression(assignment) || assignment.operatorToken.kind !== ts.SyntaxKind.EqualsToken ||
        !ts.isIdentifier(assignment.right)) return;
    const field = thisField(assignment.left);
    const index = indices.get(context.checker.getSymbolAtLocation(assignment.right));
    if (!fields.has(field) || assignments.has(field) || index === undefined || used.has(index)) return;
    assignments.set(field, index);
    used.add(index);
  }
  return assignments;
}

function primitiveArgument(node) {
  return (ts.isStringLiteral(node) || ts.isNoSubstitutionTemplateLiteral(node))
    ? node.text.length <= 128
    : ts.isNumericLiteral(node) || node.kind === ts.SyntaxKind.TrueKeyword ||
      node.kind === ts.SyntaxKind.FalseKeyword || node.kind === ts.SyntaxKind.NullKeyword;
}

function constructorDigestField(context, declaration, method, argument) {
  if (declaration.heritageClauses?.length) return;
  let field = thisField(argument);
  let getter;
  if (!field && ts.isCallExpression(argument) && !argument.questionDotToken &&
      !argument.typeArguments?.length && argument.arguments.length === 0 &&
      ts.isPropertyAccessExpression(argument.expression) &&
      ts.isIdentifier(argument.expression.name) && thisField(argument.expression)) {
    const name = argument.expression.name.text;
    getter = declaration.members.find(member => ts.isMethodDeclaration(member) &&
      ts.isIdentifier(member.name) && member.name.text === name);
    if (getter) field = thisField(returnExpression(getter));
  }
  if (!field) return;
  const names = new Set();
  const fields = new Set();
  let constructor;
  for (const member of declaration.members) {
    if (ts.isConstructorDeclaration(member)) {
      if (constructor) return;
      constructor = member;
      continue;
    }
    if (ts.isPropertyDeclaration(member) && (ts.isIdentifier(member.name) || ts.isPrivateIdentifier(member.name))) {
      if (['constructor', 'prototype', '__proto__'].includes(member.name.text) ||
          member.modifiers?.length || member.initializer || member.questionToken || member.exclamationToken) return;
      fields.add(member.name.text);
    } else {
      const expression = returnExpression(member);
      if (!expression) return;
      if (member !== method && member !== getter &&
          (!(ts.isStringLiteral(expression) || ts.isNoSubstitutionTemplateLiteral(expression)) ||
          expression.text.length > 128)) return;
    }
    if (names.has(member.name.text)) return;
    names.add(member.name.text);
  }
  if (!constructor || !fields.has(field)) return;
  const assignments = constructorAssignments(context, constructor, fields);
  if (assignments) return { arity: constructor.parameters.length, index: assignments.get(field) };
}

export function closedConstructorLiteral(context, node, references, resolveString) {
  if (!references || !ts.isExternalModule(context.parsed)) return;
  const hash = node.parent;
  if (!ts.isCallExpression(hash) || hash.questionDotToken || hash.arguments.length !== 1 ||
      hash.arguments[0] !== node || !ts.isReturnStatement(hash.parent)) return;
  const method = hash.parent.parent.parent;
  if (!ts.isMethodDeclaration(method) || returnExpression(method) !== hash) return;
  const declaration = method.parent;
  if (!localClass(context, declaration)) return;
  const selected = constructorDigestField(context, declaration, method, node);
  if (!selected) return;
  const instances = closedInstances(context, declaration, method, references, selected.arity);
  if (!instances) return;
  const values = new Set();
  const sources = new Set();
  for (const instance of instances) {
    for (const [index, argument] of instance.arguments.entries()) {
      if (index !== selected.index && primitiveArgument(argument)) continue;
      const resolved = resolveString(argument);
      if (!resolved) return;
      if (index !== selected.index) continue;
      values.add(resolved.value);
      for (const source of resolved.sources) sources.add(source);
      if (values.size > 2) return;
    }
  }
  return { value: values.size === 1 ? [...values][0] : { alternatives: [...values] }, sources };
}
