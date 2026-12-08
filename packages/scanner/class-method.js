import ts from 'typescript';
import { closedAncestors, closedCallSites, localClass, returnExpression } from './class-value.js';
import { composedArgumentEvidence } from './class-arguments.js';

const maxParameters = 8;
const maxForwardingSteps = 4;

function parameterIndices(context, method) {
  if (method.parameters.length > maxParameters) return;
  const indices = new Map();
  for (const [index, parameter] of method.parameters.entries()) {
    if (!ts.isIdentifier(parameter.name) || parameter.name.text === 'this' ||
        parameter.modifiers?.length || parameter.initializer ||
        parameter.dotDotDotToken || parameter.questionToken) return;
    const symbol = context.checker.getSymbolAtLocation(parameter.name);
    if (!symbol || indices.has(symbol)) return;
    indices.set(symbol, index);
  }
  return indices;
}

function stringParts(context, expression, indices) {
  const parts = [];
  let remaining = 32;
  function append(value) {
    if (parts.length >= 16 || (typeof value === 'string' && value.length > 128)) return false;
    parts.push(value);
    return true;
  }
  function visit(node, depth = 0) {
    if (!node || depth > 8 || --remaining < 0) return false;
    if (ts.isStringLiteral(node) || ts.isNoSubstitutionTemplateLiteral(node)) return append(node.text);
    if (ts.isIdentifier(node)) {
      const index = indices.get(context.checker.getSymbolAtLocation(node));
      return index !== undefined && append(index);
    }
    if (ts.isParenthesizedExpression(node)) return visit(node.expression, depth + 1);
    if (ts.isBinaryExpression(node) && node.operatorToken.kind === ts.SyntaxKind.PlusToken) {
      return visit(node.left, depth + 1) && visit(node.right, depth + 1);
    }
    if (ts.isTemplateExpression(node)) {
      if (!append(node.head.text)) return false;
      return node.templateSpans.every(span => visit(span.expression, depth + 1) && append(span.literal.text));
    }
    return false;
  }
  if (visit(expression) && parts.some(part => typeof part === 'number')) return parts;
}

function forwardingCall(method, target) {
  const call = returnExpression(method, method.parameters?.length);
  if (!call || !ts.isCallExpression(call) || call.questionDotToken ||
      call.typeArguments?.length || !ts.isPropertyAccessExpression(call.expression) ||
      call.expression.questionDotToken || call.expression.expression.kind !== ts.SyntaxKind.ThisKeyword ||
      call.expression.name.text !== target.name.text) return;
  return call;
}

function forwardingParts(context, method, call, target, parts) {
  const indices = parameterIndices(context, method);
  if (!indices || call.arguments.length !== target.parameters.length) return;
  const used = new Set();
  const argumentsByIndex = [];
  for (const argument of call.arguments) {
    if (ts.isStringLiteral(argument) || ts.isNoSubstitutionTemplateLiteral(argument)) {
      if (argument.text.length > 128) return;
      argumentsByIndex.push(argument.text);
    } else {
      if (!ts.isIdentifier(argument)) return;
      const index = indices.get(context.checker.getSymbolAtLocation(argument));
      if (index === undefined || used.has(index)) return;
      used.add(index);
      argumentsByIndex.push(index);
    }
  }
  if (used.size !== indices.size) return;
  return parts.map(part => typeof part === 'number' ? argumentsByIndex[part] : part);
}

function forwardingPath(context, declaration, method, parts) {
  const methods = new Set([method]);
  let entry = method;
  for (;;) {
    const incoming = declaration.members.flatMap(member => {
      const call = forwardingCall(member, entry);
      return call ? [{ member, call }] : [];
    });
    if (!incoming.length) return { entry, parts, methods };
    if (incoming.length !== 1 || methods.size > maxForwardingSteps) return;
    const { member, call } = incoming[0];
    if (methods.has(member)) return;
    parts = forwardingParts(context, member, call, entry, parts);
    if (!parts) return;
    methods.add(member);
    entry = member;
  }
}

function closedMembers(chain, methods) {
  for (const owner of chain) {
    const names = new Set();
    for (const member of owner.members) {
      const expression = returnExpression(member, methods.has(member) ? member.parameters.length : 0);
      if (!expression || names.has(member.name.text)) return false;
      names.add(member.name.text);
      if (!methods.has(member) &&
          (!(ts.isStringLiteral(expression) || ts.isNoSubstitutionTemplateLiteral(expression)) ||
          expression.text.length > 128)) return false;
    }
  }
  return true;
}

export function closedMethodLiteral(context, node, references, resolveString) {
  if (!references || !ts.isExternalModule(context.parsed)) return;
  const hash = node.parent;
  if (!ts.isCallExpression(hash) || hash.questionDotToken || hash.arguments.length !== 1 ||
      hash.arguments[0] !== node || !ts.isReturnStatement(hash.parent)) return;
  const method = hash.parent.parent.parent;
  if (!ts.isMethodDeclaration(method) ||
      returnExpression(method, method.parameters.length) !== hash) return;
  const indices = parameterIndices(context, method);
  if (!indices) return;
  const parts = stringParts(context, node, indices);
  if (!parts) return;
  const declaration = method.parent;
  if (!localClass(context, declaration)) return;
  const ancestors = closedAncestors(context, declaration, references);
  const path = forwardingPath(context, declaration, method, parts);
  if (!ancestors || !path || !closedMembers([declaration, ...ancestors], path.methods)) return;
  const calls = closedCallSites(context, declaration, path.entry, references);
  if (!calls) return;
  return composedArgumentEvidence(calls.map(call => call.arguments), path.parts, resolveString);
}
