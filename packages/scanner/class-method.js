import ts from 'typescript';
import { closedAncestors, closedCallSites, localClass, returnExpression } from './class-value.js';
import { argumentEvidence } from './class-arguments.js';

const maxParameters = 8;

function parameterIndex(context, method, argument) {
  if (method.parameters.length < 1 || method.parameters.length > maxParameters) return;
  const selected = context.checker.getSymbolAtLocation(argument);
  const symbols = new Set();
  let result;
  for (const [index, parameter] of method.parameters.entries()) {
    if (!ts.isIdentifier(parameter.name) || parameter.name.text === 'this' ||
        parameter.modifiers?.length || parameter.initializer ||
        parameter.dotDotDotToken || parameter.questionToken) return;
    const symbol = context.checker.getSymbolAtLocation(parameter.name);
    if (!symbol || symbols.has(symbol)) return;
    symbols.add(symbol);
    if (symbol === selected) result = index;
  }
  return result;
}

function closedMembers(chain, method) {
  for (const owner of chain) {
    const names = new Set();
    for (const member of owner.members) {
      const expression = returnExpression(member, member === method ? method.parameters.length : 0);
      if (!expression || names.has(member.name.text)) return false;
      names.add(member.name.text);
      if (member !== method &&
          (!(ts.isStringLiteral(expression) || ts.isNoSubstitutionTemplateLiteral(expression)) ||
          expression.text.length > 128)) return false;
    }
  }
  return true;
}

export function closedMethodLiteral(context, node, references, resolveString) {
  if (!references || !ts.isExternalModule(context.parsed) || !ts.isIdentifier(node)) return;
  const hash = node.parent;
  if (!ts.isCallExpression(hash) || hash.questionDotToken || hash.arguments.length !== 1 ||
      hash.arguments[0] !== node || !ts.isReturnStatement(hash.parent)) return;
  const method = hash.parent.parent.parent;
  if (!ts.isMethodDeclaration(method) ||
      returnExpression(method, method.parameters.length) !== hash) return;
  const index = parameterIndex(context, method, node);
  if (index === undefined) return;
  const declaration = method.parent;
  if (!localClass(context, declaration)) return;
  const ancestors = closedAncestors(context, declaration, references);
  if (!ancestors || !closedMembers([declaration, ...ancestors], method)) return;
  const calls = closedCallSites(context, declaration, method, references);
  if (!calls) return;
  return argumentEvidence(calls.map(call => call.arguments), index, resolveString);
}
