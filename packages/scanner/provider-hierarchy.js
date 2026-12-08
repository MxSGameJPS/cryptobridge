import ts from 'typescript';
import { localClass, returnExpression } from './class-value.js';

const maxAncestors = 4;
const maxClasses = 64;

export function addProviderReference(uses, declaration, reference) {
  if (!uses.has(declaration)) uses.set(declaration, new Set());
  uses.get(declaration).add(reference);
  return uses.size <= maxClasses;
}

export function providerChain(context, declaration, uses) {
  const chain = [declaration];
  let current = declaration;
  for (let depth = 0; ; depth++) {
    const clauses = current.heritageClauses ?? [];
    if (!clauses.length) return chain;
    if (depth >= maxAncestors || clauses.length !== 1 ||
        clauses[0].token !== ts.SyntaxKind.ExtendsKeyword || clauses[0].types.length !== 1) return;
    const type = clauses[0].types[0];
    if (!ts.isIdentifier(type.expression) || type.typeArguments?.length) return;
    const declarations = context.checker.getSymbolAtLocation(type.expression)?.declarations;
    if (declarations?.length !== 1) return;
    const base = declarations[0];
    if (!localClass(context, base) || base.end > current.getStart() ||
        !addProviderReference(uses, base, type.expression)) return;
    chain.push(base);
    current = base;
  }
}

export function literalProviderValue(chain, name) {
  let value;
  for (const current of chain) {
    const names = new Set();
    for (const method of current.members) {
      const expression = returnExpression(method);
      if (!expression || names.has(method.name.text) ||
          (!(ts.isStringLiteral(expression) || ts.isNoSubstitutionTemplateLiteral(expression)) ||
           expression.text.length > 128)) return;
      names.add(method.name.text);
      if (method.name.text === name && value === undefined) value = expression.text;
    }
  }
  if (value !== undefined) return { value, sources: [] };
}
