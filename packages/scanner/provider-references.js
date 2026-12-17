import ts from 'typescript';
import { localConst } from './class-value.js';

const maxAliasDepth = 8;
const maxAliases = 32;

export function closedProviderInstances(context, consumers, references) {
  const bindings = new Map();
  const aliases = new Set();
  const instances = new Set();
  for (const consumer of consumers) {
    let node = consumer.arguments[0];
    let depth = 0;
    while (ts.isIdentifier(node)) {
      const symbol = context.checker.getSymbolAtLocation(node);
      const declarations = symbol?.declarations;
      if (declarations?.length !== 1) return;
      const declaration = declarations[0];
      if (!ts.isVariableDeclaration(declaration) || !declaration.initializer ||
          localConst(context, declaration.initializer) !== declaration ||
          node.getStart() < declaration.parent.parent.end) return;
      if (!bindings.has(declaration)) bindings.set(declaration, { symbol, uses: new Set() });
      bindings.get(declaration).uses.add(node);
      node = declaration.initializer;
      if (ts.isIdentifier(node)) {
        aliases.add(declaration);
        if (++depth > maxAliasDepth || aliases.size > maxAliases) return;
      }
    }
    if (!ts.isNewExpression(node)) return;
    instances.add(node);
  }
  for (const [declaration, { symbol, uses }] of bindings) {
    const refs = references.get(symbol);
    if (!refs || refs.length !== uses.size + 1 || !refs.includes(declaration.name) ||
        !refs.every(ref => ref === declaration.name || uses.has(ref))) return;
  }
  return [...instances];
}
