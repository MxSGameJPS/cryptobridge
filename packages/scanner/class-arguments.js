import ts from 'typescript';

function primitiveArgument(node) {
  return (ts.isStringLiteral(node) || ts.isNoSubstitutionTemplateLiteral(node))
    ? node.text.length <= 128
    : ts.isNumericLiteral(node) || node.kind === ts.SyntaxKind.TrueKeyword ||
      node.kind === ts.SyntaxKind.FalseKeyword || node.kind === ts.SyntaxKind.NullKeyword;
}

export function composedArgumentEvidence(argumentLists, parts, resolveString) {
  const selected = new Set(parts.filter(part => typeof part === 'number'));
  const values = new Set();
  const sources = new Set();
  for (const args of argumentLists) {
    const resolvedArgs = new Map();
    for (const [index, argument] of args.entries()) {
      if (!selected.has(index) && primitiveArgument(argument)) continue;
      const resolved = resolveString(argument);
      if (!resolved) return;
      if (!selected.has(index)) continue;
      resolvedArgs.set(index, resolved.value);
      for (const source of resolved.sources) sources.add(source);
    }
    let value = '';
    for (const part of parts) {
      const fragment = typeof part === 'number' ? resolvedArgs.get(part) : part;
      if (typeof fragment !== 'string' || value.length + fragment.length > 128) return;
      value += fragment;
    }
    values.add(value);
    if (values.size > 2) return;
  }
  if (!values.size) return;
  return { value: values.size === 1 ? [...values][0] : { alternatives: [...values] }, sources };
}

export function argumentEvidence(argumentLists, selectedIndex, resolveString) {
  return composedArgumentEvidence(argumentLists, [selectedIndex], resolveString);
}
