import ts from 'typescript';

function primitiveArgument(node) {
  return (ts.isStringLiteral(node) || ts.isNoSubstitutionTemplateLiteral(node))
    ? node.text.length <= 128
    : ts.isNumericLiteral(node) || node.kind === ts.SyntaxKind.TrueKeyword ||
      node.kind === ts.SyntaxKind.FalseKeyword || node.kind === ts.SyntaxKind.NullKeyword;
}

export function argumentEvidence(argumentLists, selectedIndex, resolveString) {
  const values = new Set();
  const sources = new Set();
  for (const args of argumentLists) {
    for (const [index, argument] of args.entries()) {
      if (index !== selectedIndex && primitiveArgument(argument)) continue;
      const resolved = resolveString(argument);
      if (!resolved) return;
      if (index !== selectedIndex) continue;
      values.add(resolved.value);
      for (const source of resolved.sources) sources.add(source);
      if (values.size > 2) return;
    }
  }
  return { value: values.size === 1 ? [...values][0] : { alternatives: [...values] }, sources };
}
