import ts from 'typescript';

const cache = new WeakMap();

function nativeModule(node) {
  return node && ts.isStringLiteral(node) && (node.text === 'crypto' || node.text === 'node:crypto');
}

function nativeRequire(node) {
  return node && ts.isCallExpression(node) && ts.isIdentifier(node.expression) &&
    node.expression.text === 'require' && node.arguments.length === 1 && nativeModule(node.arguments[0]);
}

function collectNames(source) {
  const names = new Set(['crypto']);
  const pending = [source];
  let visited = 0;
  while (pending.length) {
    const node = pending.pop();
    if (++visited > 100000) return null;
    if (ts.isImportDeclaration(node) && nativeModule(node.moduleSpecifier)) {
      const clause = node.importClause;
      if (clause?.name) names.add(clause.name.text);
      const bindings = clause?.namedBindings;
      if (bindings && ts.isNamespaceImport(bindings)) names.add(bindings.name.text);
      else if (bindings && ts.isNamedImports(bindings)) {
        for (const element of bindings.elements) names.add(element.name.text);
      }
    } else if (ts.isVariableDeclaration(node) && nativeRequire(node.initializer)) {
      if (ts.isIdentifier(node.name)) names.add(node.name.text);
      else if (ts.isObjectBindingPattern(node.name)) {
        for (const element of node.name.elements) {
          if (ts.isIdentifier(element.name)) names.add(element.name.text);
        }
      }
    }
    ts.forEachChild(node, child => { pending.push(child); });
  }
  return names;
}

// EN: This is a name prefilter, not provenance; on exhaustion every name remains a candidate.
// ES: Es un prefiltro de nombres, no de procedencia; al agotar el límite todo nombre sigue siendo candidato.
// PT: É um pré-filtro de nomes, não de proveniência; ao esgotar o limite todo nome continua candidato.
export function possibleNativeName(source, name) {
  if (!cache.has(source)) cache.set(source, collectNames(source));
  const names = cache.get(source);
  return names === null || names.has(name);
}
