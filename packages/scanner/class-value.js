import ts from 'typescript';

function returnExpression(method) {
  if (!ts.isMethodDeclaration(method) || !ts.isIdentifier(method.name) ||
      ['constructor', 'prototype', '__proto__'].includes(method.name.text) ||
      method.modifiers?.length || method.asteriskToken || method.questionToken ||
      method.typeParameters?.length || method.parameters.length ||
      method.body?.statements.length !== 1 || !ts.isReturnStatement(method.body.statements[0])) return;
  return method.body.statements[0].expression;
}

function localClass(context, declaration) {
  return declaration && ts.isClassDeclaration(declaration) &&
    declaration.name && declaration.parent === context.parsed &&
    !declaration.modifiers?.length && !declaration.typeParameters?.length &&
    declaration.members.length <= 16;
}

function literalMethods(declaration, except) {
  const values = new Map();
  for (const method of declaration.members) {
    const expression = returnExpression(method);
    if (!expression || values.has(method.name.text)) return;
    if (method === except) values.set(method.name.text, undefined);
    else {
      if (!(ts.isStringLiteral(expression) || ts.isNoSubstitutionTemplateLiteral(expression)) ||
          expression.text.length > 128) return;
      values.set(method.name.text, expression.text);
    }
  }
  return values;
}

function singleReference(context, declaration, references) {
  const symbol = context.checker.getSymbolAtLocation(declaration.name);
  if (!symbol || symbol.declarations?.length !== 1 || symbol.declarations[0] !== declaration) return;
  const refs = references.get(symbol);
  if (refs?.length !== 2 || !refs.includes(declaration.name)) return;
  return refs.find(ref => ref !== declaration.name);
}

function directInvocation(context, declaration, method, references) {
  const ref = singleReference(context, declaration, references);
  if (!ref || ref.getStart() <= declaration.end) return false;
  const instance = ref.parent;
  if (!ts.isNewExpression(instance) || instance.expression !== ref ||
      instance.typeArguments?.length || instance.arguments?.length !== 0) return false;
  const member = instance.parent;
  if (!ts.isPropertyAccessExpression(member) || member.expression !== instance ||
      member.questionDotToken || member.name.text !== method.name.text) return false;
  const call = member.parent;
  return ts.isCallExpression(call) && call.expression === member && !call.questionDotToken &&
    !call.typeArguments?.length && call.arguments.length === 0 &&
    ts.isExpressionStatement(call.parent) && call.parent.parent === context.parsed;
}

function baseMethods(context, declaration, references) {
  const clauses = declaration.heritageClauses ?? [];
  if (!clauses.length) return new Map();
  if (clauses.length !== 1 || clauses[0].token !== ts.SyntaxKind.ExtendsKeyword ||
      clauses[0].types.length !== 1) return;
  const type = clauses[0].types[0];
  if (!ts.isIdentifier(type.expression) || type.typeArguments?.length) return;
  const base = context.checker.getSymbolAtLocation(type.expression)?.declarations?.[0];
  if (!localClass(context, base) || base.heritageClauses?.length ||
      base.end >= declaration.getStart() || singleReference(context, base, references) !== type.expression) return;
  return literalMethods(base);
}

export function closedClassLiteral(context, node, references) {
  if (!references || !ts.isExternalModule(context.parsed) || node.questionDotToken ||
      node.typeArguments?.length || node.arguments.length !== 0 ||
      !ts.isPropertyAccessExpression(node.expression) || node.expression.questionDotToken ||
      node.expression.expression.kind !== ts.SyntaxKind.ThisKeyword) return;
  const hash = node.parent;
  if (!ts.isCallExpression(hash) || hash.questionDotToken || hash.arguments.length !== 1 ||
      hash.arguments[0] !== node || !ts.isReturnStatement(hash.parent)) return;
  const method = hash.parent.parent.parent;
  if (!ts.isMethodDeclaration(method) || returnExpression(method) !== hash) return;
  const declaration = method.parent;
  if (!localClass(context, declaration) || !directInvocation(context, declaration, method, references)) return;
  const own = literalMethods(declaration, method);
  const base = baseMethods(context, declaration, references);
  if (!own || !base) return;
  const name = node.expression.name.text;
  return own.has(name) ? own.get(name) : base.get(name);
}
