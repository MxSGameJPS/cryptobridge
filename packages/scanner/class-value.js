import ts from 'typescript';

export function returnExpression(method, arity = 0) {
  if (!ts.isMethodDeclaration(method) || !ts.isIdentifier(method.name) ||
      ['constructor', 'prototype', '__proto__'].includes(method.name.text) ||
      method.modifiers?.length || method.asteriskToken || method.questionToken ||
      method.typeParameters?.length || method.parameters.length !== arity ||
      method.body?.statements.length !== 1 || !ts.isReturnStatement(method.body.statements[0])) return;
  return method.body.statements[0].expression;
}

export function localClass(context, declaration) {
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

const maxInvocations = 32;
const maxAncestors = 4;
const maxAliasDepth = 8;
const maxAliases = 32;

export function classReferences(context, declaration, references) {
  const symbol = context.checker.getSymbolAtLocation(declaration.name);
  if (!symbol || symbol.declarations?.length !== 1 || symbol.declarations[0] !== declaration) return;
  const refs = references.get(symbol);
  if (!refs || refs.length < 2 || refs.length > maxInvocations + 1 ||
      !refs.includes(declaration.name)) return;
  return refs.filter(ref => ref !== declaration.name);
}

function directInvocation(context, receiver, method) {
  const member = receiver.parent;
  if (!ts.isPropertyAccessExpression(member) || member.expression !== receiver ||
      member.questionDotToken || member.name.text !== method.name.text) return false;
  const call = member.parent;
  if (ts.isCallExpression(call) && call.expression === member && !call.questionDotToken &&
      !call.typeArguments?.length && call.arguments.length === method.parameters.length &&
      !call.arguments.some(ts.isSpreadElement) &&
      ts.isExpressionStatement(call.parent) && call.parent.parent === context.parsed) return call;
}

export function localConst(context, initializer) {
  const variable = initializer.parent;
  if (!ts.isVariableDeclaration(variable) || variable.initializer !== initializer ||
      !ts.isIdentifier(variable.name) || !ts.isVariableDeclarationList(variable.parent) ||
      !(variable.parent.flags & ts.NodeFlags.Const) ||
      variable.parent.declarations.length !== 1 ||
      !ts.isVariableStatement(variable.parent.parent) ||
      variable.parent.parent.modifiers?.length ||
      variable.parent.parent.parent !== context.parsed) return;
  return variable;
}

function bindingInvocations(context, variable, method, references, budget, depth = 0) {
  const symbol = context.checker.getSymbolAtLocation(variable.name);
  if (!symbol || symbol.declarations?.length !== 1 || symbol.declarations[0] !== variable) return;
  const refs = references.get(symbol);
  if (!refs || refs.length < 2 || refs.length > maxInvocations + maxAliases + 1 ||
      !refs.includes(variable.name)) return;
  let count = 0;
  for (const ref of refs) {
    if (ref === variable.name) continue;
    if (ref.getStart() < variable.parent.parent.end) return;
    const call = directInvocation(context, ref, method);
    if (call) {
      budget.calls?.push(call);
      count++;
    } else {
      const alias = localConst(context, ref);
      if (!alias || depth >= maxAliasDepth || --budget.aliases < 0) return;
      const invocations = bindingInvocations(context, alias, method, references, budget, depth + 1);
      if (!invocations) return;
      count += invocations;
    }
    if (count > maxInvocations) return;
  }
  return count;
}

function instanceInvocations(context, instance, method, references, budget) {
  const call = directInvocation(context, instance, method);
  if (call) {
    budget.calls?.push(call);
    return 1;
  }
  const variable = localConst(context, instance);
  if (variable) return bindingInvocations(context, variable, method, references, budget);
}

export function closedInstances(context, declaration, method, references, arity = 0, calls) {
  const refs = classReferences(context, declaration, references);
  if (!refs) return false;
  let count = 0;
  const instances = [];
  const budget = { aliases: maxAliases, calls };
  for (const ref of refs) {
    if (ref.getStart() < declaration.end) return false;
    const instance = ref.parent;
    if (!ts.isNewExpression(instance) || instance.expression !== ref ||
        instance.typeArguments?.length || instance.arguments?.length !== arity) return;
    const invocations = instanceInvocations(context, instance, method, references, budget);
    if (!invocations || (count += invocations) > maxInvocations) return;
    instances.push(instance);
  }
  return count > 0 ? instances : undefined;
}

export function closedCallSites(context, declaration, method, references) {
  const calls = [];
  if (closedInstances(context, declaration, method, references, 0, calls)) return calls;
}

export function closedAncestors(context, declaration, references) {
  const ancestors = [];
  let current = declaration;
  for (let depth = 0; ; depth++) {
    const clauses = current.heritageClauses ?? [];
    if (!clauses.length) return ancestors;
    if (depth >= maxAncestors || clauses.length !== 1 ||
        clauses[0].token !== ts.SyntaxKind.ExtendsKeyword || clauses[0].types.length !== 1) return;
    const type = clauses[0].types[0];
    if (!ts.isIdentifier(type.expression) || type.typeArguments?.length) return;
    const base = context.checker.getSymbolAtLocation(type.expression)?.declarations?.[0];
    if (!localClass(context, base) || base.end > current.getStart()) return;
    const refs = classReferences(context, base, references);
    if (refs?.length !== 1 || refs[0] !== type.expression) return;
    ancestors.push(base);
    current = base;
  }
}

function baseMethods(context, declaration, references) {
  const ancestors = closedAncestors(context, declaration, references);
  if (!ancestors) return;
  const values = new Map();
  for (const ancestor of ancestors) {
    const methods = literalMethods(ancestor);
    if (!methods) return;
    for (const [name, value] of methods) {
      if (!values.has(name)) values.set(name, value);
    }
  }
  return values;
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
  if (!localClass(context, declaration) || !closedInstances(context, declaration, method, references)) return;
  const own = literalMethods(declaration, method);
  const base = baseMethods(context, declaration, references);
  if (!own || !base) return;
  const name = node.expression.name.text;
  return own.has(name) ? own.get(name) : base.get(name);
}
