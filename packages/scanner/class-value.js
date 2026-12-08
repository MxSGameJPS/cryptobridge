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

const maxInvocations = 32;
const maxAncestors = 4;

function classReferences(context, declaration, references) {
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
  return ts.isCallExpression(call) && call.expression === member && !call.questionDotToken &&
    !call.typeArguments?.length && call.arguments.length === 0 &&
    ts.isExpressionStatement(call.parent) && call.parent.parent === context.parsed;
}

function instanceInvocations(context, instance, method, references) {
  if (directInvocation(context, instance, method)) return 1;
  const variable = instance.parent;
  if (!ts.isVariableDeclaration(variable) || variable.initializer !== instance ||
      !ts.isIdentifier(variable.name) || !ts.isVariableDeclarationList(variable.parent) ||
      !(variable.parent.flags & ts.NodeFlags.Const) ||
      variable.parent.declarations.length !== 1 ||
      !ts.isVariableStatement(variable.parent.parent) ||
      variable.parent.parent.modifiers?.length ||
      variable.parent.parent.parent !== context.parsed) return;
  const symbol = context.checker.getSymbolAtLocation(variable.name);
  if (!symbol || symbol.declarations?.length !== 1 || symbol.declarations[0] !== variable) return;
  const refs = references.get(symbol);
  if (!refs || refs.length < 2 || refs.length > maxInvocations + 1 ||
      !refs.includes(variable.name)) return;
  const uses = refs.filter(ref => ref !== variable.name);
  if (!uses.every(ref => ref.getStart() >= variable.parent.parent.end &&
      directInvocation(context, ref, method))) return;
  return uses.length;
}

function closedInstances(context, declaration, method, references, arity = 0) {
  const refs = classReferences(context, declaration, references);
  if (!refs) return false;
  let count = 0;
  const instances = [];
  for (const ref of refs) {
    if (ref.getStart() < declaration.end) return false;
    const instance = ref.parent;
    if (!ts.isNewExpression(instance) || instance.expression !== ref ||
        instance.typeArguments?.length || instance.arguments?.length !== arity) return;
    const invocations = instanceInvocations(context, instance, method, references);
    if (!invocations || (count += invocations) > maxInvocations) return;
    instances.push(instance);
  }
  return count > 0 ? instances : undefined;
}

function baseMethods(context, declaration, references) {
  const values = new Map();
  let current = declaration;
  for (let depth = 0; ; depth++) {
    const clauses = current.heritageClauses ?? [];
    if (!clauses.length) return values;
    if (depth >= maxAncestors || clauses.length !== 1 ||
        clauses[0].token !== ts.SyntaxKind.ExtendsKeyword || clauses[0].types.length !== 1) return;
    const type = clauses[0].types[0];
    if (!ts.isIdentifier(type.expression) || type.typeArguments?.length) return;
    const base = context.checker.getSymbolAtLocation(type.expression)?.declarations?.[0];
    if (!localClass(context, base) || base.end > current.getStart()) return;
    const refs = classReferences(context, base, references);
    if (refs?.length !== 1 || refs[0] !== type.expression) return;
    const methods = literalMethods(base);
    if (!methods) return;
    for (const [name, value] of methods) {
      if (!values.has(name)) values.set(name, value);
    }
    current = base;
  }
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


function thisField(node) {
  if (node && ts.isPropertyAccessExpression(node) && !node.questionDotToken &&
      node.expression.kind === ts.SyntaxKind.ThisKeyword &&
      (ts.isPrivateIdentifier(node.name) || ts.isIdentifier(node.name)) &&
      !['constructor', 'prototype', '__proto__'].includes(node.name.text)) return node.name.text;
}

function constructorField(context, constructor, field) {
  if (constructor.modifiers?.length || constructor.parameters.length !== 1 ||
      constructor.body?.statements.length !== 1) return false;
  const parameter = constructor.parameters[0];
  if (!ts.isIdentifier(parameter.name) || parameter.modifiers?.length ||
      parameter.initializer || parameter.dotDotDotToken || parameter.questionToken) return false;
  const statement = constructor.body.statements[0];
  if (!ts.isExpressionStatement(statement)) return false;
  const assignment = statement.expression;
  if (!ts.isBinaryExpression(assignment) || assignment.operatorToken.kind !== ts.SyntaxKind.EqualsToken ||
      thisField(assignment.left) !== field || !ts.isIdentifier(assignment.right)) return false;
  const symbol = context.checker.getSymbolAtLocation(parameter.name);
  return Boolean(symbol && context.checker.getSymbolAtLocation(assignment.right) === symbol);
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
  let constructor, property;
  for (const member of declaration.members) {
    if (ts.isConstructorDeclaration(member)) {
      if (constructor || !constructorField(context, member, field)) return;
      constructor = member;
      continue;
    }
    if (ts.isPropertyDeclaration(member) && (ts.isIdentifier(member.name) || ts.isPrivateIdentifier(member.name))) {
      if (property || member.name.text !== field || member.modifiers?.length ||
          member.initializer || member.questionToken || member.exclamationToken) return;
      property = member;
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
  return constructor && property ? field : undefined;
}

export function closedConstructorLiteral(context, node, references) {
  if (!references || !ts.isExternalModule(context.parsed)) return;
  const hash = node.parent;
  if (!ts.isCallExpression(hash) || hash.questionDotToken || hash.arguments.length !== 1 ||
      hash.arguments[0] !== node || !ts.isReturnStatement(hash.parent)) return;
  const method = hash.parent.parent.parent;
  if (!ts.isMethodDeclaration(method) || returnExpression(method) !== hash) return;
  const declaration = method.parent;
  if (!localClass(context, declaration) || !constructorDigestField(context, declaration, method, node)) return;
  const instances = closedInstances(context, declaration, method, references, 1);
  if (!instances) return;
  const values = new Set();
  for (const instance of instances) {
    const argument = instance.arguments[0];
    if (!(ts.isStringLiteral(argument) || ts.isNoSubstitutionTemplateLiteral(argument)) ||
        argument.text.length > 128) return;
    values.add(argument.text);
    if (values.size > 2) return;
  }
  return values.size === 1 ? [...values][0] : { alternatives: [...values] };
}
