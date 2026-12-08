import ts from 'typescript';
import { classReferences, closedInstances, localClass, returnExpression } from './class-value.js';
import { constructorAssignments, thisField } from './class-constructor.js';

function providerCall(node) {
  if (!ts.isCallExpression(node) || node.questionDotToken || node.typeArguments?.length ||
      node.arguments.length || !ts.isPropertyAccessExpression(node.expression) ||
      node.expression.questionDotToken || !ts.isIdentifier(node.expression.name)) return;
  const field = thisField(node.expression.expression);
  if (field) return { field, name: node.expression.name.text };
}

function consumerConstructor(context, declaration, method, field) {
  if (declaration.heritageClauses?.length) return;
  const fields = new Set();
  const names = new Set();
  let constructor;
  for (const member of declaration.members) {
    if (ts.isConstructorDeclaration(member)) {
      if (constructor) return;
      constructor = member;
      continue;
    }
    if (ts.isPropertyDeclaration(member) &&
        (ts.isIdentifier(member.name) || ts.isPrivateIdentifier(member.name))) {
      if (member.name.text !== field || member.modifiers?.length ||
          member.initializer || member.questionToken || member.exclamationToken) return;
      fields.add(field);
    } else {
      const expression = returnExpression(member);
      if (!expression || (member !== method &&
          (!(ts.isStringLiteral(expression) || ts.isNoSubstitutionTemplateLiteral(expression)) ||
           expression.text.length > 128))) return;
    }
    if (names.has(member.name.text)) return;
    names.add(member.name.text);
  }
  if (!constructor || fields.size !== 1 || constructor.parameters.length !== 1) return;
  if (constructorAssignments(context, constructor, fields)?.get(field) === 0) return constructor;
}

function providerValue(context, instance, name) {
  if (!ts.isNewExpression(instance) || !ts.isIdentifier(instance.expression) ||
      instance.typeArguments?.length || instance.arguments?.length !== 0) return;
  const declarations = context.checker.getSymbolAtLocation(instance.expression)?.declarations;
  if (declarations?.length !== 1) return;
  const declaration = declarations[0];
  if (!localClass(context, declaration) || declaration.heritageClauses?.length ||
      declaration.end > instance.getStart()) return;
  const names = new Set();
  let value;
  for (const method of declaration.members) {
    const expression = returnExpression(method);
    if (!expression || names.has(method.name.text) ||
        (!(ts.isStringLiteral(expression) || ts.isNoSubstitutionTemplateLiteral(expression))) ||
        expression.text.length > 128) return;
    names.add(method.name.text);
    if (method.name.text === name) value = expression.text;
  }
  if (value !== undefined) return { declaration, value };
}

export function closedDependencyLiteral(context, node, references) {
  if (!references || !ts.isExternalModule(context.parsed)) return;
  const target = providerCall(node);
  if (!target) return;
  const hash = node.parent;
  if (!ts.isCallExpression(hash) || hash.questionDotToken || hash.arguments.length !== 1 ||
      hash.arguments[0] !== node || !ts.isReturnStatement(hash.parent)) return;
  const method = hash.parent.parent.parent;
  if (!ts.isMethodDeclaration(method) || returnExpression(method) !== hash) return;
  const declaration = method.parent;
  if (!localClass(context, declaration) ||
      !consumerConstructor(context, declaration, method, target.field)) return;
  const instances = closedInstances(context, declaration, method, references, 1);
  if (!instances) return;
  const values = new Set();
  const uses = new Map();
  for (const instance of instances) {
    const provider = instance.arguments[0];
    const resolved = providerValue(context, provider, target.name);
    if (!resolved || resolved.declaration === declaration) return;
    if (!uses.has(resolved.declaration)) uses.set(resolved.declaration, new Set());
    uses.get(resolved.declaration).add(provider.expression);
    values.add(resolved.value);
    if (values.size > 2) return;
  }
  for (const [provider, allowed] of uses) {
    const refs = classReferences(context, provider, references);
    if (!refs || refs.length !== allowed.size || !refs.every(ref => allowed.has(ref))) return;
  }
  return values.size === 1 ? [...values][0] : { alternatives: [...values] };
}
