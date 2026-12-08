import ts from 'typescript';
import { classReferences, closedInstances, localClass, returnExpression } from './class-value.js';
import { constructorAssignments, constructorDigestField, thisField } from './class-constructor.js';
import { argumentEvidence } from './class-arguments.js';
import { closedProviderInstances } from './provider-references.js';
import { addProviderReference, literalProviderValue } from './provider-hierarchy.js';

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

function configuredProviderValue(context, declaration, instance, name, references, resolveString) {
  const readers = declaration.members.filter(member => ts.isMethodDeclaration(member) &&
    ts.isIdentifier(member.name) && member.name.text === name);
  if (readers.length !== 1) return;
  const reader = readers[0];
  const expression = returnExpression(reader);
  if (!thisField(expression)) return;
  const selected = constructorDigestField(context, declaration, reader, expression, references);
  if (!selected || instance.arguments.length !== selected.arity) return;
  const resolved = argumentEvidence([instance.arguments], selected.index, resolveString);
  if (typeof resolved?.value === 'string') return resolved;
}

function providerValue(context, instance, name, references, resolveString, uses) {
  if (!ts.isNewExpression(instance) || !ts.isIdentifier(instance.expression) ||
      instance.typeArguments?.length || !instance.arguments ||
      instance.arguments.some(ts.isSpreadElement)) return;
  const declarations = context.checker.getSymbolAtLocation(instance.expression)?.declarations;
  if (declarations?.length !== 1) return;
  const declaration = declarations[0];
  if (!localClass(context, declaration) || declaration.end > instance.getStart() ||
      !addProviderReference(uses, declaration, instance.expression)) return;
  if (instance.arguments.length && declaration.heritageClauses?.length) return;
  const resolved = instance.arguments.length === 0
    ? literalProviderValue(context, declaration, name, uses)
    : configuredProviderValue(context, declaration, instance, name, references, resolveString);
  if (resolved) return { declaration, ...resolved };
}

export function closedDependencyLiteral(context, node, references, resolveString) {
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
  const providers = closedProviderInstances(context, instances, references);
  if (!providers) return;
  const values = new Set();
  const sources = new Set();
  const uses = new Map();
  for (const provider of providers) {
    const resolved = providerValue(context, provider, target.name, references, resolveString, uses);
    if (!resolved || resolved.declaration === declaration) return;
    values.add(resolved.value);
    for (const source of resolved.sources) sources.add(source);
    if (values.size > 2) return;
  }
  for (const [provider, allowed] of uses) {
    const refs = classReferences(context, provider, references);
    if (!refs || refs.length !== allowed.size || !refs.every(ref => allowed.has(ref))) return;
  }
  return { value: values.size === 1 ? [...values][0] : { alternatives: [...values] }, sources };
}
