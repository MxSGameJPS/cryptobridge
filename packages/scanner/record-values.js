import ts from 'typescript';
import { recordReferences } from './source-resolver.js';
import { stringLiteralValue, property } from './ast-values.js';
import { callee } from './binding-flow.js';
import { argumentsFor } from './operation-arguments.js';

function recordAccess(node) {
  const access = node.parent;
  let name;
  if (ts.isPropertyAccessExpression(access) && access.expression === node && !access.questionDotToken) {
    name = access.name.text;
  } else if (ts.isElementAccessExpression(access) && access.expression === node &&
      !access.questionDotToken && ts.isStringLiteral(access.argumentExpression)) {
    name = access.argumentExpression.text;
  }
  if (name && !['__proto__', 'constructor', 'prototype'].includes(name)) return { access, name };
}

function readOnlyReference(context, node, record) {
  const member = recordAccess(node);
  if (!member) return false;
  const { access, name } = member;
  const value = property(record, name);
  if (!value || !(ts.isStringLiteral(value) || ts.isNoSubstitutionTemplateLiteral(value))) return false;
  const parent = access.parent;
  if (ts.isCallExpression(parent) && parent.arguments.includes(access) && !parent.questionDotToken) {
    const binding = callee(context, parent.expression);
    const operation = binding && argumentsFor(context, binding, parent.arguments);
    return !!operation?.values.some(argument => argument === access || argument?.argument === access);
  }
  return ts.isVariableDeclaration(parent) && parent.initializer === access &&
    ts.isIdentifier(parent.name) && ts.isVariableDeclarationList(parent.parent) &&
    !!(parent.parent.flags & ts.NodeFlags.Const);
}

function stableRecord(context, declaration, record, references) {
  if (references.length === 2) return true;
  if (!ts.isExternalModule(context.parsed) || references.length > 64) return false;
  if (record.properties.some(item => !ts.isPropertyAssignment(item) ||
      ts.isComputedPropertyName(item.name) ||
      ['__proto__', 'constructor', 'prototype'].includes(item.name.text) ||
      !(ts.isStringLiteral(item.initializer) || ts.isNoSubstitutionTemplateLiteral(item.initializer)))) return false;
  const names = record.properties.map(item => item.name.text);
  if (new Set(names).size !== names.length) return false;
  return references.every(reference => reference === declaration.name ||
    (reference.getStart() > declaration.getStart() && readOnlyReference(context, reference, record)));
}

export function localRecord(context, node, state, depth = 0) {
  if (!node || depth > 16 || --state.remaining < 0) return;
  if (ts.isParenthesizedExpression(node)) return localRecord(context, node.expression, state, depth + 1);
  if (ts.isObjectLiteralExpression(node)) return node;
  if (!ts.isIdentifier(node)) return;
  const symbol = context.checker.getSymbolAtLocation(node);
  const declarations = symbol?.declarations;
  if (declarations?.length !== 1) return;
  const declaration = declarations[0];
  if (!ts.isVariableDeclaration(declaration) || !ts.isIdentifier(declaration.name) ||
      !ts.isVariableDeclarationList(declaration.parent) || !(declaration.parent.flags & ts.NodeFlags.Const) ||
      !ts.isVariableStatement(declaration.parent.parent) ||
      declaration.parent.parent.modifiers?.some(modifier =>
        modifier.kind === ts.SyntaxKind.ExportKeyword || modifier.kind === ts.SyntaxKind.DeclareKeyword) ||
      declaration.getStart() >= node.getStart()) return;
  const references = recordReferences(context)?.get(symbol);
  if (!references || references.length < 2 || references.length > 64) return;
  const record = localRecord(context, declaration.initializer, state, depth + 1);
  if (record && stableRecord(context, declaration, record, references)) return record;
}

function recordDeclaration(context, symbol) {
  const declarations = symbol?.declarations ?? [];
  const variables = declarations.filter(ts.isVariableDeclaration);
  if (variables.length !== 1) return;
  const declaration = variables[0];
  if (declarations.some(item => item !== declaration &&
      (!ts.isIdentifier(item) || !recordAccess(item) ||
        context.checker.getSymbolAtLocation(item) !== symbol))) return;
  if (!ts.isIdentifier(declaration.name) ||
      !ts.isVariableDeclarationList(declaration.parent) ||
      !(declaration.parent.flags & ts.NodeFlags.Const) ||
      declaration.parent.declarations.length !== 1 ||
      !ts.isVariableStatement(declaration.parent.parent) ||
      declaration.parent.parent.modifiers?.length) return;
  return declaration;
}

function directFieldAssignment(context, statement, bindings, name) {
  if (ts.isBlock(statement)) {
    if (statement.statements.length !== 1) return;
    statement = statement.statements[0];
  }
  if (!ts.isExpressionStatement(statement)) return;
  const expression = statement.expression;
  if (!ts.isBinaryExpression(expression) ||
      expression.operatorToken.kind !== ts.SyntaxKind.EqualsToken) return;
  const access = expression.left;
  if (!ts.isPropertyAccessExpression(access) && !ts.isElementAccessExpression(access)) return;
  if (!ts.isIdentifier(access.expression) ||
      !bindings.has(context.checker.getSymbolAtLocation(access.expression)) ||
      recordAccess(access.expression)?.name !== name) return;
  return expression;
}

function fieldAssignmentEffect(context, member, block, bindings) {
  const { access, name } = member;
  const expression = access.parent;
  if (!ts.isBinaryExpression(expression) || expression.left !== access ||
      expression.operatorToken.kind !== ts.SyntaxKind.EqualsToken ||
      !ts.isExpressionStatement(expression.parent)) return;
  const statement = expression.parent;
  if (statement.parent === block) {
    return { position: statement.getStart(), value: stringLiteralValue(expression.right) };
  }
  const branch = ts.isBlock(statement.parent) ? statement.parent : statement;
  const conditional = branch.parent;
  if (!ts.isIfStatement(conditional) || conditional.parent !== block || !conditional.elseStatement) return;
  const first = directFieldAssignment(context, conditional.thenStatement, bindings, name);
  const second = directFieldAssignment(context, conditional.elseStatement, bindings, name);
  if (!first || !second || (expression !== first && expression !== second)) return;
  const left = stringLiteralValue(first.right);
  const right = stringLiteralValue(second.right);
  return { position: conditional.getStart(), value: joinedStrings(left, right) };
}

export function orderedRecordValue(context, node, name, state) {
  if (!node || !ts.isIdentifier(node) || !ts.isExternalModule(context.parsed) ||
      recordAccess(node)?.name !== name) return;
  const symbol = context.checker.getSymbolAtLocation(node);
  let declaration = recordDeclaration(context, symbol);
  if (!declaration || declaration.getStart() >= node.getStart()) return;
  const block = declaration.parent.parent.parent;
  if (!ts.isSourceFile(block) && !ts.isBlock(block)) return;
  const aliases = new Set();
  let current = symbol;
  while (true) {
    if (--state.remaining < 0 || aliases.size >= 8 || aliases.has(current)) return;
    aliases.add(current);
    const initializer = declaration.initializer;
    if (!initializer) return;
    if (!ts.isIdentifier(initializer)) break;
    current = context.checker.getSymbolAtLocation(initializer);
    const parent = recordDeclaration(context, current);
    if (!parent || parent.parent.parent.parent !== block ||
        parent.getStart() >= declaration.getStart()) return;
    declaration = parent;
  }
  const record = declaration.initializer;
  if (!record || !ts.isObjectLiteralExpression(record) || record.properties.length > 64) return;
  const fields = new Map();
  for (const item of record.properties) {
    if (--state.remaining < 0 || !ts.isPropertyAssignment(item) ||
        (!ts.isIdentifier(item.name) && !ts.isStringLiteral(item.name)) ||
        ['__proto__', 'constructor', 'prototype'].includes(item.name.text) ||
        fields.has(item.name.text)) return;
    const value = stringLiteralValue(item.initializer);
    if (value === undefined) return;
    fields.set(item.name.text, value);
  }
  if (!fields.has(name)) return;
  const references = recordReferences(context);
  if (!references) return;
  const queue = [current];
  const visited = new Set(queue);
  let referenceCount = 0;
  let selected = fields.get(name);
  let latest = declaration.getStart();
  const writes = [];
  for (let i = 0; i < queue.length; i++) {
    const binding = queue[i];
    const declared = recordDeclaration(context, binding);
    const refs = references.get(binding);
    if (!declared || !refs?.includes(declared.name)) return;
    if (binding === symbol && !refs.includes(node)) return;
    for (const ref of refs) {
      if (++referenceCount > 64 || --state.remaining < 0) return;
      if (ref === declared.name) continue;
      if (ref.getStart() <= declared.getStart()) return;
      const parent = ref.parent;
      if (ts.isVariableDeclaration(parent) && parent.initializer === ref &&
          ts.isIdentifier(parent.name)) {
        const alias = context.checker.getSymbolAtLocation(parent.name);
        if (recordDeclaration(context, alias) !== parent ||
            parent.parent.parent.parent !== block || visited.has(alias) || queue.length >= 8) return;
        visited.add(alias);
        queue.push(alias);
        continue;
      }
      const member = recordAccess(ref);
      if (!member || !fields.has(member.name)) return;
      const { access } = member;
      const use = access.parent;
      if (ts.isBinaryExpression(use) && use.left === access &&
          use.operatorToken.kind === ts.SyntaxKind.EqualsToken &&
          ts.isExpressionStatement(use.parent)) {
        if (ref === node) return;
        writes.push(member);
        continue;
      }
      if (ts.isCallExpression(use) && use.arguments.includes(access) &&
          !use.questionDotToken && !use.arguments.some(ts.isSpreadElement) &&
          ts.isExpressionStatement(use.parent) && use.parent.parent === block &&
          readOnlyReference(context, ref, record)) continue;
      if (ts.isVariableDeclaration(use) && use.initializer === access &&
          ts.isIdentifier(use.name) && ts.isVariableDeclarationList(use.parent) &&
          (use.parent.flags & ts.NodeFlags.Const) &&
          ts.isVariableStatement(use.parent.parent) && use.parent.parent.parent === block) continue;
      return;
    }
  }
  if (!writes.length || !visited.has(symbol)) return;
  for (const member of writes) {
    if (--state.remaining < 0) return;
    const effect = fieldAssignmentEffect(context, member, block, visited);
    if (!effect) return;
    if (member.name === name && effect.position < node.getStart() && effect.position > latest) {
      latest = effect.position;
      selected = effect.value;
    }
  }
  return selected;
}

export function literalEnumMember(context, object, name, state) {
  if (!object || !ts.isIdentifier(object) || !ts.isExternalModule(context.parsed)) return;
  const symbol = context.checker.getSymbolAtLocation(object);
  const declaration = symbol?.declarations?.length === 1 ? symbol.declarations[0] : undefined;
  if (!declaration || !ts.isEnumDeclaration(declaration) || declaration.parent !== context.parsed ||
      declaration.modifiers?.length || declaration.getStart() >= object.getStart() ||
      declaration.members.length > 64) return;
  const refs = recordReferences(context)?.get(symbol);
  if (!refs || refs.length !== 2 || !refs.includes(declaration.name) || !refs.includes(object)) return;
  const access = recordAccess(object);
  if (access?.name !== name) return;
  const call = access.access.parent;
  if (!ts.isCallExpression(call) || !call.arguments.includes(access.access) ||
      call.questionDotToken || call.arguments.some(ts.isSpreadElement) ||
      !ts.isExpressionStatement(call.parent) || call.parent.parent !== context.parsed) return;
  const binding = callee(context, call.expression);
  const operation = binding && argumentsFor(context, binding, call.arguments);
  if (!operation?.values.some(value => value === access.access)) return;
  const names = new Set();
  let selected;
  for (const member of declaration.members) {
    if (--state.remaining < 0 || (!ts.isIdentifier(member.name) && !ts.isStringLiteral(member.name)) ||
        names.has(member.name.text) || ['__proto__', 'prototype', 'constructor'].includes(member.name.text)) return;
    names.add(member.name.text);
    const value = stringLiteralValue(member.initializer);
    if (value === undefined) return;
    if (member.name.text === name) selected = value;
  }
  return selected;
}

export function joinedStrings(left, right) {
  if (left === right) return left;
  return { alternatives: [left, right] };
}
