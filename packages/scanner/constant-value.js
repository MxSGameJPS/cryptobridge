import ts from 'typescript';
import { closedClassLiteral } from './class-value.js';
import { closedConstructorLiteral } from './class-constructor.js';
import { closedMethodLiteral } from './class-method.js';
import { closedDependencyLiteral } from './class-dependency.js';
import { closedMapLiteral } from './closed-map.js';
import { requiredLiteral } from './commonjs-literal.js';
import { importedConstant, recordReferences } from './source-resolver.js';
import { memberAccess, cryptoBinding } from './module-binding.js';
import { stringLiteralValue, property } from './ast-values.js';
import { localRecord, orderedRecordValue, literalEnumMember, joinedStrings } from './record-values.js';
import { callee } from './binding-flow.js';
import { argumentsFor } from './operation-arguments.js';

export function arrowHelper(context, expression) {
  if (!ts.isIdentifier(expression)) return;
  const declarations = context.checker.getSymbolAtLocation(expression)?.declarations;
  if (declarations?.length !== 1) return;
  const declaration = declarations[0];
  const imported = importedConstant(declaration, context.file, context.lookup);
  let initializer, target = context;
  if (imported) {
    initializer = imported.initializer;
    target = imported.context;
  } else if (ts.isVariableDeclaration(declaration) &&
      ts.isVariableDeclarationList(declaration.parent) &&
      (declaration.parent.flags & ts.NodeFlags.Const) &&
      ts.isVariableStatement(declaration.parent.parent) &&
      declaration.parent.parent.parent === context.parsed &&
      declaration.getStart() < expression.getStart()) {
    initializer = declaration.initializer;
  }
  if (!initializer && ts.isFunctionDeclaration(declaration) && declaration.parent === context.parsed &&
      !declaration.modifiers?.length && !declaration.asteriskToken && declaration.body &&
      ts.isExternalModule(context.parsed)) {
    const refs = recordReferences(context)?.get(context.checker.getSymbolAtLocation(expression));
    if (refs?.length === 2 && refs.includes(declaration.name) && refs.includes(expression)) initializer = declaration;
  }
  if (!initializer || (!ts.isArrowFunction(initializer) && !ts.isFunctionDeclaration(initializer)) ||
      initializer.modifiers?.some(modifier => modifier.kind === ts.SyntaxKind.AsyncKeyword) ||
      initializer.parameters.length > 8 ||
      initializer.parameters.some(parameter => !ts.isIdentifier(parameter.name) ||
        parameter.initializer || parameter.dotDotDotToken)) return;
  let body = initializer.body;
  if (!body) return;
  if (ts.isBlock(body)) {
    if (body.statements.length !== 1 || !ts.isReturnStatement(body.statements[0])) return;
    body = body.statements[0].expression;
  }
  if (!body) return;
  return { context: target, parameters: initializer.parameters, body, source: imported?.target, initializer };
}

function helperValue(context, node, state, depth) {
  if (node.questionDotToken || node.arguments.some(ts.isSpreadElement)) return;
  const helper = arrowHelper(context, node.expression);
  if (!helper || node.arguments.length !== helper.parameters.length ||
      state.activeHelpers.has(helper.initializer)) return;
  const values = [];
  let varying = false;
  for (const argument of node.arguments) {
    const resolved = argumentValue(context, argument, state, depth + 1);
    if (typeof resolved.value !== 'string') {
      if (!resolved.value?.alternatives || varying) return;
      varying = true;
    }
    values.push(resolved);
  }
  const bindings = new Map();
  for (const [index, parameter] of helper.parameters.entries()) {
    const symbol = helper.context.checker.getSymbolAtLocation(parameter.name);
    if (!symbol || bindings.has(symbol)) return;
    bindings.set(symbol, values[index]);
  }
  const previous = state.bindings;
  state.activeHelpers.add(helper.initializer);
  state.bindings = bindings;
  if (helper.source) state.sources.add(helper.source);
  try {
    return constant(helper.context, helper.body, state, depth + 1);
  } finally {
    state.bindings = previous;
    state.activeHelpers.delete(helper.initializer);
  }
}

export function recordProperty(context, object, name, state, depth = 0) {
  if (name === '__proto__' || name === 'constructor' || name === 'prototype') return;
  const record = localRecord(context, object, state, depth);
  if (record) return constant(context, property(record, name), state, depth + 1);
  return literalEnumMember(context, object, name, state) ?? orderedRecordValue(context, object, name, state);
}

function concatenateStrings(left, right, state) {
  if (typeof left === 'string' && typeof right === 'string') {
    return left.length + right.length <= 128 ? left + right : undefined;
  }
  const prefix = typeof left === 'string';
  const known = prefix ? left : right;
  const varying = prefix ? right : left;
  if (typeof known !== 'string' || !varying?.alternatives) return;
  const alternatives = [];
  for (const value of varying.alternatives) {
    if (--state.remaining < 0) return;
    alternatives.push(typeof value === 'string' && value.length + known.length <= 128
      ? (prefix ? known + value : value + known) : undefined);
  }
  return joinedStrings(alternatives[0], alternatives[1]);
}

function directAssignment(context, statement, symbol) {
  if (ts.isBlock(statement)) {
    if (statement.statements.length !== 1) return;
    statement = statement.statements[0];
  }
  if (!ts.isExpressionStatement(statement)) return;
  const expression = statement.expression;
  if (!ts.isBinaryExpression(expression) || !ts.isIdentifier(expression.left) ||
      expression.operatorToken.kind !== ts.SyntaxKind.EqualsToken ||
      context.checker.getSymbolAtLocation(expression.left) !== symbol) return;
  return expression;
}

function assignmentEffect(context, ref, block, symbol) {
  const expression = ref.parent;
  if (!ts.isBinaryExpression(expression) || expression.left !== ref ||
      expression.operatorToken.kind !== ts.SyntaxKind.EqualsToken ||
      !ts.isExpressionStatement(expression.parent)) return;
  const statement = expression.parent;
  if (statement.parent === block) {
    return { position: statement.getStart(), value: stringLiteralValue(expression.right) };
  }
  const branch = ts.isBlock(statement.parent) ? statement.parent : statement;
  const conditional = branch.parent;
  if (!ts.isIfStatement(conditional) || conditional.parent !== block || !conditional.elseStatement) return;
  const first = directAssignment(context, conditional.thenStatement, symbol);
  const second = directAssignment(context, conditional.elseStatement, symbol);
  if (!first || !second || (expression !== first && expression !== second)) return;
  const left = stringLiteralValue(first.right);
  const right = stringLiteralValue(second.right);
  return { position: conditional.getStart(), value: joinedStrings(left, right) };
}

function straightLineValue(context, node, declaration, symbol, state) {
  if (!ts.isExternalModule(context.parsed) || !ts.isVariableDeclaration(declaration) ||
      !ts.isIdentifier(declaration.name) || !ts.isVariableDeclarationList(declaration.parent) ||
      !(declaration.parent.flags & ts.NodeFlags.Let) ||
      declaration.parent.declarations.length !== 1 ||
      !ts.isVariableStatement(declaration.parent.parent)) return;
  const statement = declaration.parent.parent;
  if (statement.modifiers?.length) return;
  const block = statement.parent;
  if (!ts.isSourceFile(block) && !ts.isBlock(block)) return;
  const refs = recordReferences(context)?.get(symbol);
  if (!refs || refs.length > 64 || !refs.includes(node)) return;
  let selected = stringLiteralValue(declaration.initializer);
  let latest = declaration.getStart();
  let writes = 0;
  for (const ref of refs) {
    if (--state.remaining < 0) return;
    if (ref === declaration.name) continue;
    const parent = ref.parent;
    if (ref.getStart() <= declaration.getStart()) return;
    const effect = assignmentEffect(context, ref, block, symbol);
    if (effect) {
      writes++;
      if (effect.position < node.getStart() && effect.position > latest) {
        latest = effect.position;
        selected = effect.value;
      }
      continue;
    }
    if (ts.isCallExpression(parent) && parent.arguments.includes(ref) &&
        !parent.questionDotToken && !parent.arguments.some(ts.isSpreadElement) &&
        ts.isExpressionStatement(parent.parent) && parent.parent.parent === block) {
      const binding = callee(context, parent.expression);
      const operation = binding && argumentsFor(context, binding, parent.arguments);
      if (operation?.values.some(value => value === ref || value?.argument === ref)) continue;
    }
    if (ts.isVariableDeclaration(parent) && parent.initializer === ref &&
        ts.isIdentifier(parent.name) && ts.isVariableDeclarationList(parent.parent) &&
        (parent.parent.flags & ts.NodeFlags.Const) &&
        ts.isVariableStatement(parent.parent.parent) && parent.parent.parent.parent === block) continue;
    return;
  }
  return writes ? selected : undefined;
}

function constructorString(context, node, state) {
  let current = node;
  for (let depth = 0; depth <= 8; depth++) {
    const literal = stringLiteralValue(current);
    if (literal !== undefined) return { value: literal, sources: [] };
    if (!current || !ts.isIdentifier(current) || depth === 8 || --state.remaining < 0) return;
    const declarations = context.checker.getSymbolAtLocation(current)?.declarations;
    if (declarations?.length !== 1) return;
    const declaration = declarations[0];
    if (ts.isVariableDeclaration(declaration) && ts.isIdentifier(declaration.name) &&
        ts.isVariableDeclarationList(declaration.parent) &&
        (declaration.parent.flags & ts.NodeFlags.Const) &&
        ts.isVariableStatement(declaration.parent.parent) &&
        declaration.parent.parent.parent === context.parsed &&
        declaration.parent.parent.end <= current.getStart()) {
      current = declaration.initializer;
      continue;
    }
    const imported = importedConstant(declaration, context.file, context.lookup);
    if (!imported) return;
    const value = Object.hasOwn(imported, 'literal') ? imported.literal : stringLiteralValue(imported.initializer);
    if (typeof value === 'string' && value.length <= 128) {
      return { value, sources: [imported.target, ...(imported.sources ?? [])] };
    }
    return;
  }
}

function classArgumentValue(resolver, context, node, state, references) {
  const resolved = resolver(context, node, references,
    argument => constructorString(context, argument, state));
  if (!resolved) return;
  for (const source of resolved.sources) state.sources.add(source);
  return resolved.value;
}

export function constant(context, node, state, depth = 0) {
  if (!node || depth > 16 || --state.remaining < 0) return;
  const { checker, file, lookup } = context;
  if ((ts.isBinaryExpression(node) || ts.isTemplateExpression(node) || ts.isParenthesizedExpression(node)) &&
      ts.isCallExpression(node.parent) && node.parent.arguments[0] === node &&
      ts.isReturnStatement(node.parent.parent) && ts.isMethodDeclaration(node.parent.parent.parent.parent)) {
    const binding = callee(context, node.parent.expression);
    if (cryptoBinding(binding) && binding.method === 'createHash') {
      const resolved = classArgumentValue(closedMethodLiteral, context, node, state, recordReferences(context));
      if (resolved !== undefined) return resolved;
    }
  }
  if (ts.isStringLiteral(node) || ts.isNoSubstitutionTemplateLiteral(node)) {
    return node.text.length <= 128 ? node.text : undefined;
  }
  if (ts.isParenthesizedExpression(node) || ts.isAsExpression(node) || ts.isTypeAssertionExpression(node) || ts.isNonNullExpression(node) || ts.isSatisfiesExpression(node)) return constant(context, node.expression, state, depth + 1);
  if (ts.isCallExpression(node) || ts.isPropertyAccessExpression(node) ||
      (ts.isIdentifier(node) && ts.isCallExpression(node.parent) &&
        ts.isReturnStatement(node.parent.parent))) {
    const call = node.parent;
    const binding = ts.isCallExpression(call) && call.arguments[0] === node
      ? callee(context, call.expression) : undefined;
    const nativeGeneration = cryptoBinding(binding) &&
      ['generateKeyPair', 'generateKeyPairSync'].includes(binding.method);
    const mapValue = closedMapLiteral(context, node, state, recordReferences, nativeGeneration);
    if (mapValue !== undefined) return mapValue;
  }
  if (ts.isCallExpression(node)) {
    if (ts.isPropertyAccessExpression(node.expression) &&
        ts.isPropertyAccessExpression(node.expression.expression) &&
        node.expression.expression.expression.kind === ts.SyntaxKind.ThisKeyword &&
        ts.isCallExpression(node.parent)) {
      const binding = callee(context, node.parent.expression);
      if (cryptoBinding(binding) && binding.method === 'createHash') {
        return classArgumentValue(closedDependencyLiteral, context, node, state, recordReferences(context));
      }
    }
    if (ts.isPropertyAccessExpression(node.expression) &&
        node.expression.expression.kind === ts.SyntaxKind.ThisKeyword &&
        ts.isCallExpression(node.parent)) {
      const binding = callee(context, node.parent.expression);
      if (cryptoBinding(binding) && binding.method === 'createHash') {
        const references = recordReferences(context);
        return closedClassLiteral(context, node, references) ?? classArgumentValue(closedConstructorLiteral, context, node, state, references);
      }
    }
    const member = memberAccess(node.expression);
    if (!node.questionDotToken && member?.name === 'join' && ts.isArrayLiteralExpression(member.receiver) &&
        member.receiver.elements.length <= 16 && node.arguments.length === 1 &&
        ts.isStringLiteral(node.arguments[0]) && node.arguments[0].text.length <= 16 &&
        member.receiver.elements.every(ts.isStringLiteral) &&
        !/\b(?:Array|Object|Reflect|eval|globalThis|window|self|global)\b/.test(context.parsed.text)) {
      const elements = member.receiver.elements;
      state.remaining -= elements.length;
      const joined = elements.map(element => element.text).join(node.arguments[0].text);
      return state.remaining >= 0 && joined.length <= 128 ? joined : undefined;
    }
    return helperValue(context, node, state, depth);
  }
  if (ts.isPropertyAccessExpression(node) && !node.questionDotToken) {
    if (node.expression.kind === ts.SyntaxKind.ThisKeyword && ts.isCallExpression(node.parent)) {
      const binding = callee(context, node.parent.expression);
      if (cryptoBinding(binding) && binding.method === 'createHash') {
        return classArgumentValue(closedConstructorLiteral, context, node, state, recordReferences(context));
      }
    }
    return recordProperty(context, node.expression, node.name.text, state, depth + 1);
  }
  if (ts.isElementAccessExpression(node) && !node.questionDotToken && ts.isStringLiteral(node.argumentExpression)) {
    return recordProperty(context, node.expression, node.argumentExpression.text, state, depth + 1);
  }
  if (ts.isTemplateExpression(node)) {
    let result = node.head.text;
    for (const span of node.templateSpans) {
      const value = constant(context, span.expression, state, depth + 1);
      result = concatenateStrings(result, value, state);
      if (result === undefined) return;
      result = concatenateStrings(result, span.literal.text, state);
      if (result === undefined) return;
    }
    return result;
  }
  if (ts.isBinaryExpression(node) && node.operatorToken.kind === ts.SyntaxKind.PlusToken) {
    const left = constant(context, node.left, state, depth + 1);
    const right = constant(context, node.right, state, depth + 1);
    return concatenateStrings(left, right, state);
  }
  if (!ts.isIdentifier(node)) return;
  const symbol = ts.isShorthandPropertyAssignment(node.parent) && node.parent.name === node
    ? checker.getShorthandAssignmentValueSymbol(node.parent) : checker.getSymbolAtLocation(node);
  if (state.bindings.has(symbol)) {
    const resolved = state.bindings.get(symbol);
    for (const source of resolved.sources) state.sources.add(source);
    return resolved.value;
  }
  const declarations = symbol?.declarations;
  const declaration = declarations?.length === 1 ? declarations[0] : undefined;
  if (!declaration) return;
  if (ts.isParameter(declaration) && ts.isMethodDeclaration(declaration.parent) && ts.isCallExpression(node.parent)) {
    const binding = callee(context, node.parent.expression);
    if (cryptoBinding(binding) && binding.method === 'createHash') {
      return classArgumentValue(closedMethodLiteral, context, node, state, recordReferences(context));
    }
  }
  if (ts.isVariableDeclaration(declaration) &&
      ts.isVariableDeclarationList(declaration.parent) &&
      (declaration.parent.flags & ts.NodeFlags.Const) &&
      declaration.getStart() < node.getStart()) {
    return constant(context, declaration.initializer, state, depth + 1);
  }
  if (ts.isVariableDeclaration(declaration) && ts.isVariableDeclarationList(declaration.parent) &&
      !(declaration.parent.flags & (ts.NodeFlags.Const | ts.NodeFlags.Let)) &&
      ts.isExternalModule(context.parsed) && ts.isVariableStatement(declaration.parent.parent) &&
      declaration.parent.parent.parent === context.parsed && !declaration.parent.parent.modifiers?.length &&
      declaration.getStart() < node.getStart()) {
    const refs = recordReferences(context)?.get(symbol);
    if (refs?.length === 2 && refs.includes(declaration.name) && refs.includes(node) &&
        ts.isCallExpression(node.parent) && node.parent.arguments.includes(node) &&
        ts.isExpressionStatement(node.parent.parent) && node.parent.parent.parent === context.parsed) {
      return stringLiteralValue(declaration.initializer);
    }
    return;
  }
  if (ts.isVariableDeclaration(declaration) && ts.isVariableDeclarationList(declaration.parent) &&
      (declaration.parent.flags & ts.NodeFlags.Let)) {
    return straightLineValue(context, node, declaration, symbol, state);
  }
  const imported = requiredLiteral(context, declaration, node) ?? importedConstant(declaration, file, lookup);
  if (imported) {
    state.sources.add(imported.target);
    for (const source of imported.sources ?? []) state.sources.add(source);
    if (Object.hasOwn(imported, 'literal')) {
      return depth < 16 && --state.remaining >= 0 ? imported.literal : undefined;
    }
    return constant(imported.context, imported.initializer, state, depth + 1);
  }
}

export function argumentValue(context, argument, state, depth = 0) {
  const previous = state.sources;
  state.sources = new Set();
  try {
    return { value: constant(context, argument, state, depth), sources: [...state.sources] };
  } finally {
    state.sources = previous;
  }
}
