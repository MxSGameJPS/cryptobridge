import ts from 'typescript';
import { checkedBytesHelper, checkedKeyHasCurve, checkedKeyHelper, identitySignatureHelper, nativeAvailabilityGuard, nativeNamespaceMember, readOnlySignatureHelper } from './closed-key-guard.js';
import { constBinding, exactUses, literal, sameIdentifier, singleUse } from './closed-map-syntax.js';

function supportedMember(item) {
  if (!item.name || !ts.isIdentifier(item.name) ||
      ['__proto__', 'prototype', 'constructor'].includes(item.name.text)) return false;
  if (ts.isPropertyAssignment(item)) return literal(item.initializer) !== undefined ||
    item.name.text === 'suites';
  return ts.isMethodDeclaration(item) && !item.modifiers?.length &&
    !item.asteriskToken && !item.questionToken;
}

export function methodStatement(context, method) {
  const object = method.parent;
  if (!ts.isObjectLiteralExpression(object) || !object.properties.length || object.properties.length > 16 ||
      object.properties.some(item => !supportedMember(item)) ||
      new Set(object.properties.map(item => item.name.text)).size !== object.properties.length) return;
  let initializer = object;
  const call = object.parent;
  if (ts.isCallExpression(call)) {
    if (call.questionDotToken || call.arguments.length !== 1 || call.arguments[0] !== object ||
        !ts.isPropertyAccessExpression(call.expression) || call.expression.questionDotToken ||
        call.expression.name.text !== 'freeze' || !ts.isIdentifier(call.expression.expression) ||
        call.expression.expression.text !== 'Object' ||
        context.checker.getSymbolAtLocation(call.expression.expression)?.declarations?.length) return;
    initializer = call;
  }
  const declaration = initializer.parent;
  if (!ts.isVariableDeclaration(declaration) || declaration.initializer !== initializer ||
      !ts.isIdentifier(declaration.name) || !ts.isVariableDeclarationList(declaration.parent) ||
      !(declaration.parent.flags & ts.NodeFlags.Const) || declaration.parent.declarations.length !== 1) return;
  const statement = declaration.parent.parent;
  if (!ts.isVariableStatement(statement) || statement.parent !== context.parsed ||
      statement.modifiers?.some(item => item.kind !== ts.SyntaxKind.ExportKeyword)) return;
  return statement;
}

function curveOptionUses(context, declaration, call, references, fieldNode) {
  if (!declaration || call.arguments.length !== 2 ||
      !ts.isIdentifier(call.arguments[1]) ||
      context.checker.getSymbolAtLocation(call.arguments[1]) !== context.checker.getSymbolAtLocation(declaration.name) ||
      !singleUse(context, references, call.arguments[1], declaration.name) ||
      fieldNode.name.text !== 'type') return;
  const option = declaration.initializer;
  if (!ts.isConditionalExpression(option) || !ts.isPropertyAccessExpression(option.condition) ||
      option.condition.questionDotToken || option.condition.name.text !== 'curve' ||
      !ts.isObjectLiteralExpression(option.whenTrue) || option.whenTrue.properties.length !== 1 ||
      !ts.isObjectLiteralExpression(option.whenFalse) || option.whenFalse.properties.length !== 0) return;
  const property = option.whenTrue.properties[0];
  if (!ts.isPropertyAssignment(property) || !ts.isIdentifier(property.name) ||
      property.name.text !== 'namedCurve' || !ts.isPropertyAccessExpression(property.initializer) ||
      property.initializer.questionDotToken || property.initializer.name.text !== 'curve') return;
  const symbol = context.checker.getSymbolAtLocation(fieldNode.expression);
  const uses = [option.condition.expression, property.initializer.expression];
  if (!symbol || uses.some(use => !ts.isIdentifier(use) ||
      context.checker.getSymbolAtLocation(use) !== symbol)) return;
  return uses;
}

function kemMethodShape(context, method, references) {
  const statements = method.body?.statements;
  if (!statements || statements.length < 3 || statements.length > 5 || method.parameters.some(p => !ts.isIdentifier(p.name) ||
      p.initializer || p.dotDotDotToken || p.questionToken)) return;
  const [binding, validation] = statements;
  const returned = statements[statements.length - 1];
  const intervening = statements.slice(2, -1);
  if (!ts.isReturnStatement(returned) || !returned.expression ||
      !ts.isCallExpression(returned.expression) || returned.expression.questionDotToken ||
      returned.expression.arguments.some(ts.isSpreadElement) || !ts.isExpressionStatement(validation)) return;
  const call = returned.expression;
  const native = nativeNamespaceMember(context, call.expression);
  if (!['encapsulate', 'decapsulate'].includes(native)) return;
  const arity = native === 'encapsulate' ? 1 : 2;
  const role = native === 'encapsulate' ? 'public' : 'private';
  if (call.arguments.length !== arity || method.parameters.length !== arity + 1) return;
  const names = method.parameters.map(p => p.name);
  if (new Set(names.map(p => p.text)).size !== names.length) return;
  const variable = constBinding(binding);
  const init = variable?.initializer;
  const guard = validation.expression;
  if (!init || !ts.isCallExpression(init) || init.questionDotToken || !ts.isIdentifier(init.expression) ||
      init.arguments.length !== 2 || literal(init.arguments[1]) !== 'kem' ||
      !ts.isIdentifier(init.arguments[0]) || !singleUse(context, references, init.arguments[0], names[0]) ||
      context.checker.getSymbolAtLocation(init.arguments[0]) !== context.checker.getSymbolAtLocation(names[0]) ||
      !ts.isCallExpression(guard) || literal(guard.arguments[2]) !== role) return;
  const helper = checkedKeyHelper(context, guard, references);
  if (!helper || !ts.isIdentifier(guard.arguments[0]) || !ts.isIdentifier(guard.arguments[1]) ||
      !ts.isIdentifier(call.arguments[0]) ||
      context.checker.getSymbolAtLocation(guard.arguments[0]) !== context.checker.getSymbolAtLocation(names[1]) ||
      context.checker.getSymbolAtLocation(call.arguments[0]) !== context.checker.getSymbolAtLocation(names[1]) ||
      context.checker.getSymbolAtLocation(guard.arguments[1]) !== context.checker.getSymbolAtLocation(variable.name) ||
      !exactUses(context, references, names[1], [guard.arguments[0], call.arguments[0]]) ||
      !singleUse(context, references, guard.arguments[1], variable.name)) return;
  const dataUses = [];
  if (arity === 2 && intervening.length && ts.isExpressionStatement(intervening[0])) {
    const check = intervening.shift().expression;
    if (!checkedBytesHelper(context, check, references) || !ts.isIdentifier(check.arguments[0]) ||
        context.checker.getSymbolAtLocation(check.arguments[0]) !== context.checker.getSymbolAtLocation(names[2])) return;
    dataUses.push(check.arguments[0]);
  }
  if (intervening.length > 1 || (intervening.length && !nativeAvailabilityGuard(context, intervening[0], call))) return;
  if (arity === 2 && (!ts.isIdentifier(call.arguments[1]) ||
      context.checker.getSymbolAtLocation(call.arguments[1]) !== context.checker.getSymbolAtLocation(names[2]) ||
      !exactUses(context, references, names[2], [...dataUses, call.arguments[1]]))) return;
  return { node: call.arguments[0], field: 'type', init, keyMethod: native, keyHelper: helper, keyUse: guard.expression };
}

function signatureKeyUse(context, argument, key, ec, references, suite, options) {
  if (sameIdentifier(context, argument, key)) return argument;
  if (ec && ts.isObjectLiteralExpression(argument) && argument.properties.length === 2) {
    const [keyProperty, encoding] = argument.properties;
    if (ts.isPropertyAssignment(keyProperty) && ts.isIdentifier(keyProperty.name) &&
        keyProperty.name.text === 'key' && sameIdentifier(context, keyProperty.initializer, key) &&
        ts.isShorthandPropertyAssignment(encoding) && encoding.name.text === 'dsaEncoding' &&
        !encoding.objectAssignmentInitializer) return keyProperty.initializer;
  }
  if (!ec && ts.isCallExpression(argument) && argument.arguments.length === 3 &&
      sameIdentifier(context, argument.arguments[0], suite) &&
      sameIdentifier(context, argument.arguments[1], key) &&
      sameIdentifier(context, argument.arguments[2], options) &&
      identitySignatureHelper(context, argument, references)) return argument.arguments[1];
}

function signatureSites(context, method, references, names, variable, guard, keyHelper, native, digestNodes) {
  const statements = method.body.statements;
  const verifying = native === 'verify';
  const ecIndex = verifying ? 4 : 3;
  if (statements.length !== ecIndex + 2 || digestNodes.length !== 2 ||
      !checkedKeyHasCurve(context, keyHelper)) return [];
  for (let i = 2; i < ecIndex; i++) {
    const statement = statements[i];
    if (!ts.isExpressionStatement(statement) ||
        !checkedBytesHelper(context, statement.expression, references) ||
        !sameIdentifier(context, statement.expression.arguments[0], names[i])) return [];
  }
  const branch = statements[ecIndex];
  if (!ts.isIfStatement(branch) || branch.elseStatement ||
      !ts.isBinaryExpression(branch.expression) ||
      branch.expression.operatorToken.kind !== ts.SyntaxKind.EqualsEqualsEqualsToken ||
      !ts.isPropertyAccessExpression(branch.expression.left) || branch.expression.left.questionDotToken ||
      branch.expression.left.name.text !== 'type' ||
      !sameIdentifier(context, branch.expression.left.expression, variable.name) ||
      literal(branch.expression.right) !== 'ec') return [];
  const ecStatements = ts.isBlock(branch.thenStatement) ? branch.thenStatement.statements : [branch.thenStatement];
  if (!ecStatements.length || ecStatements.length > 8 ||
      !ts.isReturnStatement(ecStatements[ecStatements.length - 1]) ||
      ecStatements.some(item => !ts.isVariableStatement(item) && !ts.isIfStatement(item) && !ts.isReturnStatement(item))) return [];
  const final = statements[statements.length - 1];
  if (!ts.isReturnStatement(final) || !final.expression || !ts.isCallExpression(final.expression)) return [];
  const tail = digestNodes.find(node => node.parent === final.expression);
  const head = digestNodes.find(node => node !== tail);
  if (!tail || !head) return [];
  const ecCall = head.parent;
  const ecReturn = ecStatements[ecStatements.length - 1];
  const local = ecStatements.find(item => constBinding(item)?.initializer === ecCall);
  if (ecReturn.expression !== ecCall && (!local || verifying)) return [];
  const keyUses = [guard.arguments[0]];
  for (const [node, ec] of [[head, true], [tail, false]]) {
    const call = node.parent;
    if (!sameIdentifier(context, call.arguments[1], names[2]) ||
        (verifying && !sameIdentifier(context, call.arguments[3], names[3]))) return [];
    const use = signatureKeyUse(context, call.arguments[2], names[1], ec, references,
      variable.name, names[names.length - 1]);
    if (!use) return [];
    keyUses.push(use);
  }
  if (!exactUses(context, references, names[1], keyUses)) return [];
  return [{ node: head, signatureBranch: 'ec' }, { node: tail, signatureBranch: 'non-ec' }];
}

function signatureSibling(context, method, references) {
  const statements = method.body?.statements;
  if (!statements || statements.length < 3 || statements.length > 8 ||
      ![4, 5].includes(method.parameters.length) || method.parameters.some(p => !ts.isIdentifier(p.name) ||
        p.initializer || p.dotDotDotToken || p.questionToken)) return;
  const names = method.parameters.map(p => p.name);
  if (new Set(names.map(name => name.text)).size !== names.length) return;
  const variable = constBinding(statements[0]);
  const init = variable?.initializer;
  const guard = ts.isExpressionStatement(statements[1]) ? statements[1].expression : undefined;
  if (!init || !ts.isCallExpression(init) || init.questionDotToken || !ts.isIdentifier(init.expression) ||
      init.arguments.length !== 2 || literal(init.arguments[1]) !== 'signature' ||
      !ts.isIdentifier(init.arguments[0]) || !singleUse(context, references, init.arguments[0], names[0]) ||
      context.checker.getSymbolAtLocation(init.arguments[0]) !== context.checker.getSymbolAtLocation(names[0]) ||
      !guard || !ts.isCallExpression(guard)) return;
  const role = names.length === 4 ? 'private' : 'public';
  const native = role === 'private' ? 'sign' : 'verify';
  const keyHelper = checkedKeyHelper(context, guard, references);
  if (!keyHelper || literal(guard.arguments[2]) !== role ||
      !ts.isIdentifier(guard.arguments[0]) || !ts.isIdentifier(guard.arguments[1]) ||
      context.checker.getSymbolAtLocation(guard.arguments[0]) !== context.checker.getSymbolAtLocation(names[1]) ||
      context.checker.getSymbolAtLocation(guard.arguments[1]) !== context.checker.getSymbolAtLocation(variable.name)) return;
  const refs = references.get(context.checker.getSymbolAtLocation(variable.name));
  if (!refs || refs.length > 16 || !refs.includes(variable.name) || !refs.includes(guard.arguments[1])) return;
  const digestNodes = [];
  for (const ref of refs) {
    if (ref === variable.name || ref === guard.arguments[1]) continue;
    if (ref.getStart() <= guard.getEnd()) return;
    const use = ref.parent;
    if (ts.isPropertyAccessExpression(use) && !use.questionDotToken && use.expression === ref) {
      const parent = use.parent;
      if (use.name.text === 'type' && ts.isBinaryExpression(parent) && parent.left === use &&
          parent.operatorToken.kind === ts.SyntaxKind.EqualsEqualsEqualsToken && literal(parent.right) === 'ec' &&
          ts.isIfStatement(parent.parent) && parent.parent.expression === parent) continue;
      if (use.name.text === 'digest' && ts.isCallExpression(parent) && parent.arguments[0] === use &&
          !parent.questionDotToken && !parent.arguments.some(ts.isSpreadElement) &&
          nativeNamespaceMember(context, parent.expression) === native &&
          parent.arguments.length === (native === 'sign' ? 3 : 4)) {
        digestNodes.push(use);
        continue;
      }
      return;
    }
    if (ts.isCallExpression(use) && use.arguments[0] === ref &&
        readOnlySignatureHelper(context, use, references)) continue;
    return;
  }
  if (!digestNodes.length) return;
  return { init, keyHelper, keyUse: guard.expression, keyMethod: native, field: 'type',
    signatureSites: signatureSites(context, method, references, names, variable, guard, keyHelper, native, digestNodes) };
}

export function methodShape(context, method, references) {
  const kem = kemMethodShape(context, method, references);
  if (kem) return kem;
  const signature = signatureSibling(context, method, references);
  if (signature) return signature;
  const body = method.body;
  if (!body || ![2, 3].includes(body.statements.length) || !method.parameters.length || method.parameters.length > 8 ||
      method.parameters.some(item => !ts.isIdentifier(item.name) || item.initializer ||
        item.dotDotDotToken || item.questionToken) ||
      new Set(method.parameters.map(item => item.name.text)).size !== method.parameters.length) return;
  const binding = body.statements[0];
  const returned = body.statements[body.statements.length - 1];
  if (!ts.isReturnStatement(returned) || !returned.expression ||
      !ts.isCallExpression(returned.expression)) return;
  const call = returned.expression;
  const node = call.arguments[0];
  if (!node || call.questionDotToken || call.arguments.some(ts.isSpreadElement)) return;
  let fieldNode = node;
  let optionBinding;
  if (body.statements.length === 3) {
    const local = constBinding(body.statements[1]);
    if (!local) return;
    if (ts.isIdentifier(node)) {
      if (context.checker.getSymbolAtLocation(local.name) !== context.checker.getSymbolAtLocation(node) ||
          !singleUse(context, references, node, local.name)) return;
      fieldNode = local.initializer;
    } else {
      optionBinding = local;
    }
  }
  if (!ts.isPropertyAccessExpression(fieldNode) || fieldNode.questionDotToken ||
      !ts.isIdentifier(fieldNode.expression)) return;
  const curveUses = optionBinding ? curveOptionUses(context, optionBinding, call, references, fieldNode) : undefined;
  if (optionBinding && !curveUses) return;
  const [parameter, ...additional] = method.parameters;
  for (const item of additional) {
    const symbol = context.checker.getSymbolAtLocation(item.name);
    if (!symbol) return;
    const use = call.arguments.slice(1).find(arg => ts.isIdentifier(arg) &&
      context.checker.getSymbolAtLocation(arg) === symbol);
    if (!use || !singleUse(context, references, use, item.name)) return;
  }
  const variable = constBinding(binding);
  if (!variable ||
      context.checker.getSymbolAtLocation(variable.name) !== context.checker.getSymbolAtLocation(fieldNode.expression) ||
      !exactUses(context, references, variable.name, [fieldNode.expression, ...(curveUses ?? [])])) return;
  const init = variable.initializer;
  if (!init || !ts.isCallExpression(init) || init.questionDotToken ||
      !ts.isIdentifier(init.expression) || ![1, 2].includes(init.arguments.length) ||
      !ts.isIdentifier(init.arguments[0]) ||
      context.checker.getSymbolAtLocation(init.arguments[0]) !== context.checker.getSymbolAtLocation(parameter.name) ||
      !singleUse(context, references, init.arguments[0], parameter.name) ||
      (init.arguments.length === 2 && !literal(init.arguments[1]))) return;
  return { node, field: fieldNode.name.text, init, curveOptions: !!curveUses };
}