import ts from 'typescript';
import { checkedBytesHelper, checkedKeyHasCurve, checkedKeyHelper, identitySignatureHelper, nativeAvailabilityGuard, nativeNamespaceMember, readOnlySignatureHelper } from './closed-key-guard.js';

function literal(node) {
  return node && ts.isStringLiteral(node) && node.text.length <= 128 ? node.text : undefined;
}

function selectedKeys(node) {
  const key = literal(node);
  if (key !== undefined) return [key];
  if (!node || !ts.isConditionalExpression(node) || !ts.isIdentifier(node.condition)) return;
  const left = literal(node.whenTrue);
  const right = literal(node.whenFalse);
  if (left !== undefined && right !== undefined) return [left, right];
}

function recordFields(node, allowNull = false) {
  if (!ts.isObjectLiteralExpression(node) || node.properties.length > 16) return;
  const fields = new Map();
  for (const property of node.properties) {
    if (!ts.isPropertyAssignment(property) ||
        (!ts.isIdentifier(property.name) && !ts.isStringLiteral(property.name))) return;
    const key = property.name.text;
    const value = allowNull && property.initializer.kind === ts.SyntaxKind.NullKeyword ? null : literal(property.initializer);
    if (fields.has(key) || ['__proto__', 'constructor', 'prototype'].includes(key) ||
        value === undefined) return;
    fields.set(key, value);
  }
  return fields;
}

function recordField(node, name) {
  return recordFields(node)?.get(name);
}

function directLookup(node) {
  if (!node) return;
  const field = ts.isPropertyAccessExpression(node) && !node.questionDotToken ? node.name.text : undefined;
  const call = field === undefined ? node : node.expression;
  if (!ts.isCallExpression(call) || call.questionDotToken || call.arguments.length !== 1 ||
      !ts.isPropertyAccessExpression(call.expression) || call.expression.questionDotToken ||
      call.expression.name.text !== 'get' || !ts.isIdentifier(call.expression.expression)) return;
  return { field, receiver: call.expression.expression, key: call.arguments[0] };
}

function singleUse(context, references, identifier, declarationName) {
  const refs = references.get(context.checker.getSymbolAtLocation(identifier));
  return refs?.length === 2 && refs.includes(identifier) && refs.includes(declarationName);
}

function unwrapParens(node) {
  while (node && ts.isParenthesizedExpression(node)) node = node.expression;
  return node;
}

function purposeGuard(context, expression, parameter, references) {
  const condition = unwrapParens(expression);
  if (!condition || !ts.isBinaryExpression(condition) ||
      condition.operatorToken.kind !== ts.SyntaxKind.BarBarToken) return;
  const filter = unwrapParens(condition.right);
  if (!filter || !ts.isBinaryExpression(filter) ||
      filter.operatorToken.kind !== ts.SyntaxKind.AmpersandAmpersandToken ||
      !ts.isIdentifier(filter.left)) return;
  const comparison = unwrapParens(filter.right);
  if (!comparison || !ts.isBinaryExpression(comparison) ||
      comparison.operatorToken.kind !== ts.SyntaxKind.ExclamationEqualsEqualsToken ||
      !ts.isPropertyAccessExpression(comparison.left) || comparison.left.questionDotToken ||
      comparison.left.name.text !== 'purpose' || !ts.isIdentifier(comparison.left.expression) ||
      !ts.isIdentifier(comparison.right)) return;
  const symbol = context.checker.getSymbolAtLocation(parameter.name);
  const refs = references.get(symbol);
  if (!symbol || refs?.length !== 3 || !refs.includes(parameter.name) ||
      !refs.includes(filter.left) || !refs.includes(comparison.right) ||
      context.checker.getSymbolAtLocation(filter.left) !== symbol ||
      context.checker.getSymbolAtLocation(comparison.right) !== symbol) return;
  return { missing: unwrapParens(condition.left), receiver: comparison.left.expression };
}

function guardedLookup(context, statements, references, purposeParameter) {
  if (statements.length !== 3) return;
  const [binding, guard, returned] = statements;
  if (!ts.isVariableStatement(binding) || binding.modifiers?.length ||
      !(binding.declarationList.flags & ts.NodeFlags.Const) ||
      binding.declarationList.declarations.length !== 1 ||
      !ts.isIfStatement(guard) || guard.elseStatement || !ts.isReturnStatement(returned)) return;
  const variable = binding.declarationList.declarations[0];
  const filter = purposeParameter ? purposeGuard(context, guard.expression, purposeParameter, references) : undefined;
  if (purposeParameter && !filter) return;
  const missing = filter ? filter.missing : guard.expression;
  if (!ts.isIdentifier(variable.name) || !missing || !ts.isPrefixUnaryExpression(missing) ||
      missing.operator !== ts.SyntaxKind.ExclamationToken ||
      !ts.isIdentifier(missing.operand)) return;
  const symbol = context.checker.getSymbolAtLocation(variable.name);
  if (!symbol || context.checker.getSymbolAtLocation(missing.operand) !== symbol ||
      (filter && context.checker.getSymbolAtLocation(filter.receiver) !== symbol)) return;
  const rejection = ts.isBlock(guard.thenStatement) && guard.thenStatement.statements.length === 1
    ? guard.thenStatement.statements[0] : guard.thenStatement;
  if (!ts.isThrowStatement(rejection) || !rejection.expression ||
      !ts.isNewExpression(rejection.expression) || !ts.isIdentifier(rejection.expression.expression) ||
      rejection.expression.expression.text !== 'Error' ||
      context.checker.getSymbolAtLocation(rejection.expression.expression)?.declarations?.length ||
      rejection.expression.arguments?.length !== 1 ||
      literal(rejection.expression.arguments[0]) === undefined) return;
  const value = returned.expression;
  const field = value && ts.isPropertyAccessExpression(value) && !value.questionDotToken ? value.name.text : undefined;
  const identifier = field === undefined ? value : value.expression;
  if (!identifier || !ts.isIdentifier(identifier) || context.checker.getSymbolAtLocation(identifier) !== symbol) return;
  const refs = references.get(symbol);
  if (refs?.length !== (filter ? 4 : 3) || !refs.includes(variable.name) ||
      !refs.includes(missing.operand) || !refs.includes(identifier) ||
      (filter && !refs.includes(filter.receiver))) return;
  const lookup = directLookup(variable.initializer);
  if (!lookup || lookup.field !== undefined) return;
  return { ...lookup, field, guarded: true };
}

function helperLookup(context, node, references, allowOmittedPurpose = false, sharedUses) {
  if (!node) return;
  const field = ts.isPropertyAccessExpression(node) && !node.questionDotToken ? node.name.text : undefined;
  const call = field === undefined ? node : node.expression;
  if (!ts.isCallExpression(call) || call.questionDotToken || ![1, 2].includes(call.arguments.length) ||
      !ts.isIdentifier(call.expression)) return;
  const symbol = context.checker.getSymbolAtLocation(call.expression);
  const declaration = symbol?.declarations?.length === 1 ? symbol.declarations[0] : undefined;
  if (!declaration || !ts.isFunctionDeclaration(declaration) || !declaration.name ||
      declaration.parent !== context.parsed || declaration.modifiers?.length || declaration.asteriskToken ||
      (declaration.parameters.length !== call.arguments.length &&
        !(allowOmittedPurpose && declaration.parameters.length === 2 && call.arguments.length === 1)) || !declaration.body ||
      !(sharedUses ? exactUses(context, references, declaration.name, sharedUses) :
        singleUse(context, references, call.expression, declaration.name))) return;
  const [parameter, purposeParameter] = declaration.parameters;
  if (declaration.parameters.some(item => !ts.isIdentifier(item.name) || item.initializer ||
      item.dotDotDotToken || item.questionToken)) return;
  const purpose = purposeParameter ? literal(call.arguments[1]) : undefined;
  if (purposeParameter && call.arguments.length === 2 && !purpose) return;
  const statements = declaration.body.statements;
  const returned = statements[0];
  const lookup = !purposeParameter && statements.length === 1 && ts.isReturnStatement(returned)
    ? directLookup(returned.expression) : guardedLookup(context, statements, references, purposeParameter);
  if (!lookup || !ts.isIdentifier(lookup.key) ||
      context.checker.getSymbolAtLocation(lookup.key) !== context.checker.getSymbolAtLocation(parameter.name) ||
      !singleUse(context, references, lookup.key, parameter.name) ||
      (field !== undefined && lookup.field !== undefined)) return;
  return { ...lookup, field: field ?? lookup.field, key: call.arguments[0], helper: declaration, purpose,
    purposeGuarded: !!purposeParameter };
}

function exactUses(context, references, declarationName, uses) {
  const refs = references.get(context.checker.getSymbolAtLocation(declarationName));
  return refs?.length === uses.length + 1 && refs.includes(declarationName) &&
    uses.every(use => refs.includes(use));
}

function freezeArgument(context, node) {
  if (!node || !ts.isCallExpression(node) || node.questionDotToken ||
      node.arguments.length !== 1 || ts.isSpreadElement(node.arguments[0]) ||
      !ts.isPropertyAccessExpression(node.expression) || node.expression.questionDotToken ||
      node.expression.name.text !== 'freeze' || !ts.isIdentifier(node.expression.expression) ||
      node.expression.expression.text !== 'Object' ||
      context.checker.getSymbolAtLocation(node.expression.expression)?.declarations?.length) return;
  return node.arguments[0];
}

function metadataProjection(context, node, references) {
  const call = freezeArgument(context, node);
  if (!call || !ts.isCallExpression(call) || call.questionDotToken || call.arguments.length !== 1 ||
      !ts.isPropertyAccessExpression(call.expression) || call.expression.questionDotToken ||
      call.expression.name.text !== 'map') return;
  const array = call.expression.expression;
  if (!ts.isArrayLiteralExpression(array) || array.elements.length !== 1 ||
      !ts.isSpreadElement(array.elements[0]) || !ts.isIdentifier(array.elements[0].expression)) return;
  const callback = call.arguments[0];
  if (!ts.isArrowFunction(callback) || callback.modifiers?.length || callback.parameters.length !== 1) return;
  const parameter = callback.parameters[0];
  if (parameter.initializer || parameter.dotDotDotToken || parameter.questionToken ||
      !ts.isArrayBindingPattern(parameter.name) || parameter.name.elements.length !== 2) return;
  const [key, record] = parameter.name.elements;
  if (![key, record].every(item => ts.isBindingElement(item) && ts.isIdentifier(item.name) &&
      !item.propertyName && !item.initializer && !item.dotDotDotToken) || key.name.text === record.name.text) return;
  const fields = freezeArgument(context, callback.body);
  if (!fields || !ts.isObjectLiteralExpression(fields) || fields.properties.length !== 2) return;
  const [id, purpose] = fields.properties;
  if (!ts.isShorthandPropertyAssignment(id) || id.name.text !== 'id' || id.objectAssignmentInitializer ||
      context.checker.getShorthandAssignmentValueSymbol(id) !== context.checker.getSymbolAtLocation(key.name) ||
      !ts.isPropertyAssignment(purpose) || !ts.isIdentifier(purpose.name) || purpose.name.text !== 'purpose' ||
      !ts.isPropertyAccessExpression(purpose.initializer) || purpose.initializer.questionDotToken ||
      purpose.initializer.name.text !== 'purpose' || !ts.isIdentifier(purpose.initializer.expression) ||
      context.checker.getSymbolAtLocation(purpose.initializer.expression) !== context.checker.getSymbolAtLocation(record.name)) return;
  if (!exactUses(context, references, key.name, [id.name]) ||
      !exactUses(context, references, record.name, [purpose.initializer.expression])) return;
  return array.elements[0].expression;
}

function supportedMember(item) {
  if (!item.name || !ts.isIdentifier(item.name) ||
      ['__proto__', 'prototype', 'constructor'].includes(item.name.text)) return false;
  if (ts.isPropertyAssignment(item)) return literal(item.initializer) !== undefined ||
    item.name.text === 'suites';
  return ts.isMethodDeclaration(item) && !item.modifiers?.length &&
    !item.asteriskToken && !item.questionToken;
}

function methodStatement(context, method) {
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

function constBinding(statement) {
  if (!ts.isVariableStatement(statement) || statement.modifiers?.length ||
      !(statement.declarationList.flags & ts.NodeFlags.Const) ||
      statement.declarationList.declarations.length !== 1) return;
  const declaration = statement.declarationList.declarations[0];
  if (ts.isIdentifier(declaration.name) && declaration.initializer) return declaration;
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

function sameIdentifier(context, node, declaration) {
  return !!node && ts.isIdentifier(node) &&
    context.checker.getSymbolAtLocation(node) === context.checker.getSymbolAtLocation(declaration);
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

function methodShape(context, method, references) {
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

function methodLookup(context, node, references, state) {
  const call = node.parent;
  if (!ts.isCallExpression(call) || call.arguments[0] !== node) return;
  const method = ts.findAncestor(call, ts.isMethodDeclaration);
  if (!method) return;
  const statement = methodStatement(context, method);
  if (!statement) return;
  const shapes = [];
  const metadataUses = [];
  for (const member of method.parent.properties) {
    if (--state.remaining < 0) return;
    if (ts.isPropertyAssignment(member)) {
      if (literal(member.initializer) !== undefined) continue;
      const use = metadataProjection(context, member.initializer, references);
      if (!use) return;
      metadataUses.push(use);
      continue;
    }
    const shape = methodShape(context, member, references);
    if (!shape) return;
    shapes.push(shape);
  }
  const current = shapes.find(shape => shape.node === node || shape.signatureSites?.some(site => site.node === node));
  if (!current) return;
  const signatureBranch = current.signatureSites?.find(site => site.node === node)?.signatureBranch;
  const keyShapes = shapes.filter(shape => shape.keyHelper);
  for (const helper of new Set(keyShapes.map(shape => shape.keyHelper))) {
    const keyUses = keyShapes.filter(shape => shape.keyHelper === helper).map(shape => shape.keyUse);
    if (!exactUses(context, references, helper.name, keyUses)) return;
  }
  const helperSymbol = context.checker.getSymbolAtLocation(current.init.expression);
  if (!helperSymbol || shapes.some(shape =>
    context.checker.getSymbolAtLocation(shape.init.expression) !== helperSymbol)) return;
  const uses = shapes.map(shape => shape.init.expression);
  const lookup = helperLookup(context, current.init, references, true, uses);
  if (!lookup || !lookup.guarded || lookup.field !== undefined) return;
  if (metadataUses.some(use => context.checker.getSymbolAtLocation(use) !==
      context.checker.getSymbolAtLocation(lookup.receiver))) return;
  return { ...lookup, field: current.field, methodStatement: statement, openSelector: true,
    metadataUses, curveOptions: current.curveOptions, keyMethod: current.keyMethod, signatureBranch };
}

function boundedBigInt(node) {
  return ts.isBigIntLiteral(node) && node.text.length <= 128;
}

function boundedRightShift(context, node, knownBigInts) {
  if (!ts.isBinaryExpression(node) ||
      node.operatorToken.kind !== ts.SyntaxKind.GreaterThanGreaterThanToken ||
      !ts.isIdentifier(node.left) || !ts.isBigIntLiteral(node.right) ||
      !/^(?:[0-9]|[1-5][0-9]|6[0-4])n$/.test(node.right.text)) return false;
  const symbol = context.checker.getSymbolAtLocation(node.left);
  const declaration = symbol?.declarations?.length === 1 ? symbol.declarations[0] : undefined;
  return knownBigInts.has(declaration);
}

function inertDeclarations(context, statements, state) {
  if (statements.length > 16) return false;
  const knownBigInts = new Set();
  for (const statement of statements) {
    if (--state.remaining < 0) return false;
    if (ts.isFunctionDeclaration(statement) && statement.name && statement.body &&
        !statement.modifiers?.length && !statement.asteriskToken) continue;
    const declaration = constBinding(statement);
    if (!declaration) return false;
    const value = declaration.initializer;
    if (boundedBigInt(value) || boundedRightShift(context, value, knownBigInts)) {
      knownBigInts.add(declaration);
      continue;
    }
    if (literal(value) !== undefined ||
        (ts.isNumericLiteral(value) && value.text.length <= 32) ||
        [ts.SyntaxKind.TrueKeyword, ts.SyntaxKind.FalseKeyword, ts.SyntaxKind.NullKeyword].includes(value.kind)) continue;
    return false;
  }
  return true;
}

function suiteTypeWithCurve(fields, value) {
  const curve = fields.get('curve');
  if (value !== 'ec') {
    const nativeType = /^(?:rsa|rsa-pss|dsa|dh|ed25519|x25519|ml-dsa-(?:44|65|87)|ml-kem-(?:512|768|1024))$/;
    return !curve && nativeType.test(value) ? value : undefined;
  }
  return ['prime256v1', 'secp256r1', 'secp384r1', 'secp521r1'].includes(curve) ? curve : undefined;
}

export function closedMapLiteral(context, node, state, referencesFor, nativeGeneration = false, keyMethod) {
  const parent = node.parent;
  if (!ts.isCallExpression(parent) || parent.questionDotToken || !parent.arguments.includes(node) ||
      parent.arguments.some(ts.isSpreadElement) || !ts.isExternalModule(context.parsed)) return;
  const topLevel = ts.isExpressionStatement(parent.parent) && parent.parent.parent === context.parsed;
  if (!topLevel && !ts.isReturnStatement(parent.parent) && !['sign', 'verify'].includes(keyMethod)) return;
  const references = referencesFor(context);
  if (!references) return;
  const lookup = topLevel ? directLookup(node) ?? helperLookup(context, node, references)
    : methodLookup(context, node, references, state);
  if (!lookup || (lookup.curveOptions && !nativeGeneration) || lookup.keyMethod !== keyMethod) return;
  const { field, receiver, key, helper, guarded, purpose, purposeGuarded, openSelector } = lookup;
  const symbol = context.checker.getSymbolAtLocation(receiver);
  const declaration = symbol?.declarations?.length === 1 ? symbol.declarations[0] : undefined;
  if (!declaration || !ts.isVariableDeclaration(declaration) || !ts.isIdentifier(declaration.name) ||
      !ts.isVariableDeclarationList(declaration.parent) || !(declaration.parent.flags & ts.NodeFlags.Const) ||
      declaration.parent.declarations.length !== 1 || !ts.isVariableStatement(declaration.parent.parent) ||
      declaration.parent.parent.modifiers?.length || declaration.parent.parent.parent !== context.parsed) return;
  const statement = declaration.parent.parent;
  const statements = context.parsed.statements;
  const index = statements.indexOf(statement);
  if (index < 0 || statements.slice(0, index).some(item => !ts.isImportDeclaration(item))) return;
  if (helper) {
    if (statements[index + 1] !== helper) return;
    if (lookup.methodStatement) {
      const methodIndex = statements.indexOf(lookup.methodStatement);
      if (methodIndex < index + 2 ||
          !inertDeclarations(context, statements.slice(index + 2, methodIndex), state)) return;
    } else if (statements[index + 2] !== parent.parent) return;
  } else if (statements[index + 1] !== parent.parent) return;
  const init = declaration.initializer;
  if (!init || !ts.isNewExpression(init) || !ts.isIdentifier(init.expression) ||
      init.expression.text !== 'Map' || context.checker.getSymbolAtLocation(init.expression)?.declarations?.length ||
      init.arguments?.length !== 1 || !ts.isArrayLiteralExpression(init.arguments[0])) return;
  const entries = init.arguments[0].elements;
  if (!entries.length || entries.length > 16 || /\b(?:eval|globalThis|window|self|Reflect)\b/.test(context.parsed.text)) return;
  if (!exactUses(context, references, declaration.name, [receiver, ...(lookup.metadataUses ?? [])])) return;
  const keys = openSelector ? undefined : selectedKeys(key);
  if (!openSelector && !keys) return;
  const values = new Map();
  for (const entry of entries) {
    if (--state.remaining < 0 || !ts.isArrayLiteralExpression(entry) || entry.elements.length !== 2) return;
    const key = literal(entry.elements[0]);
    if (key === undefined || values.has(key)) return;
    if (purposeGuarded || lookup.curveOptions) {
      if (field === undefined) return;
      const fields = recordFields(entry.elements[1], true);
      if (!fields) return;
      if (purposeGuarded) {
        const entryPurpose = fields.get('purpose');
        if (typeof entryPurpose !== 'string' || !entryPurpose) return;
        if (purpose !== undefined && entryPurpose !== purpose) {
          values.set(key, undefined);
          continue;
        }
      }
      const value = fields.get(field);
      if (typeof value !== 'string') return;
      if (lookup.signatureBranch) {
        const digest = fields.get('digest');
        const candidate = lookup.signatureBranch === 'ec'
          ? value === 'ec' && ['sha256', 'sha384', 'sha512'].includes(digest) ? suiteTypeWithCurve(fields, value) : undefined
          : digest === null && !fields.get('curve') && /^(?:ed25519|ml-dsa-(?:44|65|87))$/.test(value) ? value : undefined;
        values.set(key, candidate);
      } else {
        const candidate = lookup.curveOptions ? suiteTypeWithCurve(fields, value) : value;
        values.set(key, keyMethod && (!/^ml-kem-(?:512|768|1024)$/.test(candidate ?? '') || fields.get('curve'))
          ? undefined : candidate);
      }
    } else {
      const value = field === undefined ? literal(entry.elements[1]) : recordField(entry.elements[1], field);
      if (value === undefined || (guarded && field === undefined && value.length === 0)) return;
      values.set(key, value);
    }
  }
  if (openSelector) {
    const candidates = [...new Set([...values.values()].filter(value => typeof value === 'string'))];
    return candidates.length ? { alternatives: [...candidates, undefined] } : undefined;
  }
  const selected = keys.map(key => values.get(key));
  if (selected.every(value => value === undefined)) return;
  return selected.length === 1 || selected[0] === selected[1] ? selected[0] : { alternatives: selected };
}
