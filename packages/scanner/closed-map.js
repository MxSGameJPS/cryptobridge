import ts from 'typescript';
import { methodShape, methodStatement } from './closed-map-method.js';
import { constBinding, directLookup, exactUses, freezeArgument, literal, recordField, recordFields, selectedKeys, singleUse, unwrapParens } from './closed-map-syntax.js';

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
