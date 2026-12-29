import ts from 'typescript';
import { publicSpkiType } from './public-key-metadata.js';
import { closedMapLiteral } from './closed-map.js';
import { importedConstant, recordReferences } from './source-resolver.js';
import { memberAccess, unbound, cryptoBinding } from './module-binding.js';
import { algorithmEvidence } from './algorithm-evidence.js';
import { stringLiteralValue, property, plainOptions, unwrapKeyExpression } from './ast-values.js';
import { constVariable, singleUseBuilder, directBinding } from './binding-flow.js';

const rsaTypes = ['rsa', 'rsa-pss'];
const rsaKeyRoles = new Map([['publicEncrypt', 'publicKey'], ['privateDecrypt', 'privateKey'],
  ['privateEncrypt', 'privateKey'], ['publicDecrypt', 'publicKey']]);

export function destructuredKeyGeneration(context, key, role) {
  if (!ts.isIdentifier(key) || !ts.isExternalModule(context.parsed)) return;
  const symbol = ts.isShorthandPropertyAssignment(key.parent) && key.parent.name === key
    ? context.checker.getShorthandAssignmentValueSymbol(key.parent)
    : context.checker.getSymbolAtLocation(key);
  const declarations = symbol?.declarations;
  if (declarations?.length !== 1) return;
  const element = declarations[0];
  if (!ts.isBindingElement(element) || !ts.isObjectBindingPattern(element.parent) ||
      element.dotDotDotToken || element.initializer || !ts.isIdentifier(element.name)) return;
  const pattern = element.parent;
  if (pattern.elements.length < 1 || pattern.elements.length > 2) return;
  const roles = new Set();
  for (const item of pattern.elements) {
    if (!ts.isBindingElement(item) || item.dotDotDotToken || item.initializer ||
        !ts.isIdentifier(item.name)) return;
    const propertyName = item.propertyName ?? item.name;
    if ((!ts.isIdentifier(propertyName) && !ts.isStringLiteral(propertyName)) ||
        !['privateKey', 'publicKey'].includes(propertyName.text) || roles.has(propertyName.text)) return;
    roles.add(propertyName.text);
  }
  const name = element.propertyName ?? element.name;
  if ((!ts.isIdentifier(name) && !ts.isStringLiteral(name)) || name.text !== role) return;
  const declaration = pattern.parent;
  if (!constVariable(declaration) || declaration.parent.declarations.length !== 1 ||
      !declaration.initializer || declaration.getStart() >= key.getStart()) return;
  const scope = declaration.parent.parent.parent;
  if (!ts.isSourceFile(scope) && !ts.isBlock(scope)) return;
  if (ts.findAncestor(key, item => ts.isFunctionLike(item) || ts.isBlock(item) || ts.isSourceFile(item)) !== scope) return;
  const statement = ts.findAncestor(key, ts.isStatement);
  if (!statement || statement.parent !== scope ||
      !(ts.isExpressionStatement(statement) || ts.isReturnStatement(statement) || ts.isVariableStatement(statement))) return;
  const references = recordReferences(context)?.get(symbol);
  if (references?.length !== 2 || !references.includes(element.name) || !references.includes(key)) return;
  return declaration.initializer;
}

function conditionalKeyAssignments(context, key) {
  if (!ts.isIdentifier(key) || !ts.isExternalModule(context.parsed)) return;
  const symbol = ts.isShorthandPropertyAssignment(key.parent) && key.parent.name === key
    ? context.checker.getShorthandAssignmentValueSymbol(key.parent)
    : context.checker.getSymbolAtLocation(key);
  if (symbol?.declarations?.length !== 1) return;
  const declaration = symbol.declarations[0];
  if (!ts.isVariableDeclaration(declaration) || !ts.isIdentifier(declaration.name) ||
      declaration.initializer || !ts.isVariableDeclarationList(declaration.parent) ||
      !(declaration.parent.flags & ts.NodeFlags.Let) || declaration.parent.declarations.length !== 1) return;
  const declarationStatement = declaration.parent.parent;
  if (!ts.isVariableStatement(declarationStatement) || declarationStatement.modifiers?.length) return;
  const scope = declarationStatement.parent;
  if (!ts.isSourceFile(scope) && !ts.isBlock(scope)) return;
  if (ts.findAncestor(key, item => ts.isFunctionLike(item) || ts.isBlock(item) || ts.isSourceFile(item)) !== scope) return;
  const use = ts.findAncestor(key, ts.isStatement);
  if (!use || use.parent !== scope ||
      !(ts.isExpressionStatement(use) || ts.isReturnStatement(use) || ts.isVariableStatement(use))) return;
  const index = scope.statements.indexOf(declarationStatement);
  const branch = scope.statements[index + 1];
  if (index < 0 || !branch || !ts.isIfStatement(branch) || !branch.elseStatement ||
      scope.statements[index + 2] !== use) return;
  const assignments = [];
  const targets = [];
  const pending = [
    { statement: branch.elseStatement, depth: 1 },
    { statement: branch.thenStatement, depth: 1 }
  ];
  while (pending.length) {
    let { statement, depth } = pending.pop();
    if (ts.isBlock(statement)) {
      if (statement.statements.length !== 1) return;
      statement = statement.statements[0];
    }
    if (ts.isIfStatement(statement)) {
      if (depth >= 3 || !statement.elseStatement) return;
      pending.push(
        { statement: statement.elseStatement, depth: depth + 1 },
        { statement: statement.thenStatement, depth: depth + 1 }
      );
      continue;
    }
    if (!ts.isExpressionStatement(statement)) return;
    const expression = statement.expression;
    if (!ts.isBinaryExpression(expression) || expression.operatorToken.kind !== ts.SyntaxKind.EqualsToken ||
        !ts.isIdentifier(expression.left) || context.checker.getSymbolAtLocation(expression.left) !== symbol) return;
    targets.push(expression.left);
    assignments.push(expression.right);
  }
  const references = recordReferences(context)?.get(symbol);
  if (references?.length !== targets.length + 2 ||
      ![declaration.name, key, ...targets].every(node => references.includes(node))) return;
  return assignments;
}

function localKeyFactoryReturn(context, expression) {
  if (!expression || !ts.isCallExpression(expression) || expression.questionDotToken ||
      expression.arguments.length > 1 || !ts.isIdentifier(expression.expression)) return;
  let target = context;
  let sources = [];
  let initializer = singleUseBuilder(context, expression.expression);
  if (!initializer && ts.isExternalModule(context.parsed)) {
    const symbol = context.checker.getSymbolAtLocation(expression.expression);
    const declaration = symbol?.declarations?.length === 1 ? symbol.declarations[0] : undefined;
    if (!declaration || !ts.isImportSpecifier(declaration)) return;
    const references = recordReferences(context)?.get(symbol);
    if (references?.length !== 2 || !references.includes(declaration.name) ||
        !references.includes(expression.expression)) return;
    const imported = importedConstant(declaration, context.file, context.lookup, 'factory');
    if (!imported?.initializer || !imported.context || !recordReferences(imported.context)) return;
    target = imported.context;
    sources = [imported.target, ...(imported.sources ?? [])];
    initializer = imported.initializer;
  }
  const factory = unwrapKeyExpression(initializer);
  if (!factory || !ts.isArrowFunction(factory) || factory.modifiers?.length ||
      factory.parameters.length !== expression.arguments.length || factory.typeParameters?.length) return;
  let returned = factory.body;
  if (ts.isBlock(returned)) {
    const statements = returned.statements;
    if (statements.length !== 1 || !ts.isReturnStatement(statements[0])) return;
    returned = statements[0].expression;
  }
  if (!returned) return;
  if (!factory.parameters.length) return { returned, context: target, sources };
  const parameter = factory.parameters[0];
  const argument = unwrapKeyExpression(expression.arguments[0]);
  if (!ts.isIdentifier(parameter.name) || parameter.initializer || parameter.dotDotDotToken ||
      parameter.questionToken || parameter.modifiers?.length || !argument || !ts.isStringLiteral(argument)) return;
  const symbol = target.checker.getSymbolAtLocation(parameter.name);
  const references = symbol && recordReferences(target)?.get(symbol);
  if (references?.length !== 2 || !references.includes(parameter.name)) return;
  return { returned, context: target, sources, argument: { symbol, literal: argument, reference: references.find(node => node !== parameter.name) } };
}

function importedGeneratedKey(context, key, role) {
  if (!ts.isIdentifier(key) || !ts.isExternalModule(context.parsed)) return;
  const symbol = ts.isShorthandPropertyAssignment(key.parent) && key.parent.name === key
    ? context.checker.getShorthandAssignmentValueSymbol(key.parent)
    : context.checker.getSymbolAtLocation(key);
  const declaration = symbol?.declarations?.length === 1 ? symbol.declarations[0] : undefined;
  if (!declaration || !ts.isImportSpecifier(declaration)) return;
  const references = recordReferences(context)?.get(symbol);
  if (references?.length !== 2 || !references.includes(declaration.name) || !references.includes(key)) return;
  const imported = importedConstant(declaration, context.file, context.lookup, 'key');
  if (!imported?.context || !imported.initializer) return;
  const target = imported.context;
  const variable = imported.initializer.parent;
  if (!ts.isVariableDeclaration(variable) || !ts.isIdentifier(variable.name) ||
      variable.parent.declarations.length !== 1) return;
  const exportedSymbol = target.checker.getSymbolAtLocation(variable.name);
  const exportedReferences = recordReferences(target)?.get(exportedSymbol);
  if (exportedReferences?.length !== 1 || exportedReferences[0] !== variable.name) return;
  const initializer = unwrapKeyExpression(imported.initializer);
  const member = initializer && memberAccess(initializer);
  if (member?.name !== role || !ts.isCallExpression(member.receiver) ||
      member.receiver.questionDotToken || !ts.isIdentifier(member.receiver.expression)) return;
  const generator = member.receiver.expression;
  const generatorSymbol = target.checker.getSymbolAtLocation(generator);
  const generatorDeclaration = generatorSymbol?.declarations?.length === 1 ? generatorSymbol.declarations[0] : undefined;
  if (!generatorDeclaration || !ts.isImportSpecifier(generatorDeclaration) ||
      generatorDeclaration.isTypeOnly || generatorDeclaration.parent.parent.isTypeOnly) return;
  const binding = directBinding(target, generator, 0, true);
  if (!cryptoBinding(binding) || binding.method !== 'generateKeyPairSync') return;
  const type = generatedKeyType(target, initializer, role, false, 0, false);
  if (type) return { type, sources: [imported.target, ...(imported.sources ?? [])] };
}

function generatedKeyType(context, key, role, allowDerivation = true, conditionalDepth = 3, allowFactory = true, factoryArgument, sources, allowDeclared = false) {
  key = unwrapKeyExpression(key);
  if (!key) return;
  if (allowFactory) {
    const candidate = unwrapKeyExpression(ts.isIdentifier(key) ? singleUseBuilder(context, key) : key);
    const imported = importedGeneratedKey(context, candidate && ts.isIdentifier(candidate) ? candidate : key, role);
    if (imported) {
      for (const source of imported.sources) sources?.add(source);
      return imported.type;
    }
    const factory = localKeyFactoryReturn(context, candidate);
    if (factory) {
      const type = generatedKeyType(factory.context, factory.returned, role, false, 0, false, factory.argument);
      if (type) for (const source of factory.sources) sources?.add(source);
      return type;
    }
  }
  if (allowDeclared) {
    const type = declaredImportedKeyType(context, key, role);
    if (type) return type;
  }
  if (conditionalDepth > 0) {
    const assignments = conditionalKeyAssignments(context, key);
    if (assignments) {
      const first = generatedKeyType(context, assignments[0], role, allowDerivation, 0, true, undefined, sources, allowDeclared);
      if (first && assignments.slice(1).every(value =>
        generatedKeyType(context, value, role, allowDerivation, 0, true, undefined, sources, allowDeclared) === first)) return first;
      return;
    }
    const candidate = unwrapKeyExpression(ts.isIdentifier(key) ? singleUseBuilder(context, key) : key);
    if (candidate && ts.isConditionalExpression(candidate)) {
      const whenTrue = generatedKeyType(context, candidate.whenTrue, role, allowDerivation, conditionalDepth - 1, true, undefined, sources, allowDeclared);
      if (!whenTrue) return;
      const whenFalse = generatedKeyType(context, candidate.whenFalse, role, allowDerivation, conditionalDepth - 1, true, undefined, sources, allowDeclared);
      if (whenTrue === whenFalse) return whenTrue;
      return;
    }
  }
  if (allowDerivation && role === 'publicKey') {
    const candidate = unwrapKeyExpression(ts.isIdentifier(key) ? singleUseBuilder(context, key) : key);
    if (candidate && ts.isCallExpression(candidate) && !candidate.questionDotToken &&
        candidate.arguments.length === 1 && !ts.isSpreadElement(candidate.arguments[0])) {
      const binding = directBinding(context, candidate.expression);
      if (cryptoBinding(binding) && binding.method === 'createPublicKey') {
        return generatedKeyType(context, candidate.arguments[0], 'privateKey', false, 0, false);
      }
    }
  }
  let generation = destructuredKeyGeneration(context, key, role);
  if (!generation) {
    if (ts.isIdentifier(key)) {
      key = singleUseBuilder(context, key);
      if (!key) return;
    }
    const member = memberAccess(key);
    if (!member || member.name !== role) return;
    generation = ts.isIdentifier(member.receiver)
      ? singleUseBuilder(context, member.receiver) : member.receiver;
  }
  if (generation && ts.isIdentifier(generation)) generation = singleUseBuilder(context, generation);
  if (!generation || !ts.isCallExpression(generation) || generation.questionDotToken ||
      generation.arguments.length < 1 || generation.arguments.length > 2 ||
      generation.arguments.some(ts.isSpreadElement)) return;
  const binding = directBinding(context, generation.expression);
  if (!cryptoBinding(binding) || binding.method !== 'generateKeyPairSync') return;
  let type = generation.arguments[0];
  if (factoryArgument) {
    const reference = unwrapKeyExpression(type);
    if (!reference || !ts.isIdentifier(reference) || reference !== factoryArgument.reference ||
        context.checker.getSymbolAtLocation(reference) !== factoryArgument.symbol) return;
    type = factoryArgument.literal;
  }
  if (!ts.isStringLiteral(type)) return;
  if (generation.arguments.length === 2 && !rsaTypes.includes(type.text)) return;
  if ([...rsaTypes, 'x25519', 'ed25519', 'ml-kem-512', 'ml-kem-768', 'ml-kem-1024', 'ml-dsa-44', 'ml-dsa-65', 'ml-dsa-87'].includes(type.text)) return type.text;
}

function declaredImportedKeyType(context, key, role) {
  key = unwrapKeyExpression(key);
  if (!key) return;
  const candidate = unwrapKeyExpression(ts.isIdentifier(key) ? singleUseBuilder(context, key) : key);
  if (!candidate || !ts.isCallExpression(candidate) || candidate.questionDotToken ||
      candidate.arguments.length !== 1 || ts.isSpreadElement(candidate.arguments[0])) return;
  const binding = directBinding(context, candidate.expression, 0, true);
  if (!cryptoBinding(binding) || binding.method !== (role === 'privateKey' ? 'createPrivateKey' : 'createPublicKey')) return;
  return nativeKeyImportType(context, binding, candidate.arguments[0])?.toLowerCase();
}

export function generatedKeyEvidence(context, binding, call) {
  const sources = new Set();
  const evidenceFor = type => ({ ...algorithmEvidence(type), ...(sources.size ? { valueSources: [...sources].sort() } : {}) });
  if (!cryptoBinding(binding) || call.questionDotToken || call.arguments.some(ts.isSpreadElement)) return;
  const args = call.arguments;
  if (binding.method === 'createPublicKey' && args.length === 1) {
    const type = generatedKeyType(context, args[0], 'privateKey', false, 0, false);
    // EN: Key transport and agreement types do not widen this older derivation rule.
    // ES: Los tipos de transporte y acuerdo no amplían esta regla de derivación anterior.
    // PT: Os tipos de transporte e acordo não ampliam esta regra de derivação anterior.
    if (type && type !== 'x25519' && !rsaTypes.includes(type)) return evidenceFor(type);
  }
  const keyType = (key, role) => generatedKeyType(context, key, role, true, 3, true, undefined, sources, true);
  if (rsaKeyRoles.has(binding.method) && args.length === 2) {
    const role = rsaKeyRoles.get(binding.method);
    const importer = { method: role === 'publicKey' ? 'createPublicKey' : 'createPrivateKey' };
    let key = unwrapKeyExpression(args[0]);
    if (plainOptions(key)) {
      if (property(key, 'format') !== undefined) {
        const type = nativeKeyImportType(context, importer, key);
        return type === 'rsa' ? evidenceFor(type) : undefined;
      }
      key = property(key, 'key');
    }
    if (!key) return;
    const type = keyType(key, role) ??
      (role === 'publicKey' ? nativeKeyImportType(context, importer, key) : undefined);
    if (type && rsaTypes.includes(type)) return evidenceFor(type);
  }
  if (binding.method === 'diffieHellman' && (args.length === 1 || args.length === 2)) {
    const options = unwrapKeyExpression(args[0]);
    if (!plainOptions(options)) return;
    const types = ['privateKey', 'publicKey'].map(role => {
      const key = property(options, role);
      return key && keyType(key, role);
    }).filter(Boolean);
    if (types.length && types.every(type => type === 'x25519')) return evidenceFor('x25519');
  }
  if (['sign', 'verify'].includes(binding.method)) {
    const signing = binding.method === 'sign';
    if (args.length !== (signing ? 3 : 4)) return;
    const candidates = closedMapLiteral(context, args[0], evidenceState(), recordReferences, false, binding.method);
    if (candidates?.alternatives) return algorithmEvidence(candidates);
    if (args[0].kind !== ts.SyntaxKind.NullKeyword) return;
    let key = unwrapKeyExpression(args[2]);
    if (!key) return;
    const candidate = unwrapKeyExpression(ts.isIdentifier(key) ? singleUseBuilder(context, key) : key);
    if (candidate && ts.isObjectLiteralExpression(candidate)) {
      if (candidate.properties.length !== 1) return;
      const property = candidate.properties[0];
      if (ts.isShorthandPropertyAssignment(property) && property.name.text === 'key' &&
          !property.objectAssignmentInitializer) {
        key = property.name;
      } else {
        if (!ts.isPropertyAssignment(property) ||
            (!ts.isIdentifier(property.name) && !ts.isStringLiteral(property.name)) ||
            property.name.text !== 'key') return;
        key = property.initializer;
      }
    }
    const role = signing ? 'privateKey' : 'publicKey';
    const type = generatedKeyType(context, key, role, true, 3, true, undefined, sources, true);
    if (type === 'ed25519' || type?.startsWith('ml-dsa-')) return evidenceFor(type);
  }
  if (['encapsulate', 'decapsulate'].includes(binding.method)) {
    const encapsulating = binding.method === 'encapsulate';
    if (args.length !== (encapsulating ? 1 : 2)) return;
    const role = encapsulating ? 'publicKey' : 'privateKey';
    const type = generatedKeyType(context, args[0], role, true, 3, true, undefined, sources, true);
    if (type?.startsWith('ml-kem-')) return evidenceFor(type);
    const candidates = closedMapLiteral(context, args[0], evidenceState(), recordReferences, false, binding.method);
    if (candidates?.alternatives) return algorithmEvidence(candidates);
  }
}

export function rsaGenerationParameters(binding, args, algorithm) {
  if (algorithm !== 'RSA' || args.some(ts.isSpreadElement)) return;
  let options;
  if (cryptoBinding(binding) && ['generateKeyPair', 'generateKeyPairSync'].includes(binding.method)) {
    if (!args[0] || !ts.isStringLiteral(args[0]) || !['rsa', 'rsa-pss'].includes(args[0].text)) return;
    options = args[1];
  } else if (binding.library === 'webcrypto' && binding.method === 'generateKey') {
    options = args[0];
    if (!plainOptions(options)) return;
    const name = property(options, 'name');
    if (!name || !ts.isStringLiteral(name) || !['RSA-OAEP', 'RSA-PSS', 'RSASSA-PKCS1-v1_5'].includes(name.text)) return;
  } else return;
  if (!plainOptions(options)) return;
  const size = property(options, 'modulusLength');
  if (!size || !ts.isNumericLiteral(size)) return;
  const bits = Number(size.text);
  if (Number.isSafeInteger(bits) && bits > 0 && bits <= 65536) return { modulusLength: bits };
}

function literalPublicKeyType(context, options) {
  let key = options;
  let format = 'pem';
  if (plainOptions(options)) {
    key = unwrapKeyExpression(property(options, 'key'));
    format = stringLiteralValue(property(options, 'format')) ?? (property(options, 'format') ? undefined : 'pem');
    if (format === 'der' && stringLiteralValue(property(options, 'type')) !== 'spki') return;
    if (options.properties.some(item => !['key', 'format', 'type'].includes(item.name.text))) return;
  }
  if (!key || !format || context.lookup?.expired?.()) return;
  let literal, encoding;
  if (format === 'pem' && (ts.isStringLiteral(key) || ts.isNoSubstitutionTemplateLiteral(key))) {
    literal = key.text;
    encoding = 'pem';
  } else if (format === 'der' && ts.isCallExpression(key) && !key.questionDotToken && key.arguments.length === 2) {
    const member = memberAccess(key.expression);
    if (member?.name !== 'from' || !unbound(context.checker, member.receiver, ['Buffer'])) return;
    const value = key.arguments[0];
    if (!ts.isStringLiteral(value) && !ts.isNoSubstitutionTemplateLiteral(value)) return;
    literal = value.text;
    encoding = stringLiteralValue(key.arguments[1]);
    if (!['hex', 'base64'].includes(encoding)) return;
  } else return;
  if (literal.length > 16384) return;
  const cache = context.publicSpkiTypes ??= new Map();
  if (cache.has(key)) return cache.get(key);
  if (cache.size >= 64) {
    context.lookup?.notePublicSpkiLimit?.();
    return;
  }
  if (context.lookup?.reservePublicSpkiAttempt && !context.lookup.reservePublicSpkiAttempt()) return;
  const type = context.lookup?.memoPublicSpki
    ? context.lookup.memoPublicSpki(literal, encoding) : publicSpkiType(literal, encoding);
  cache.set(key, type);
  return type;
}

const akpAlgorithms = ['ML-DSA-44', 'ML-DSA-65', 'ML-DSA-87', 'ML-KEM-512', 'ML-KEM-768', 'ML-KEM-1024'];

export function literalJwkType(jwk, privateKey = false) {
  if (!plainOptions(jwk)) return;
  const kty = stringLiteralValue(property(jwk, 'kty'));
  const curve = stringLiteralValue(property(jwk, 'crv'));
  const has = name => property(jwk, name) !== undefined;
  if (kty === 'AKP') {
    const algorithm = stringLiteralValue(property(jwk, 'alg'));
    return has('pub') && (!privateKey || has('priv')) && !has('crv') && akpAlgorithms.includes(algorithm)
      ? algorithm : undefined;
  }
  if (privateKey && !has('d')) return;
  if (kty === 'OKP' && has('x') && ['Ed25519', 'X25519'].includes(curve)) return curve;
  if (kty === 'EC' && has('x') && has('y') && ['P-256', 'P-384', 'P-521', 'secp256k1'].includes(curve)) return curve;
  if (kty === 'RSA' && has('n') && has('e') && !has('crv')) return 'rsa';
}

export function nativeKeyImportType(context, binding, options) {
  options = unwrapKeyExpression(options);
  if (!options) return;
  if (binding.method === 'createPublicKey') {
    const type = literalPublicKeyType(context, options);
    if (type) return type;
  }
  if (!plainOptions(options)) return;
  const key = property(options, 'key');
  const format = stringLiteralValue(property(options, 'format'));
  if (!key) return;
  if (format === 'jwk') {
    const jwk = unwrapKeyExpression(key);
    if (!plainOptions(jwk)) return;
    return literalJwkType(jwk, binding.method === 'createPrivateKey');
  }
  const type = stringLiteralValue(property(options, 'asymmetricKeyType'));
  const pq = ['ml-dsa-44', 'ml-dsa-65', 'ml-dsa-87', 'ml-kem-512', 'ml-kem-768', 'ml-kem-1024'].includes(type);
  const classical = ['ed25519', 'x25519'].includes(type);
  if (binding.method === 'createPublicKey' && format === 'raw-public' && (pq || classical)) return type;
  if (binding.method === 'createPrivateKey' && (format === 'raw-seed' && pq || format === 'raw-private' && classical)) return type;
}

export function evidenceState() {
  return { remaining: 128, sources: new Set(), bindings: new Map(), activeHelpers: new Set() };
}
