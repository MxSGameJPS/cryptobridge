import ts from 'typescript';
import { rules } from './rules.js';
import { posix } from 'node:path';
import { createHash } from 'node:crypto';
import { publicSpkiType } from './public-key-metadata.js';
import { closedClassLiteral } from './class-value.js';
import { closedConstructorLiteral } from './class-constructor.js';
import { closedMethodLiteral } from './class-method.js';
import { closedDependencyLiteral } from './class-dependency.js';
import { closedMapLiteral } from './closed-map.js';
import { jweSuiteComponents } from '../core/jwe-evidence.js';
import { joseFamily } from '../core/jose-evidence.js';
import { commonjsTarget, requiredLiteral } from './commonjs-literal.js';
import { nativeSignatureDigestAlias } from './native-signature-aliases.js';
import { nativeRsaPadding, nativeDsaParameters } from './native-key-parameters.js';

const modules = new Set(['crypto', 'node:crypto', 'jsonwebtoken', 'jose', 'crypto-js', 'node-forge']);
const algorithms = new Map([
  ['es256', 'P-256'], ['p-256', 'P-256'], ['prime256v1', 'P-256'], ['secp256r1', 'P-256'],
  ['rsa', 'RSA'], ['rsa-pss', 'RSA'], ['rs256', 'RSA'], ['rs384', 'RSA'], ['rs512', 'RSA'],
  ['ps256', 'RSA'], ['ps384', 'RSA'], ['ps512', 'RSA'],
  ['ed25519', 'Ed25519'], ['x25519', 'X25519'],
  ['aes-gcm', 'AES-GCM'], ['aes-cbc', 'AES-CBC'], ['hmac', 'HMAC'],
  ['rsassa-pkcs1-v1_5', 'RSA'], ['rsa-oaep', 'RSA'],
  ['md5', 'MD5'], ['sha1', 'SHA-1'], ['sha-1', 'SHA-1'],
  ['sha256', 'SHA-256'], ['sha-256', 'SHA-256'], ['sha384', 'SHA-384'], ['sha-384', 'SHA-384'], ['sha512', 'SHA-512'], ['sha-512', 'SHA-512'],
  ['ml-kem-512', 'ML-KEM'], ['ml-kem-768', 'ML-KEM'], ['ml-kem-1024', 'ML-KEM'],
  ['ml-dsa-44', 'ML-DSA'], ['ml-dsa-65', 'ML-DSA'], ['ml-dsa-87', 'ML-DSA'],
  ['p-384', 'P-384'], ['secp384r1', 'P-384'], ['p-521', 'P-521'], ['secp521r1', 'P-521'],
  ['dsa', 'DSA'], ['dh', 'DH'], ['des', 'DES'], ['des3', '3DES'], ['rc4', 'RC4'], ['rc4-40', 'RC4'],
  ['bf', 'Blowfish'], ['blowfish', 'Blowfish'], ['chacha20', 'ChaCha20'], ['chacha20-poly1305', 'ChaCha20-Poly1305'],
  ['aes-ecb', 'AES-ECB'], ['aes-ctr', 'AES-CTR'], ['aes-ccm', 'AES-CCM'], ['aes-kw', 'AES-KW'],
  ['pbkdf2', 'PBKDF2'], ['hkdf', 'HKDF'], ['scrypt', 'scrypt'],
  ['sha224', 'SHA-224'], ['sha-224', 'SHA-224'], ['sha3-256', 'SHA3-256'], ['sha3-512', 'SHA3-512'],
  ['rsa-sha1', 'SHA-1'], ['rsa-sha256', 'SHA-256'], ['rsa-sha384', 'SHA-384'], ['rsa-sha512', 'SHA-512']
]);

function moduleName(node) {
  const declaration = ts.findAncestor(node, ts.isImportDeclaration);
  const name = declaration?.moduleSpecifier;
  return name && ts.isStringLiteral(name) && modules.has(name.text) ? name.text : undefined;
}

function requireModule(checker, expression) {
  if (!expression || !ts.isCallExpression(expression) ||
      !ts.isIdentifier(expression.expression) || expression.expression.text !== 'require' ||
      checker.getSymbolAtLocation(expression.expression)?.declarations?.length ||
      expression.questionDotToken || expression.arguments.length !== 1) return;
  const name = expression.arguments[0];
  if (ts.isStringLiteral(name) && modules.has(name.text)) return name.text;
}

function commonBinding(checker, declaration) {
  if (ts.isVariableDeclaration(declaration) && ts.isVariableDeclarationList(declaration.parent) &&
      (declaration.parent.flags & ts.NodeFlags.Const)) {
    const library = requireModule(checker, declaration.initializer);
    if (library) return { library };
  }
  if (ts.isBindingElement(declaration) && !declaration.initializer && !declaration.dotDotDotToken &&
      ts.isObjectBindingPattern(declaration.parent)) {
    const variable = declaration.parent.parent;
    if (!ts.isVariableDeclaration(variable) || !ts.isVariableDeclarationList(variable.parent) ||
        !(variable.parent.flags & ts.NodeFlags.Const)) return;
    const library = requireModule(checker, variable.initializer);
    const name = declaration.propertyName ?? declaration.name;
    if (library && (ts.isIdentifier(name) || ts.isStringLiteral(name))) return { library, method: name.text };
  }
}

function importBinding(checker, identifier) {
  const declaration = checker.getSymbolAtLocation(identifier)?.declarations?.[0];
  if (!declaration) return;
  const library = moduleName(declaration);
  if (!library) return commonBinding(checker, declaration);
  if (ts.isImportSpecifier(declaration) && !declaration.isTypeOnly && !declaration.parent.parent.isTypeOnly) {
    return { library, method: (declaration.propertyName ?? declaration.name).text };
  }
  if (ts.isNamespaceImport(declaration) || ts.isImportClause(declaration)) {
    if (ts.findAncestor(declaration, ts.isImportClause)?.isTypeOnly || declaration.isTypeOnly) return;
    return { library };
  }
}

function memberAccess(expression) {
  if (ts.isPropertyAccessExpression(expression) && !expression.questionDotToken) {
    return { receiver: expression.expression, name: expression.name.text };
  }
  if (ts.isElementAccessExpression(expression) && !expression.questionDotToken &&
      ts.isStringLiteral(expression.argumentExpression)) {
    return { receiver: expression.expression, name: expression.argumentExpression.text };
  }
}

function unbound(checker, expression, names) {
  return ts.isIdentifier(expression) && names.includes(expression.text) &&
    !checker.getSymbolAtLocation(expression)?.declarations?.length;
}

function cryptoBinding(binding) {
  return binding?.library === 'crypto' || binding?.library === 'node:crypto';
}

function dynamicModule(expression) {
  if (!ts.isAwaitExpression(expression) || !ts.isCallExpression(expression.expression)) return;
  const call = expression.expression;
  if (call.expression.kind !== ts.SyntaxKind.ImportKeyword || call.arguments.length !== 1) return;
  const name = call.arguments[0];
  if (ts.isStringLiteral(name) && modules.has(name.text)) return name.text;
}

function memberBinding(binding, name) {
  if (!binding || ['__proto__', 'prototype', 'constructor'].includes(name)) return;
  if (cryptoBinding(binding) && !binding.method && name === 'webcrypto') return { library: 'webcrypto-root' };
  if ((cryptoBinding(binding) && !binding.method || binding.library === 'webcrypto-root') &&
      name === 'subtle') return { library: 'webcrypto' };
  if (binding.library === 'node-forge' && ['pki', 'pki.rsa'].includes(binding.method)) return { ...binding, method: binding.method + '.' + name };
  if (!binding.method && binding.library !== 'webcrypto-root') return { ...binding, method: name };
}

function normalizeBinding(binding) {
  if (cryptoBinding(binding) && binding.method === 'webcrypto') return { library: 'webcrypto-root' };
  if (cryptoBinding(binding) && binding.method === 'subtle') return { library: 'webcrypto' };
  return binding;
}

function constVariable(declaration) {
  return ts.isVariableDeclaration(declaration) && ts.isVariableDeclarationList(declaration.parent) &&
    !!(declaration.parent.flags & ts.NodeFlags.Const) &&
    ts.isVariableStatement(declaration.parent.parent) &&
    !declaration.parent.parent.modifiers?.length;
}

function safeReceiverReferences(context, symbol, state = { seen: new Set(), remaining: 64 }) {
  if (!symbol) return false;
  if (state.seen.has(symbol)) return true;
  if (state.seen.size >= 8) return false;
  const declarations = symbol.declarations;
  if (declarations?.length !== 1) return false;
  const declaration = declarations[0];
  const refs = recordReferences(context)?.get(symbol);
  if (!refs?.includes(declaration.name)) return false;
  state.seen.add(symbol);
  for (const ref of refs) {
    if (--state.remaining < 0) return false;
    if (ref === declaration.name) continue;
    if (ref.getStart() <= declaration.getStart()) return false;
    let use = ref;
    let depth = 0;
    while (memberAccess(use.parent)?.receiver === use) {
      if (++depth > 8) return false;
      use = use.parent;
    }
    const parent = use.parent;
    if (ts.isCallExpression(parent) && parent.expression === use && !parent.questionDotToken) continue;
    if (!constVariable(parent) || parent.initializer !== use) return false;
    if (ts.isIdentifier(parent.name)) {
      if (!safeReceiverReferences(context, context.checker.getSymbolAtLocation(parent.name), state)) return false;
    } else if (ts.isObjectBindingPattern(parent.name)) {
      for (const element of parent.name.elements) {
        const name = element.propertyName ?? element.name;
        if (element.initializer || element.dotDotDotToken || !ts.isIdentifier(element.name) ||
            (!ts.isIdentifier(name) && !ts.isStringLiteral(name)) ||
            !safeReceiverReferences(context, context.checker.getSymbolAtLocation(element.name), state)) return false;
      }
    } else return false;
  }
  return true;
}

function aliasBinding(context, identifier, depth) {
  const symbol = context.checker.getSymbolAtLocation(identifier);
  const declarations = symbol?.declarations;
  if (declarations?.length !== 1 || !safeReceiverReferences(context, symbol)) return;
  const declaration = declarations[0];
  let variable = declaration;
  let member;
  if (ts.isBindingElement(declaration) && ts.isObjectBindingPattern(declaration.parent) &&
      !declaration.initializer && !declaration.dotDotDotToken) {
    variable = declaration.parent.parent;
    const name = declaration.propertyName ?? declaration.name;
    if (!ts.isIdentifier(name) && !ts.isStringLiteral(name)) return;
    member = name.text;
  }
  if (!constVariable(variable) || variable.getStart() >= identifier.getStart()) return;
  const binding = directBinding(context, variable.initializer, depth + 1, true);
  return member === undefined ? binding : memberBinding(binding, member);
}

function directBinding(context, expression, depth = 0, checked = false) {
  const { checker } = context;
  if (!expression || depth >= 8) return;
  if (ts.isParenthesizedExpression(expression)) return directBinding(context, expression.expression, depth + 1, checked);
  const library = requireModule(checker, expression) ?? dynamicModule(expression);
  if (library) return { library };
  if (unbound(checker, expression, ['crypto'])) return { library: 'webcrypto-root' };
  if (ts.isIdentifier(expression)) {
    const binding = normalizeBinding(importBinding(checker, expression));
    if (binding) {
      if (checked && !safeReceiverReferences(context, checker.getSymbolAtLocation(expression))) return;
      return binding;
    }
    return aliasBinding(context, expression, depth);
  }
  const member = memberAccess(expression);
  if (!member) return;
  if (member.name === 'crypto' && unbound(checker, member.receiver, ['globalThis', 'window', 'self'])) {
    return { library: 'webcrypto-root' };
  }
  return memberBinding(directBinding(context, member.receiver, depth + 1, checked), member.name);
}

function singleUseBuilder(context, node) {
  if (!ts.isIdentifier(node) || !ts.isExternalModule(context.parsed)) return;
  const symbol = ts.isShorthandPropertyAssignment(node.parent) && node.parent.name === node
    ? context.checker.getShorthandAssignmentValueSymbol(node.parent)
    : context.checker.getSymbolAtLocation(node);
  const declarations = symbol?.declarations;
  if (declarations?.length !== 1) return;
  const declaration = declarations[0];
  if (!constVariable(declaration) || declaration.parent.declarations.length !== 1 ||
      !declaration.initializer || declaration.getStart() >= node.getStart()) return;
  const scope = declaration.parent.parent.parent;
  if (!ts.isSourceFile(scope) && !ts.isBlock(scope)) return;
  if (ts.findAncestor(node, item => ts.isFunctionLike(item) || ts.isBlock(item) || ts.isSourceFile(item)) !== scope) return;
  const statement = ts.findAncestor(node, ts.isStatement);
  if (!statement || statement.parent !== scope ||
      !(ts.isExpressionStatement(statement) || ts.isReturnStatement(statement) || ts.isVariableStatement(statement))) return;
  const references = recordReferences(context)?.get(symbol);
  if (references?.length !== 2 || !references.includes(declaration.name) || !references.includes(node)) return;
  return declaration.initializer;
}

function joseBuilderBinding(context, expression) {
  const terminal = memberAccess(expression);
  if (!['sign', 'encrypt'].includes(terminal?.name)) return;
  let receiver = terminal.receiver;
  let header;
  let headerSeen = false;
  let earlier = false;
  let claimSetter = false;
  let steps = 0;
  while (++steps <= 8) {
    if (erasedExpression(receiver)) {
      receiver = receiver.expression;
      continue;
    }
    if (ts.isIdentifier(receiver) && !earlier) {
      const initializer = singleUseBuilder(context, receiver);
      if (!initializer) return;
      earlier = true;
      receiver = initializer;
      continue;
    }
    if (!ts.isCallExpression(receiver)) break;
    if (receiver.questionDotToken || receiver.arguments.some(ts.isSpreadElement)) return;
    const member = memberAccess(receiver.expression);
    if (!member) return;
    if (member.name === 'setProtectedHeader') {
      if (headerSeen || receiver.arguments.length !== 1) return;
      headerSeen = true;
      header = receiver.arguments[0];
      const candidate = unwrapKeyExpression(header);
      const record = candidate && unwrapKeyExpression(ts.isIdentifier(candidate)
        ? singleUseBuilder(context, candidate) : candidate);
      if (plainOptions(record) && ts.isStringLiteral(property(record, 'alg') ?? record) &&
          (terminal.name === 'sign' || ts.isStringLiteral(property(record, 'enc') ?? record))) {
        header = record;
      }
      if (earlier) {
        const alg = plainOptions(header) && property(header, 'alg');
        const enc = terminal.name === 'encrypt' && plainOptions(header) && property(header, 'enc');
        if (!alg || !ts.isStringLiteral(alg) ||
            terminal.name === 'encrypt' && (!enc || !ts.isStringLiteral(enc))) header = undefined;
      }
    } else if (!['setIssuer', 'setSubject', 'setAudience', 'setIssuedAt',
      'setExpirationTime', 'setNotBefore', 'setJti'].includes(member.name)) return;
    else claimSetter = true;
    receiver = member.receiver;
  }
  if (!ts.isNewExpression(receiver) || receiver.arguments?.some(ts.isSpreadElement)) return;
  const constructor = directBinding(context, receiver.expression);
  const supported = terminal.name === 'sign'
    ? ['SignJWT', 'CompactSign', 'FlattenedSign'] : ['EncryptJWT', 'CompactEncrypt', 'FlattenedEncrypt'];
  if (constructor?.library !== 'jose' || !supported.includes(constructor.method) ||
      claimSetter && !['SignJWT', 'EncryptJWT'].includes(constructor.method)) return;
  return { library: 'jose', method: constructor.method + '.' + terminal.name, header };
}

function callee(context, expression) {
  const binding = directBinding(context, expression);
  if (binding?.method) return binding;
  return joseBuilderBinding(context, expression);
}

function exportedConstant(context, name) {
  const { parsed, checker } = context;
  const symbol = checker.getSymbolAtLocation(parsed);
  if (!symbol) return;
  const exported = checker.getExportsOfModule(symbol).find(item => item.name === name);
  const declarations = exported?.declarations;
  const declaration = declarations?.length === 1 ? declarations[0] : undefined;
  if (!declaration || !ts.isVariableDeclaration(declaration) ||
      !ts.isIdentifier(declaration.name) ||
      !ts.isVariableDeclarationList(declaration.parent) ||
      !(declaration.parent.flags & ts.NodeFlags.Const) ||
      !ts.isVariableStatement(declaration.parent.parent) ||
      declaration.parent.parent.parent !== parsed ||
      !declaration.parent.parent.modifiers?.some(modifier => modifier.kind === ts.SyntaxKind.ExportKeyword)) return;
  return declaration.initializer;
}

function relativeSourceTarget(file, specifier) {
  if (!specifier || !ts.isStringLiteral(specifier) ||
      !/^\.\.?\//.test(specifier.text) ||
      !/\.(?:js|jsx|mjs|cjs|ts|tsx|mts|cts)$/i.test(specifier.text) ||
      /[\\?#]/.test(specifier.text)) return;
  const target = posix.normalize(posix.join(posix.dirname(file), specifier.text));
  if (target === '..' || target.startsWith('../') || posix.isAbsolute(target)) return;
  return target;
}

function importedConstant(declaration, file, lookup, reexportKind = 'literal') {
  if (!lookup || !ts.isImportSpecifier(declaration) || declaration.isTypeOnly ||
      declaration.parent.parent.isTypeOnly) return;
  const statement = ts.findAncestor(declaration, ts.isImportDeclaration);
  const target = relativeSourceTarget(file, statement?.moduleSpecifier);
  if (!target) return;
  const name = (declaration.propertyName ?? declaration.name).text;
  if (lookup.exported) return lookup.exported(lookup.typescriptTarget?.(file, target) ?? target, name, new Set(), reexportKind);
  const context = lookup(target);
  if (!context) return;
  const initializer = exportedConstant(context, name);
  if (initializer) return { context, initializer, target };
}

function namedReexport(context, name) {
  const matches = [];
  for (const statement of context.parsed.statements) {
    if (!ts.isExportDeclaration(statement) || statement.isTypeOnly ||
        !statement.exportClause || !ts.isNamedExports(statement.exportClause)) continue;
    for (const item of statement.exportClause.elements) {
      if (item.isTypeOnly || item.name.text !== name) continue;
      const target = relativeSourceTarget(context.file, statement.moduleSpecifier);
      matches.push({ target: target && (context.lookup?.typescriptTarget?.(context.file, target) ?? target),
        name: (item.propertyName ?? item.name).text });
    }
  }
  return matches.length === 1 && matches[0].target ? matches[0] : undefined;
}

function arrowHelper(context, expression) {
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

function recordReferences(context) {
  if (context.recordReferences !== undefined) return context.recordReferences;
  const references = new Map();
  const pending = [context.parsed];
  let visited = 0;
  while (pending.length) {
    const node = pending.pop();
    if (++visited > 100000 || ts.isWithStatement(node) ||
        (ts.isIdentifier(node) && node.text === 'eval')) {
      context.recordReferences = null;
      return null;
    }
    if (ts.isIdentifier(node)) {
      let symbol;
      if (ts.isExportSpecifier(node.parent) && (node.parent.propertyName ?? node.parent.name) === node) {
        symbol = context.checker.getExportSpecifierLocalTargetSymbol(node.parent);
      } else {
        symbol = ts.isShorthandPropertyAssignment(node.parent) && node.parent.name === node
          ? context.checker.getShorthandAssignmentValueSymbol(node.parent)
          : context.checker.getSymbolAtLocation(node);
      }
      if (symbol) {
        if (!references.has(symbol)) references.set(symbol, []);
        references.get(symbol).push(node);
      }
    }
    ts.forEachChild(node, child => { pending.push(child); });
  }
  context.recordReferences = references;
  return references;
}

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

function localRecord(context, node, state, depth = 0) {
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

function orderedRecordValue(context, node, name, state) {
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

function literalEnumMember(context, object, name, state) {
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

function recordProperty(context, object, name, state, depth = 0) {
  if (name === '__proto__' || name === 'constructor' || name === 'prototype') return;
  const record = localRecord(context, object, state, depth);
  if (record) return constant(context, property(record, name), state, depth + 1);
  return literalEnumMember(context, object, name, state) ?? orderedRecordValue(context, object, name, state);
}

function joinedStrings(left, right) {
  if (left === right) return left;
  return { alternatives: [left, right] };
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

function familyOf(raw, binding, jweKind) {
  if (typeof raw !== 'string') return;
  if (binding?.library === 'jsonwebtoken' || binding?.library === 'jose') return joseFamily(raw, jweKind);
  if (binding?.webWrapping) {
    return new Map([['aes-kw', 'AES-KW'], ['aes-cbc', 'AES-CBC'], ['aes-gcm', 'AES-GCM'],
      ['aes-ctr', 'AES-CTR'], ['rsa-oaep', 'RSA']]).get(raw.toLowerCase());
  }
  const name = raw.toLowerCase();
  let family = algorithms.get(name) ?? nativeSignatureDigestAlias(name, binding);
  if (raw === 'secp256k1' && cryptoBinding(binding) &&
      (binding.method === 'createECDH' || binding.nativeCurve === true)) family = 'secp256k1';
  if (!family) {
    const aes = /^aes-(128|192|256)-(gcm|cbc|ecb|ctr|ccm|cfb|ofb)$/.exec(name);
    if (aes) family = 'AES-' + aes[2].toUpperCase();
    else if (/^des-ede(?:3)?(?:-(?:cbc|ecb|cfb|ofb))?$/.test(name)) family = '3DES';
    else if (/^des-(?:cbc|ecb|cfb|ofb)$/.test(name)) family = 'DES';
    else if (/^bf-(?:cbc|ecb|cfb|ofb)$/.test(name)) family = 'Blowfish';
  }
  if (cryptoBinding(binding)) {
    const method = binding.method;
    const digest = /^(?:MD5|SHA-\d+|SHA3-\d+)$/.test(family ?? '');
    if (['createHash', 'hash', 'createHmac', 'pbkdf2', 'pbkdf2Sync', 'hkdf', 'hkdfSync', 'createSign', 'createVerify', 'sign', 'verify'].includes(method)) {
      return digest ? family : undefined;
    }
    if (['createCipheriv', 'createDecipheriv', 'createCipher', 'createDecipher'].includes(method)) {
      return /^(?:AES-|DES$|3DES$|RC4$|Blowfish$|ChaCha20)/.test(family ?? '') ? family : undefined;
    }
    if (['generateKeyPair', 'generateKeyPairSync', 'createECDH'].includes(method)) {
      return /^(?:P-(?:256|384|521)|secp256k1|RSA|Ed25519|X25519|DSA|DH|ML-KEM|ML-DSA|SLH-DSA)$/.test(family ?? '') ? family : undefined;
    }
  }
  return family;
}

function algorithmEvidence(raw, binding, jweKind) {
  if (typeof raw === 'string') {
    const algorithm = familyOf(raw, binding, jweKind) ?? null;
    if (!algorithm) return { algorithm };
    const name = raw.toLowerCase();
    const aes = /^aes-(128|192|256)-(gcm|cbc|ecb|ctr|ccm|cfb|ofb)$/.exec(name);
    const pq = /^ml-(kem|dsa)-(512|768|1024|44|65|87)$/.exec(name);
    const parameters = {};
    if (binding?.library === 'jose' || binding?.library === 'jsonwebtoken') parameters.joseAlgorithm = raw;
    const jweSize = jweKind && /^A(128|192|256)(?:KW|GCM|GCMKW)$/.exec(raw);
    if (jweSize && ['AES-KW', 'AES-GCM'].includes(algorithm)) parameters.parameterSetIdentifier = jweSize[1];
    if (aes && algorithm === 'AES-' + aes[2].toUpperCase()) parameters.parameterSetIdentifier = aes[1];
    if (pq && algorithm === 'ML-' + pq[1].toUpperCase() &&
        (pq[1] === 'kem' ? ['512', '768', '1024'] : ['44', '65', '87']).includes(pq[2])) {
      parameters.parameterSetIdentifier = pq[2];
    }
    return { algorithm, ...(Object.keys(parameters).length ? { parameters } : {}) };
  }
  if (!raw?.alternatives) return { algorithm: null };
  const families = raw.alternatives.map(value =>
    familyOf(value, binding, jweKind));
  const possibleAlgorithms = [...new Set(families.filter(Boolean))].sort();
  return {
    algorithm: null,
    ...(possibleAlgorithms.length ? {
      possibleAlgorithms,
      possibleAlgorithmsIncomplete: families.some(value => value === undefined)
    } : {})
  };
}

function stringLiteralValue(node) {
  return node && (ts.isStringLiteral(node) || ts.isNoSubstitutionTemplateLiteral(node)) &&
    node.text.length <= 128 ? node.text : undefined;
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

function constant(context, node, state, depth = 0) {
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
        !/\b(?:Array|Object|Reflect|eval|globalThis|window|self)\b/.test(context.parsed.text)) {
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

function property(object, name) {
  if (!object || !ts.isObjectLiteralExpression(object)) return;
  if (object.properties.some(p => (!ts.isPropertyAssignment(p) && !ts.isShorthandPropertyAssignment(p)) || ts.isComputedPropertyName(p.name) || p.name.text === '__proto__')) return;
  const matches = object.properties.filter(p => p.name.text === name);
  if (matches.length !== 1) return;
  return ts.isShorthandPropertyAssignment(matches[0]) ? matches[0].name : matches[0].initializer;
}

function verificationAllowlist(context, argument, field = 'algorithms') {
  const options = unwrapKeyExpression(argument);
  const record = options && unwrapKeyExpression(ts.isIdentifier(options) ? singleUseBuilder(context, options) : options);
  if (!plainOptions(record)) return [undefined];
  const propertyValue = unwrapKeyExpression(property(record, field));
  const value = propertyValue && unwrapKeyExpression(ts.isIdentifier(propertyValue)
    ? singleUseBuilder(context, propertyValue) : propertyValue);
  return value && ts.isArrayLiteralExpression(value) && value.elements.length
    ? [...value.elements] : [undefined];
}

function argumentsFor(context, binding, args) {
  const operation = operationArguments(context, binding, args);
  if (operation && args.some(ts.isSpreadElement)) {
    if (binding.library === 'webcrypto' && ['wrapKey', 'unwrapKey'].includes(binding.method)) {
      return { ...operation, values: operation.values.map(value => ({ ...value, argument: undefined })) };
    }
    return { ...operation, values: operation.values.some(value => value?.jweKind)
      ? [...new Map(operation.values.map(value => [value.jweKind, { jweKind: value.jweKind, purpose: value.purpose }])).values()]
      : [undefined] };
  }
  if (!operation || binding.library !== 'jose') return operation;
  return { ...operation, values: operation.values.flatMap(value => {
    if (!value?.jweKind) return [value];
    const suite = stringLiteralValue(unwrapKeyExpression(value.argument));
    const components = jweSuiteComponents(suite, value.purpose);
    return components ? components.map(component => ({ ...value, jweComponent: component })) : [value];
  }) };
}

function operationArguments(context, binding, args) {
  const { library, method } = binding;
  if (library === 'webcrypto') {
    if (method === 'wrapKey' || method === 'unwrapKey') {
      const purpose = method === 'wrapKey' ? 'key-wrap' : 'key-unwrap';
      return { purpose, values: [
        { argument: args[3], field: 'name', allowString: true, purpose, webWrapping: true },
        ...(method === 'unwrapKey' ? [{ argument: args[4], field: 'name', allowString: true, purpose: 'key-import' }] : [])
      ] };
    }
    const positions = { digest: ['hash', 0], generateKey: ['key-generation', 0],
      sign: ['signature', 0], verify: ['verification', 0], encrypt: ['encryption', 0],
      decrypt: ['decryption', 0], deriveBits: ['key-derivation', 0], deriveKey: ['key-derivation', 0],
      importKey: ['key-import', 2] };
    if (!Object.hasOwn(positions, method)) return;
    const [purpose, index] = positions[method];
    const argument = args[index];
    return { purpose, values: [{ argument, field: 'name', allowString: true }] };
  }
  if (library === 'jsonwebtoken') {
    if (method === 'sign') return { purpose: 'signature', values: [{ jwtOptions: true, argument: args[2] }] };
    if (method === 'verify') {
      return { purpose: 'verification', algorithmRole: 'allowlist', values: verificationAllowlist(context, args[2]) };
    }
    return;
  }
  if (library === 'jose') {
    if (['EncryptJWT.encrypt', 'CompactEncrypt.encrypt', 'FlattenedEncrypt.encrypt'].includes(method)) {
      const header = plainOptions(binding.header) ? binding.header : undefined;
      return { purpose: 'encryption', values: [
        { jweKind: 'key', purpose: 'key-management', argument: property(header, 'alg') },
        { jweKind: 'content', purpose: 'encryption', argument: property(header, 'enc') }
      ] };
    }
    if (['jwtDecrypt', 'compactDecrypt', 'flattenedDecrypt', 'generalDecrypt'].includes(method)) {
      return { purpose: 'decryption', algorithmRole: 'allowlist', values: [
        ...verificationAllowlist(context, args[2], 'keyManagementAlgorithms').map(argument =>
          ({ jweKind: 'key', purpose: 'key-management', argument })),
        ...verificationAllowlist(context, args[2], 'contentEncryptionAlgorithms').map(argument =>
          ({ jweKind: 'content', purpose: 'decryption', argument }))
      ] };
    }
    if (['SignJWT.sign', 'CompactSign.sign', 'FlattenedSign.sign'].includes(method)) {
      return { purpose: 'signature', values: [{ argument: binding.header, field: 'alg' }] };
    }
    if (['jwtVerify', 'compactVerify', 'flattenedVerify', 'generalVerify'].includes(method)) {
      return { purpose: 'verification', algorithmRole: 'allowlist', values: verificationAllowlist(context, args[2]) };
    }
    if (method === 'importJWK') {
      return { purpose: 'key-import', values: [args[1] ?? { argument: args[0], field: 'alg' }] };
    }
    if (['importSPKI', 'importPKCS8', 'importX509', 'generateKeyPair', 'generateSecret'].includes(method)) {
      return { purpose: method.startsWith('import') ? 'key-import' : 'key-generation', values: [args[method.startsWith('import') ? 1 : 0]] };
    }
    return;
  }
  if (library === 'crypto-js') {
    const hashes = new Map([['MD5','MD5'], ['SHA1','SHA-1'], ['SHA224','SHA-224'], ['SHA256','SHA-256'], ['SHA384','SHA-384'], ['SHA512','SHA-512']]);
    if (hashes.has(method)) return { purpose: 'hash', values: [{ fixed: hashes.get(method) }] };
    const mac = /^Hmac(MD5|SHA1|SHA224|SHA256|SHA384|SHA512)$/.exec(method);
    if (mac) return { purpose: 'mac', values: [{ fixed: 'HMAC' }, { fixed: hashes.get(mac[1]) }] };
    if (method === 'PBKDF2') return { purpose: 'key-derivation', values: [{ fixed: 'PBKDF2' }] };
    return;
  }
  if (library === 'node-forge') {
    if (method === 'pki.rsa.generateKeyPair') return { purpose: 'key-generation', values: [{ fixed: 'RSA' }] };
    return;
  }
  if (!cryptoBinding(binding)) return;
  if (['createPrivateKey', 'createPublicKey', 'createSecretKey'].includes(method)) {
    return { purpose: 'key-import', values: [args.length === 1 && method !== 'createSecretKey'
      ? { nativeKeyImport: true, binding, argument: args[0] } : undefined] };
  }
  const positions = {
    createHash: ['hash', 0], hash: ['hash', 0], createHmac: ['mac', 0],
    createECDH: ['key-agreement', 0],
    generateKeyPair: ['key-generation', 0], generateKeyPairSync: ['key-generation', 0],
    createSign: ['signature-digest', 0], createVerify: ['verification-digest', 0],
    sign: ['signature', 0], verify: ['verification', 0],
    createCipheriv: ['encryption', 0], createDecipheriv: ['decryption', 0],
    createCipher: ['encryption', 0], createDecipher: ['decryption', 0],
    pbkdf2: ['key-derivation', 4], pbkdf2Sync: ['key-derivation', 4],
    hkdf: ['key-derivation', 0], hkdfSync: ['key-derivation', 0],
    scrypt: ['key-derivation', null], scryptSync: ['key-derivation', null],
    publicEncrypt: ['encryption', null], privateDecrypt: ['decryption', null],
    privateEncrypt: ['private-key-operation', null], publicDecrypt: ['public-key-operation', null],
    createDiffieHellman: ['key-agreement', null], createDiffieHellmanGroup: ['key-agreement', null],
    getDiffieHellman: ['key-agreement', null], diffieHellman: ['key-agreement', null],
    encapsulate: ['encapsulation', null], decapsulate: ['decapsulation', null]
  };
  if (!Object.hasOwn(positions, method)) return;
  const [purpose, index] = positions[method];
  let value = index === null ? undefined : args[index];
  if ((method === 'generateKeyPair' || method === 'generateKeyPairSync') &&
      value && ts.isStringLiteral(value) && value.text === 'ec') value = { argument: args[1], field: 'namedCurve', nativeCurve: true };
  const values = [value];
  if (['pbkdf2', 'pbkdf2Sync', 'hkdf', 'hkdfSync'].includes(method)) {
    values.unshift({ fixed: method.startsWith('pbkdf2') ? 'PBKDF2' : 'HKDF' });
  } else if (['scrypt', 'scryptSync'].includes(method)) {
    values[0] = { fixed: 'scrypt' };
  }
  return { purpose, values };
}

function plainOptions(record) {
  if (!record || !ts.isObjectLiteralExpression(record) || record.properties.length > 64) return false;
  const names = new Set();
  for (const item of record.properties) {
    if ((!ts.isPropertyAssignment(item) && !ts.isShorthandPropertyAssignment(item)) ||
        (!ts.isIdentifier(item.name) && !ts.isStringLiteral(item.name)) ||
        ['__proto__', 'constructor', 'prototype'].includes(item.name.text) ||
        names.has(item.name.text)) return false;
    names.add(item.name.text);
  }
  return true;
}

function destructuredKeyGeneration(context, key, role) {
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

function erasedExpression(node) {
  return ts.isParenthesizedExpression(node) || ts.isAsExpression(node) ||
    ts.isTypeAssertionExpression(node) || ts.isNonNullExpression(node) ||
    ts.isSatisfiesExpression(node);
}

function unwrapKeyExpression(key) {
  if (!key) return;
  let wrappers = 0;
  while (erasedExpression(key)) {
    if (++wrappers > 8) return;
    key = key.expression;
  }
  return key;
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
      generation.arguments.length !== 1) return;
  const binding = directBinding(context, generation.expression);
  if (!cryptoBinding(binding) || binding.method !== 'generateKeyPairSync') return;
  let type = generation.arguments[0];
  if (factoryArgument) {
    const reference = unwrapKeyExpression(type);
    if (!reference || !ts.isIdentifier(reference) || reference !== factoryArgument.reference ||
        context.checker.getSymbolAtLocation(reference) !== factoryArgument.symbol) return;
    type = factoryArgument.literal;
  }
  if (ts.isStringLiteral(type) && ['ed25519', 'ml-kem-512', 'ml-kem-768', 'ml-kem-1024', 'ml-dsa-44', 'ml-dsa-65', 'ml-dsa-87'].includes(type.text)) return type.text;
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

function generatedKeyEvidence(context, binding, call) {
  const sources = new Set();
  const evidenceFor = type => ({ ...algorithmEvidence(type), ...(sources.size ? { valueSources: [...sources].sort() } : {}) });
  if (!cryptoBinding(binding) || call.questionDotToken || call.arguments.some(ts.isSpreadElement)) return;
  const args = call.arguments;
  if (binding.method === 'createPublicKey' && args.length === 1) {
    const type = generatedKeyType(context, args[0], 'privateKey', false, 0, false);
    if (type) return evidenceFor(type);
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

function webCryptoEcOptions(context, argument) {
  const options = localRecord(context, unwrapKeyExpression(argument), evidenceState());
  if (!plainOptions(options)) return;
  const name = stringLiteralValue(unwrapKeyExpression(property(options, 'name')))?.toUpperCase();
  const curve = stringLiteralValue(unwrapKeyExpression(property(options, 'namedCurve')));
  if (['ECDSA', 'ECDH'].includes(name) && ['P-256', 'P-384', 'P-521'].includes(curve)) {
    return { name, curve, literal: unwrapKeyExpression(property(options, 'namedCurve')) };
  }
}

function webCryptoEcKey(context, key, role, name) {
  key = unwrapKeyExpression(key);
  if (!key) return;
  const member = memberAccess(key);
  const pair = member?.name === role && ts.isIdentifier(member.receiver)
    ? singleUseBuilder(context, member.receiver) : undefined;
  const generation = destructuredKeyGeneration(context, key, role) ?? pair;
  let initializer = generation ?? (ts.isIdentifier(key) ? singleUseBuilder(context, key) : undefined);
  initializer = unwrapKeyExpression(initializer);
  if (!initializer || !ts.isAwaitExpression(initializer)) return;
  const call = unwrapKeyExpression(initializer.expression);
  if (!call || !ts.isCallExpression(call) || call.questionDotToken || call.arguments.some(ts.isSpreadElement)) return;
  const binding = callee(context, call.expression);
  if (binding?.library !== 'webcrypto') return;
  if (generation) {
    if (binding.method !== 'generateKey' || call.arguments.length !== 3) return;
  } else {
    if (binding.method !== 'importKey' || call.arguments.length !== 5 ||
        stringLiteralValue(call.arguments[0]) !== (role === 'privateKey' ? 'pkcs8' : 'spki')) return;
  }
  const result = webCryptoEcOptions(context, call.arguments[generation ? 0 : 2]);
  if (result?.name === name) return result.curve;
}

function webCryptoEcEvidence(context, binding, call, value, raw) {
  if (binding.library !== 'webcrypto' || value?.webWrapping ||
      call.questionDotToken || call.arguments.some(ts.isSpreadElement) ||
      typeof raw !== 'string' || !['ECDSA', 'ECDH'].includes(raw.toUpperCase())) return;
  const name = raw.toUpperCase();
  const method = binding.method;
  if (['generateKey', 'importKey', 'unwrapKey'].includes(method)) {
    if (call.arguments.length !== ({ generateKey: 3, importKey: 5, unwrapKey: 7 })[method]) return;
    const result = webCryptoEcOptions(context, value.argument);
    if (result?.name === name) return { algorithm: result.curve, literal: result.literal };
    return;
  }
  const args = call.arguments;
  if (name === 'ECDSA' && ['sign', 'verify'].includes(method) &&
      args.length === (method === 'sign' ? 3 : 4)) {
    const options = localRecord(context, unwrapKeyExpression(value.argument), evidenceState());
    if (!plainOptions(options)) return;
    const hash = unwrapKeyExpression(property(options, 'hash'));
    const literal = plainOptions(hash) ? unwrapKeyExpression(property(hash, 'name')) : hash;
    const configuredHash = stringLiteralValue(literal)?.toUpperCase();
    if (!['SHA-1', 'SHA-256', 'SHA-384', 'SHA-512'].includes(configuredHash)) return;
    const curve = webCryptoEcKey(context, args[1], method === 'sign' ? 'privateKey' : 'publicKey', name);
    if (curve) return { algorithm: curve, parameters: { configuredHash } };
  }
  if (name === 'ECDH' && ['deriveBits', 'deriveKey'].includes(method) &&
      args.length === (method === 'deriveBits' ? 3 : 5)) {
    const options = unwrapKeyExpression(value.argument);
    if (!plainOptions(options)) return;
    const privateCurve = webCryptoEcKey(context, args[1], 'privateKey', name);
    const publicCurve = webCryptoEcKey(context, property(options, 'public'), 'publicKey', name);
    if (privateCurve && privateCurve === publicCurve) return { algorithm: privateCurve, purpose: 'key-agreement' };
  }
}

function webCryptoHashParameters(binding, value, raw) {
  if (binding.library !== 'webcrypto' || value?.webWrapping || typeof raw !== 'string') return;
  const keyHash = ['generateKey', 'importKey', 'unwrapKey'].includes(binding.method) &&
    /^(?:RSA-OAEP|RSA-PSS|RSASSA-PKCS1-v1_5|HMAC)$/i.test(raw);
  const derivationHash = ['deriveBits', 'deriveKey'].includes(binding.method) && /^(?:HKDF|PBKDF2)$/i.test(raw);
  if (!keyHash && !derivationHash) return;
  const options = unwrapKeyExpression(value.argument);
  if (!plainOptions(options)) return;
  const name = stringLiteralValue(unwrapKeyExpression(property(options, 'name')));
  if (name !== raw) return;
  const hash = unwrapKeyExpression(property(options, 'hash'));
  const literal = plainOptions(hash) ? unwrapKeyExpression(property(hash, 'name')) : hash;
  const configuredHash = stringLiteralValue(literal)?.toUpperCase();
  if (!/^(?:SHA-1|SHA-256|SHA-384|SHA-512)$/.test(configuredHash ?? '')) return;
  const rsaScheme = ['RSA-PSS', 'RSA-OAEP', 'RSASSA-PKCS1-v1_5'].find(
    scheme => scheme.toUpperCase() === raw.toUpperCase());
  return { configuredHash, ...(keyHash && rsaScheme ? { rsaScheme } : {}) };
}

function rsaGenerationParameters(binding, args, algorithm) {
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

function jwtSigningAlgorithm(context, options, state) {
  if (!options) return 'HS256';
  const record = localRecord(context, options, state);
  if (!plainOptions(record)) return;
  const header = property(record, 'header');
  if (header) {
    if (!plainOptions(header)) return;
    const override = property(header, 'alg');
    if (override) return constant(context, override, state);
  }
  const algorithm = property(record, 'algorithm');
  return algorithm ? constant(context, algorithm, state) : 'HS256';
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

function nativeKeyImportType(context, binding, options) {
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
    const kty = stringLiteralValue(property(jwk, 'kty'));
    const curve = stringLiteralValue(property(jwk, 'crv'));
    const has = name => property(jwk, name) !== undefined;
    if (binding.method === 'createPrivateKey' && !has('d')) return;
    if (kty === 'OKP' && has('x') && ['Ed25519', 'X25519'].includes(curve)) return curve;
    if (kty === 'EC' && has('x') && has('y') && ['P-256', 'P-384', 'P-521'].includes(curve)) return curve;
    if (kty === 'RSA' && has('n') && has('e') && !has('crv')) return 'rsa';
    return;
  }
  const type = stringLiteralValue(property(options, 'asymmetricKeyType'));
  const pq = ['ml-dsa-44', 'ml-dsa-65', 'ml-dsa-87', 'ml-kem-512', 'ml-kem-768', 'ml-kem-1024'].includes(type);
  const classical = ['ed25519', 'x25519'].includes(type);
  if (binding.method === 'createPublicKey' && format === 'raw-public' && (pq || classical)) return type;
  if (binding.method === 'createPrivateKey' && (format === 'raw-seed' && pq || format === 'raw-private' && classical)) return type;
}

function operationValue(context, value, state) {
  if (value?.jweKind) return constant(context, value.argument, state);
  if (value?.nativeKeyImport) return nativeKeyImportType(context, value.binding, value.argument);
  if (value?.jwtOptions) return jwtSigningAlgorithm(context, value.argument, state);
  if (value && Object.hasOwn(value, 'fixed')) return value.fixed;
  if (value && Object.hasOwn(value, 'field')) {
    const raw = value.allowString ? constant(context, value.argument, state) : undefined;
    if (raw !== undefined) return raw;
    const inline = value.allowString ? unwrapKeyExpression(value.argument) : undefined;
    return recordProperty(context, plainOptions(inline) ? inline : value.argument, value.field, state);
  }
  return constant(context, value, state);
}

function argumentValue(context, argument, state, depth = 0) {
  const previous = state.sources;
  state.sources = new Set();
  try {
    return { value: constant(context, argument, state, depth), sources: [...state.sources] };
  } finally {
    state.sources = previous;
  }
}

function evidenceState() {
  return { remaining: 128, sources: new Set(), bindings: new Map(), activeHelpers: new Set() };
}

function sourcePosition(context, node) {
  const position = context.parsed.getLineAndCharacterOfPosition(node.getStart(context.parsed));
  return { file: context.file, line: position.line + 1, column: position.character + 1 };
}

function wrapperOperation(context, node, state, trace = [], depth = 0, maxValues = 2001) {
  if (depth >= 8 || --state.remaining < 0 || node.questionDotToken ||
      node.arguments.some(ts.isSpreadElement)) return;
  const helper = arrowHelper(context, node.expression);
  if (!helper || node.arguments.length !== helper.parameters.length ||
      state.activeHelpers.has(helper.initializer)) return;
  let body = helper.body;
  while (ts.isParenthesizedExpression(body)) {
    if (--state.remaining < 0) return;
    body = body.expression;
  }
  if (!ts.isCallExpression(body) || body.questionDotToken || body.arguments.some(ts.isSpreadElement)) return;
  const bindings = new Map();
  for (const [index, parameter] of helper.parameters.entries()) {
    const symbol = helper.context.checker.getSymbolAtLocation(parameter.name);
    if (!symbol || bindings.has(symbol)) return;
    bindings.set(symbol, argumentValue(context, node.arguments[index], state));
  }
  const previous = state.bindings;
  state.activeHelpers.add(helper.initializer);
  state.bindings = bindings;
  const nextTrace = [...trace, sourcePosition(helper.context, body)];
  try {
    const binding = callee(helper.context, body.expression);
    const operation = binding && argumentsFor(helper.context, binding, body.arguments);
    if (!operation) return wrapperOperation(helper.context, body, state, nextTrace, depth + 1, maxValues);
    return {
      binding, purpose: operation.purpose, algorithmRole: operation.algorithmRole, trace: nextTrace,
      values: (operation.values.length ? operation.values : [undefined]).slice(0, maxValues).map(value => {
        const previousSources = state.sources;
        state.sources = new Set();
        let raw, sources;
        try {
          raw = operationValue(helper.context, value, state);
          sources = [...state.sources];
        } finally {
          state.sources = previousSources;
        }
        const evidence = value?.jweComponent ?? algorithmEvidence(raw, value?.fixed ? undefined : value?.webWrapping ? { ...binding, webWrapping: true } : value?.nativeCurve ? { ...binding, nativeCurve: true } : binding, value?.jweKind);
        if (value?.purpose) evidence.purpose = value.purpose;
        return {
          ...evidence,
          ...((typeof raw === 'string' || evidence.possibleAlgorithms?.length) && sources.length
            ? { valueSources: sources.sort() } : {})
        };
      })
    };
  } finally {
    state.bindings = previous;
    state.activeHelpers.delete(helper.initializer);
  }
}

function createContext(file, source, lookup) {
  const extension = file.split('.').pop().toLowerCase();
  const filename = 'input.' + (['vue', 'svelte', 'astro', 'html', 'htm'].includes(extension) ? 'ts' : extension);
  const parsed = ts.createSourceFile(filename, source, ts.ScriptTarget.Latest, true);
  if (parsed.parseDiagnostics.length) return null;

  const options = { allowJs: true, noLib: true, noResolve: true, types: [], target: ts.ScriptTarget.Latest };
  const host = {
    getSourceFile: name => name === filename ? parsed : undefined,
    getDefaultLibFileName: () => '',
    writeFile() {},
    getCurrentDirectory: () => '',
    getDirectories: () => [],
    fileExists: name => name === filename,
    readFile: name => name === filename ? source : undefined,
    getCanonicalFileName: name => name,
    useCaseSensitiveFileNames: () => true,
    getNewLine: () => '\n'
  };
  const program = ts.createProgram([filename], options, host);
  return { file, parsed, checker: program.getTypeChecker(), lookup };
}

export function createSourceResolver(sources, expired = () => false, directories) {
  const cache = new Map();
  const literals = new Map();
  const publicSpkiMemo = new Map();
  const stats = { contextsBuilt: 0, contextHits: 0, literalHits: 0, literalEntries: 0, peakCachedContexts: 0,
    publicSpkiAttempts: 0, publicSpkiContextLimitHits: 0, publicSpkiScanLimitHits: 0,
    publicSpkiParserCalls: 0, publicSpkiMemoHits: 0, publicSpkiMemoEntries: 0 };
  let cachedBytes = 0;

  function lookup(file) {
    if (!sources.has(file) || expired()) return;
    if (cache.has(file)) {
      const entry = cache.get(file);
      cache.delete(file);
      cache.set(file, entry);
      stats.contextHits++;
      return entry.context;
    }
    const source = sources.get(file);
    const bytes = Buffer.byteLength(source, 'utf8');
    stats.contextsBuilt++;
    const context = createContext(file, source, lookup);
    while (cache.size >= 16 || cachedBytes + bytes > 4 * 1024 * 1024) {
      const oldest = cache.keys().next().value;
      if (oldest === undefined) break;
      cachedBytes -= cache.get(oldest).bytes;
      cache.delete(oldest);
    }
    if (bytes <= 4 * 1024 * 1024) {
      cache.set(file, { context, bytes });
      cachedBytes += bytes;
      stats.peakCachedContexts = Math.max(stats.peakCachedContexts, cache.size);
    }
    return context;
  }

  lookup.commonjsTarget = (file, specifier) => expired() ? undefined : commonjsTarget(file, specifier, sources, directories);
  lookup.typescriptTarget = (file, target) => {
    if (!/\.(?:ts|tsx|mts|cts)$/i.test(file) || sources.has(target)) return target;
    const extensions = /\.js$/i.test(target) ? ['.ts', '.tsx'] :
      /\.mjs$/i.test(target) ? ['.mts'] : /\.cjs$/i.test(target) ? ['.cts'] : [];
    const candidates = extensions.map(extension => target.replace(/\.[^.]+$/, extension))
      .filter(candidate => sources.has(candidate));
    return candidates.length === 1 ? candidates[0] : target;
  };
  lookup.exported = (target, name, trail = new Set(), reexportKind = 'literal') => {
    const id = JSON.stringify([target, name]);
    if (expired() || trail.size >= 8 || trail.has(id)) return;
    trail.add(id);
    const memo = literals.get(target);
    if (memo?.has(name)) {
      stats.literalHits++;
      return { literal: memo.get(name), target };
    }
    const context = lookup(target);
    if (!context) return;
    const initializer = exportedConstant(context, name);
    if (!initializer) {
      const forwarded = namedReexport(context, name);
      if (!forwarded) return;
      if (reexportKind === 'key' && !recordReferences(context)) return;
      const resolved = lookup.exported(forwarded.target, forwarded.name, trail, reexportKind);
      if (!resolved) return;
      if (!Object.hasOwn(resolved, 'literal')) {
        const initializer = unwrapKeyExpression(resolved.initializer);
        const member = initializer && memberAccess(initializer);
        const supported = reexportKind === 'factory' && initializer && ts.isArrowFunction(initializer) ||
          reexportKind === 'key' && member && ['privateKey', 'publicKey'].includes(member.name) &&
            ts.isCallExpression(member.receiver);
        if (!supported) return;
      }
      return { ...resolved, sources: [target, ...(resolved.sources ?? [])] };
    }
    const literal = stringLiteralValue(initializer);
    if (literal !== undefined && name.length <= 128) {
      if (stats.literalEntries < 20000) {
        const entries = memo ?? new Map();
        if (!memo) literals.set(target, entries);
        entries.set(name, literal);
        stats.literalEntries++;
      }
      return { literal, target };
    }
    return { context, initializer, target };
  };
  lookup.notePublicSpkiLimit = () => { stats.publicSpkiContextLimitHits++; };
  lookup.reservePublicSpkiAttempt = () => {
    if (stats.publicSpkiAttempts >= 4096) {
      stats.publicSpkiScanLimitHits++;
      return false;
    }
    stats.publicSpkiAttempts++;
    return true;
  };
  lookup.memoPublicSpki = (literal, encoding) => {
    const digest = createHash('sha256').update(encoding).update('\0').update(literal, 'utf16le').digest('hex');
    if (publicSpkiMemo.has(digest)) {
      stats.publicSpkiMemoHits++;
      return publicSpkiMemo.get(digest);
    }
    stats.publicSpkiParserCalls++;
    const type = publicSpkiType(literal, encoding);
    if (publicSpkiMemo.size >= 256) publicSpkiMemo.delete(publicSpkiMemo.keys().next().value);
    publicSpkiMemo.set(digest, type);
    stats.publicSpkiMemoEntries = publicSpkiMemo.size;
    return type;
  };
  lookup.expired = expired;
  lookup.statistics = () => ({ ...stats });
  return lookup;
}

function literalUnreachableBranch(node) {
  if (!ts.isIfStatement(node)) return;
  let condition = node.expression;
  for (let depth = 0; ts.isParenthesizedExpression(condition); depth++) {
    if (depth >= 8) return;
    condition = condition.expression;
  }
  const branch = condition.kind === ts.SyntaxKind.FalseKeyword ? node.thenStatement :
    condition.kind === ts.SyntaxKind.TrueKeyword ? node.elseStatement : undefined;
  if (!branch) return;
  if (ts.isExpressionStatement(branch)) return branch;
  if (ts.isBlock(branch) && branch.statements.length <= 128 &&
      branch.statements.every(ts.isExpressionStatement)) return branch;
}

function closedWrapperCall(context, node, wrapped) {
  if (wrapped.trace.length !== 1 || wrapped.values.length !== 1 ||
      typeof wrapped.values[0].algorithm !== 'string' ||
      !ts.isExpressionStatement(node.parent) || node.parent.parent !== context.parsed ||
      !ts.isIdentifier(node.expression) || !ts.isExternalModule(context.parsed)) return;
  const helper = arrowHelper(context, node.expression);
  if (!helper || helper.source || helper.context !== context) return;
  const symbol = context.checker.getSymbolAtLocation(node.expression);
  const declaration = symbol?.declarations?.length === 1 ? symbol.declarations[0] : undefined;
  if (!declaration || !(ts.isFunctionDeclaration(declaration) && !declaration.modifiers?.length ||
      constVariable(declaration) && declaration.initializer === helper.initializer)) return;
  const refs = recordReferences(context)?.get(symbol);
  if (refs?.length !== 2 || !refs.includes(declaration.name) || !refs.includes(node.expression)) return;
  return { body: wrapped.trace[0], caller: sourcePosition(context, node) };
}

function annotateClosedWrapperBodies(operations, candidates) {
  const positionKey = item => JSON.stringify([item.file, item.line, item.column]);
  const byPosition = new Map();
  for (const operation of operations) {
    const key = positionKey(operation);
    const records = byPosition.get(key) ?? [];
    records.push(operation);
    byPosition.set(key, records);
  }
  for (const candidate of candidates) {
    const bodies = byPosition.get(positionKey(candidate.body));
    const callers = byPosition.get(positionKey(candidate.caller));
    if (bodies?.length !== 1 || callers?.length !== 1) continue;
    const [body] = bodies, [caller] = callers;
    if (body.algorithm !== null || body.possibleAlgorithms?.length || body.wrapperTrace ||
        typeof caller.algorithm !== 'string' || caller.wrapperTrace?.length !== 1 ||
        body.library !== caller.library || body.method !== caller.method ||
        body.purpose !== caller.purpose || body.algorithmRole !== caller.algorithmRole) continue;
    body.closedWrapperCaller = candidate.caller;
  }
}

const literalAttributionMethods = new Set(['createHash', 'hash', 'createHmac', 'createCipheriv', 'createDecipheriv']);

function webCryptoLiteralArgument(value) {
  const argument = unwrapKeyExpression(value?.argument);
  if (!argument) return;
  if (ts.isStringLiteral(argument) || ts.isNoSubstitutionTemplateLiteral(argument)) return argument;
  if (plainOptions(argument)) return unwrapKeyExpression(property(argument, 'name'));
}

function directLiteralAttribution(context, binding, value, raw, algorithm, callLine) {
  if (cryptoBinding(binding) && literalAttributionMethods.has(binding.method)) {
    return literalAlgorithmLocation(context, value, raw, algorithm, callLine);
  }
  if (binding.library !== 'webcrypto' || typeof raw !== 'string') return {};
  const name = raw.toUpperCase();
  const aes = /^(?:AES-CBC|AES-CTR|AES-GCM)$/.test(name);
  const rsaSignature = /^(?:RSA-PSS|RSASSA-PKCS1-V1_5)$/.test(name);
  const rsaEncryption = name === 'RSA-OAEP';
  const supported = binding.method === 'digest'
    ? /^(?:SHA-1|SHA-256|SHA-384|SHA-512)$/.test(name)
    : ['deriveBits', 'deriveKey'].includes(binding.method) ? /^(?:HKDF|PBKDF2)$/.test(name)
      : ['encrypt', 'decrypt'].includes(binding.method) ? aes || rsaEncryption
        : ['sign', 'verify'].includes(binding.method) ? rsaSignature
        : ['generateKey', 'importKey', 'wrapKey', 'unwrapKey'].includes(binding.method) &&
          (aes || name === 'AES-KW' || rsaEncryption ||
            (!value?.webWrapping && (name === 'HMAC' || rsaSignature)));
  if (!supported) return {};
  return literalAlgorithmLocation(context, webCryptoLiteralArgument(value), raw, algorithm, callLine);
}

function literalAlgorithmLocation(context, value, raw, algorithm, callLine) {
  if (typeof raw !== 'string' || !value ||
      (!ts.isStringLiteral(value) && !ts.isNoSubstitutionTemplateLiteral(value))) return { algorithmColumn: null };
  const start = value.getStart(context.parsed) + 1;
  if (value.end - start + 1 > 1024) return { algorithmColumn: null };
  const position = context.parsed.getLineAndCharacterOfPosition(start);
  if (position.line < callLine) return { algorithmColumn: null };
  const source = context.parsed.text.slice(start, value.end - 1);
  if (/[\r\n\u2028\u2029]/.test(source)) return { algorithmColumn: null };
  const rule = rules.find(item => item.algorithm === algorithm);
  if (!rule) return { algorithmColumn: null };
  const exact = new RegExp('^(?:' + rule.pattern.source + ')$', rule.pattern.flags);
  const rsaPrefix = algorithm === 'RSA' && /^(?:RSA-PSS|RSA-OAEP)$/i.test(raw) &&
    source === raw && rule.pattern.exec(source)?.index === 0;
  if (!exact.test(raw) && !rsaPrefix) return { algorithmColumn: null };
  if (!(source === raw || (/\\(?:u|x)/.test(source) && !rule.pattern.test(source)))) {
    return { algorithmColumn: null };
  }
  return position.line === callLine
    ? { algorithmColumn: position.character + 1 }
    : { algorithmColumn: null, algorithmLocation: { line: position.line + 1, column: position.character + 1 } };
}

export function analyzeSource(file, source, lookup, maxOperations = 2000) {
  const context = lookup ? lookup(file) : createContext(file, source);
  if (lookup?.expired?.()) return { operations: [], status: 'time-limit' };
  if (!context) return { operations: [], status: 'parse-error' };
  const { parsed, checker } = context;
  const operations = [];
  const closedCandidates = [];
  const pending = [parsed];
  let visited = 0;
  while (pending.length) {
    const node = pending.pop();
    if (++visited > 100000) return { operations, status: 'node-limit' };
    if ((visited & 255) === 0 && lookup?.expired?.()) return { operations, status: 'time-limit' };
    if (ts.isCallExpression(node)) {
      const binding = callee(context, node.expression);
      const operation = binding && argumentsFor(context, binding, node.arguments);
      if (operation) {
        const pos = parsed.getLineAndCharacterOfPosition(node.getStart(parsed));
        for (const value of operation.values.length ? operation.values : [undefined]) {
          if (operations.length >= maxOperations) return { operations, status: 'operation-limit' };
          if (lookup?.expired?.()) return { operations, status: 'time-limit' };
          const state = evidenceState();
          const raw = operationValue(context, value, state);
          const evidence = value?.jweComponent ?? algorithmEvidence(raw, value?.fixed ? undefined : value?.webWrapping ? { ...binding, webWrapping: true } : value?.nativeCurve ? { ...binding, nativeCurve: true } : binding, value?.jweKind);
          if (value?.purpose) evidence.purpose = value.purpose;
          if (evidence.algorithm === null && !evidence.possibleAlgorithms?.length) {
            const keyEvidence = nativeRsaPadding(context, binding, node, plainOptions, property, memberAccess, importBinding) ??
              generatedKeyEvidence(context, binding, node);
            if (keyEvidence) Object.assign(evidence, keyEvidence);
          }
          const ec = webCryptoEcEvidence(context, binding, node, value, raw);
          if (ec) {
            evidence.algorithm = ec.algorithm;
            if (ec.parameters) evidence.parameters = ec.parameters;
            if (ec.purpose) evidence.purpose = ec.purpose;
          }
          const parameters = rsaGenerationParameters(binding, node.arguments, evidence.algorithm) ??
            nativeDsaParameters(binding, node.arguments, evidence.algorithm, plainOptions, property);
          const hashParameters = webCryptoHashParameters(binding, value, raw);
          if (parameters || hashParameters) evidence.parameters = { ...evidence.parameters, ...parameters, ...hashParameters };
          operations.push({
            file, line: pos.line + 1, column: pos.character + 1,
            library: binding.library, method: binding.method, purpose: operation.purpose,
            ...(operation.algorithmRole ? { algorithmRole: operation.algorithmRole } : {}),
            ...evidence,
            confidence: 'static-call',
            ...(evidence.algorithm !== null
              ? ec?.literal
                ? literalAlgorithmLocation(context, ec.literal, ec.algorithm, ec.algorithm, pos.line)
                : directLiteralAttribution(context, binding, value, raw, evidence.algorithm, pos.line) : {}),
            ...((typeof raw === 'string' || evidence.possibleAlgorithms?.length) && state.sources.size
              ? { valueSources: [...state.sources].sort() } : {})
          });
        }
      } else if (!binding) {
        const wrapped = wrapperOperation(context, node, evidenceState(), [], 0, maxOperations - operations.length + 1);
        if (wrapped) {
          const candidate = closedWrapperCall(context, node, wrapped);
          if (candidate) closedCandidates.push(candidate);
          for (const value of wrapped.values) {
            if (operations.length >= maxOperations) return { operations, status: 'operation-limit' };
            operations.push({
              ...sourcePosition(context, node),
              library: wrapped.binding.library, method: wrapped.binding.method,
              purpose: wrapped.purpose, ...value,
              ...(wrapped.algorithmRole ? { algorithmRole: wrapped.algorithmRole } : {}),
              confidence: 'static-call', wrapperTrace: wrapped.trace
            });
          }
        }
      }
    }
    const children = [];
    const unreachable = literalUnreachableBranch(node);
    ts.forEachChild(node, child => { if (child !== unreachable) children.push(child); });
    pending.push(...children.reverse());
  }
  if (lookup?.expired?.()) return { operations, status: 'time-limit' };
  if (closedCandidates.length) annotateClosedWrapperBodies(operations, closedCandidates);
  return { operations, status: lookup?.expired?.() ? 'time-limit' : 'parsed' };
}
