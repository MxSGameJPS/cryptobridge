import ts from 'typescript';
import { recordReferences } from './source-resolver.js';
import { requireModule, importBinding, memberAccess, unbound, cryptoBinding, dynamicModule, memberBinding, normalizeBinding } from './module-binding.js';
import { closedWebCryptoParameterBinding } from './webcrypto-receiver.js';
import { closedWebCryptoFlowBinding } from './webcrypto-flow.js';
import { property, plainOptions, erasedExpression, unwrapKeyExpression } from './ast-values.js';

export function constVariable(declaration) {
  return ts.isVariableDeclaration(declaration) && ts.isVariableDeclarationList(declaration.parent) &&
    !!(declaration.parent.flags & ts.NodeFlags.Const) &&
    ts.isVariableStatement(declaration.parent.parent) &&
    !declaration.parent.parent.modifiers?.length;
}

export function safeReceiverReferences(context, symbol, state = { seen: new Set(), remaining: 64 }, allowConstructors = false) {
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
      if (['bind', 'call', 'apply'].includes(memberAccess(use.parent).name)) return false;
      use = use.parent;
    }
    const parent = use.parent;
    if (ts.isCallExpression(parent) && parent.expression === use && !parent.questionDotToken) continue;
    if (allowConstructors && ts.isNewExpression(parent) && parent.expression === use &&
        (allowConstructors === true || allowConstructors(parent))) continue;
    const binding = normalizeBinding(importBinding(context.checker, ref));
    if (use === ref && cryptoBinding(binding) && binding.method === 'KeyObject' &&
        ts.isBinaryExpression(parent) && parent.operatorToken.kind === ts.SyntaxKind.InstanceOfKeyword &&
        parent.right === ref) continue;
    if (!state.noPromisify && (state.promisifyArgument
      ? promisifyWrapper(context, use) : promisifiedArgument(context, use))) continue;
    if (!constVariable(parent) || parent.initializer !== use) return false;
    if (ts.isIdentifier(parent.name)) {
      if (!safeReceiverReferences(context, context.checker.getSymbolAtLocation(parent.name), state, allowConstructors)) return false;
    } else if (ts.isObjectBindingPattern(parent.name)) {
      for (const element of parent.name.elements) {
        const name = element.propertyName ?? element.name;
        if (element.initializer || element.dotDotDotToken || !ts.isIdentifier(element.name) ||
            (!ts.isIdentifier(name) && !ts.isStringLiteral(name)) ||
            !safeReceiverReferences(context, context.checker.getSymbolAtLocation(element.name), state, allowConstructors)) return false;
      }
    } else return false;
  }
  return true;
}

function aliasBinding(context, identifier, depth, allowConstructors, promisifyArgument) {
  const symbol = context.checker.getSymbolAtLocation(identifier);
  const declarations = symbol?.declarations;
  if (declarations?.length !== 1 || !safeReceiverReferences(context, symbol, referenceState(promisifyArgument), allowConstructors)) return;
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
  const initializer = variable.initializer;
  if (member === undefined && initializer && ts.isPropertyAccessExpression(initializer) &&
      initializer.questionDotToken && initializer.name.text === 'subtle') {
    const receiver = directBinding(context, initializer.expression, depth + 1, true, allowConstructors, promisifyArgument);
    if (receiver?.library === 'webcrypto-root' && !receiver.method) return { library: 'webcrypto' };
  }
  const binding = directBinding(context, initializer, depth + 1, true, allowConstructors, promisifyArgument);
  return member === undefined ? binding : memberBinding(binding, member);
}

export function directBinding(context, expression, depth = 0, checked = false, allowConstructors = false, promisifyArgument) {
  const { checker } = context;
  if (!expression || depth >= 8) return;
  if (ts.isParenthesizedExpression(expression)) return directBinding(context, expression.expression, depth + 1, checked, allowConstructors, promisifyArgument);
  const library = requireModule(checker, expression) ?? dynamicModule(expression);
  if (library) return { library };
  if (unbound(checker, expression, ['crypto'])) return { library: 'webcrypto-root' };
  if (ts.isIdentifier(expression)) {
    const binding = normalizeBinding(importBinding(checker, expression));
    if (binding) {
      if (checked && !safeReceiverReferences(context, checker.getSymbolAtLocation(expression), referenceState(promisifyArgument), allowConstructors)) return;
      return binding;
    }
    return aliasBinding(context, expression, depth, allowConstructors, promisifyArgument);
  }
  const member = memberAccess(expression);
  if (!member) return;
  if (member.name === 'crypto' && unbound(checker, member.receiver, ['globalThis', 'window', 'self', 'global'])) {
    return { library: 'webcrypto-root' };
  }
  return memberBinding(directBinding(context, member.receiver, depth + 1, checked, allowConstructors, promisifyArgument), member.name);
}

const utilModules = new Set(['util', 'node:util']);
const callbackCryptoMethods = new Set(['sign', 'verify', 'generateKeyPair', 'generateKey', 'pbkdf2',
  'scrypt', 'hkdf', 'randomBytes', 'randomFill', 'randomInt', 'argon2', 'generatePrime', 'checkPrime',
  'encapsulate', 'decapsulate']);

function referenceState(promisifyArgument) {
  return promisifyArgument ? { seen: new Set(), remaining: 64, promisifyArgument } : undefined;
}

function utilBinding(context, node) {
  if (ts.isIdentifier(node)) {
    const binding = importBinding(context.checker, node, utilModules);
    const symbol = context.checker.getSymbolAtLocation(node);
    if (binding && safeReceiverReferences(context, symbol, { seen: new Set(), remaining: 64, noPromisify: true })) return binding;
    return;
  }
  const member = memberAccess(node);
  if (member?.name !== 'promisify') return;
  if (requireModule(context.checker, member.receiver, utilModules)) return { method: 'promisify' };
  if (ts.isIdentifier(member.receiver)) {
    const binding = utilBinding(context, member.receiver);
    if (binding && !binding.method) return { ...binding, method: 'promisify' };
  }
}

function promisifyWrapper(context, argument) {
  const call = argument.parent;
  if (!ts.isCallExpression(call) || call.questionDotToken || call.arguments.length !== 1 ||
      call.arguments[0] !== argument || ts.isSpreadElement(argument)) return;
  const declaration = call.parent;
  if (!constVariable(declaration) || declaration.initializer !== call ||
      !ts.isIdentifier(declaration.name) || context.lookup?.expired?.()) return;
  if (utilBinding(context, call.expression)?.method !== 'promisify') return;
  const symbol = context.checker.getSymbolAtLocation(declaration.name);
  if (symbol?.declarations?.length !== 1) return;
  const refs = recordReferences(context)?.get(symbol);
  if (!refs || refs.length < 2 || refs.length > 64 || !refs.includes(declaration.name)) return;
  for (const ref of refs) {
    if (context.lookup?.expired?.()) return;
    if (ref === declaration.name) continue;
    if (ref.getStart() <= declaration.getStart() || !ts.isCallExpression(ref.parent) ||
        ref.parent.expression !== ref || ref.parent.questionDotToken) return;
  }
  return declaration;
}

const promisifiedBindings = new WeakMap();
const promisifySyntax = new WeakMap();

function hasPromisifySyntax(context) {
  if (!promisifySyntax.has(context.parsed)) {
    promisifySyntax.set(context.parsed, /['"](?:node:)?util['"]|\\(?:u|x)/.test(context.parsed.text));
  }
  return promisifySyntax.get(context.parsed);
}

export function promisifiedArgument(context, argument) {
  if (!hasPromisifySyntax(context) || !promisifyWrapper(context, argument)) return;
  if (!promisifiedBindings.has(argument)) {
    const binding = directBinding(context, argument, 0, true, false, argument);
    promisifiedBindings.set(argument, cryptoBinding(binding) && callbackCryptoMethods.has(binding.method) ? binding : undefined);
  }
  return promisifiedBindings.get(argument);
}

function promisifiedCall(context, expression) {
  if (!ts.isIdentifier(expression) || !hasPromisifySyntax(context)) return;
  const declaration = context.checker.getSymbolAtLocation(expression)?.declarations?.[0];
  const call = declaration && constVariable(declaration) && declaration.initializer;
  if (!call || !ts.isCallExpression(call) || call.arguments.length !== 1) return;
  return promisifiedArgument(context, call.arguments[0]);
}

export function singleUseBuilder(context, node) {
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

export function callee(context, expression) {
  const binding = directBinding(context, expression);
  if (binding?.method) return binding.library === 'jws' ? directBinding(context, expression, 0, true) : binding;
  return promisifiedCall(context, expression) ?? closedWebCryptoParameterBinding(context, expression) ??
    closedWebCryptoFlowBinding(context, expression) ?? joseBuilderBinding(context, expression);
}
