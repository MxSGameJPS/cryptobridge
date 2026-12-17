import ts from 'typescript';
import { memberAccess } from './module-binding.js';
import { recordReferences } from './source-resolver.js';
import { directSubtle } from './webcrypto-receiver.js';

const methods = new Set(['digest', 'generateKey', 'importKey', 'exportKey', 'sign', 'verify',
  'encrypt', 'decrypt', 'deriveBits', 'deriveKey', 'wrapKey', 'unwrapKey']);
const cached = new WeakMap();

function declarationOf(symbol) {
  return symbol?.declarations?.length === 1 ? symbol.declarations[0] : undefined;
}

function localFunction(context, symbol, references) {
  const fn = declarationOf(symbol);
  if (!fn || !ts.isFunctionDeclaration(fn) || fn.parent !== context.parsed || !fn.name || !fn.body ||
      fn.asteriskToken || fn.modifiers?.some(item => item.kind !== ts.SyntaxKind.AsyncKeyword) ||
      fn.parameters.length > 8 || fn.parameters.some(item =>
        !ts.isIdentifier(item.name) || item.initializer || item.dotDotDotToken) ||
      new Set(fn.parameters.map(item => item.name.text)).size !== fn.parameters.length) return;
  const refs = references.get(symbol);
  if (!refs?.includes(fn.name) || refs.length < 2 || refs.length > 9) return;
  const calls = [];
  for (const ref of refs) {
    if (ref === fn.name) continue;
    const call = ref.parent;
    if (!ts.isCallExpression(call) || call.expression !== ref || call.questionDotToken ||
        call.arguments.length > fn.parameters.length || call.arguments.some(ts.isSpreadElement)) return;
    calls.push(call);
  }
  return { fn, calls };
}

function rootAlias(context, declaration) {
  return ts.isVariableDeclaration(declaration) && ts.isIdentifier(declaration.name) &&
    ts.isVariableDeclarationList(declaration.parent) && !!(declaration.parent.flags & ts.NodeFlags.Const) &&
    ts.isVariableStatement(declaration.parent.parent) && !declaration.parent.parent.modifiers?.length &&
    directSubtle(context.checker, declaration.initializer, true);
}

function booleanUse(ref) {
  let node = ref;
  for (let depth = 0; depth < 8; depth++) {
    const parent = node.parent;
    if (!parent) return false;
    if (ts.isPrefixUnaryExpression(parent) && parent.operator === ts.SyntaxKind.ExclamationToken &&
        parent.operand === node) return true;
    if (ts.isIfStatement(parent) && parent.expression === node ||
        ts.isConditionalExpression(parent) && parent.condition === node) return true;
    if (ts.isParenthesizedExpression(parent) && parent.expression === node ||
        ts.isBinaryExpression(parent) && [ts.SyntaxKind.AmpersandAmpersandToken,
          ts.SyntaxKind.BarBarToken].includes(parent.operatorToken.kind)) {
      node = parent;
      continue;
    }
    return false;
  }
  return false;
}

function safeMethodUse(ref) {
  const access = ref.parent;
  if (!(ts.isPropertyAccessExpression(access) || ts.isElementAccessExpression(access)) ||
      access.expression !== ref) return false;
  const parent = access.parent;
  if (ts.isTypeOfExpression(parent) && parent.expression === access) return true;
  const member = memberAccess(access);
  return Boolean(member && methods.has(member.name) && ts.isCallExpression(parent) &&
    parent.expression === access && !parent.questionDotToken && !parent.arguments.some(ts.isSpreadElement));
}

function forwardedParameter(context, ref, references) {
  const call = ref.parent;
  if (!ts.isCallExpression(call) || !ts.isIdentifier(call.expression) ||
      !call.arguments.includes(ref)) return;
  const target = localFunction(context, context.checker.getSymbolAtLocation(call.expression), references);
  if (!target?.calls.includes(call)) return;
  const parameter = target.fn.parameters[call.arguments.indexOf(ref)];
  return parameter && context.checker.getSymbolAtLocation(parameter.name);
}

function provenFlow(context, start) {
  const references = recordReferences(context);
  if (!references) return;
  const nodes = new Map();
  const pending = [start];
  let remaining = 128;
  while (pending.length) {
    if (context.lookup?.expired?.()) return;
    const symbol = pending.pop();
    if (nodes.has(symbol)) continue;
    if (nodes.size >= 16) return;
    const declaration = declarationOf(symbol);
    if (!declaration || !declaration.name || !ts.isIdentifier(declaration.name)) return;
    const refs = references.get(symbol);
    if (!refs?.includes(declaration.name)) return;
    const origins = [];
    if (ts.isParameter(declaration)) {
      const fn = declaration.parent;
      if (!ts.isFunctionDeclaration(fn) || !fn.name) return;
      const target = localFunction(context, context.checker.getSymbolAtLocation(fn.name), references);
      if (!target || target.fn !== fn) return;
      const index = fn.parameters.indexOf(declaration);
      for (const call of target.calls) {
        const argument = call.arguments[index];
        if (!argument || !ts.isIdentifier(argument)) return;
        const source = context.checker.getSymbolAtLocation(argument);
        if (!source) return;
        origins.push(source);
        pending.push(source);
      }
    } else if (!rootAlias(context, declaration)) return;
    nodes.set(symbol, origins);
    for (const ref of refs) {
      if (--remaining < 0) return;
      if (ref === declaration.name) continue;
      if (ref.getStart() <= declaration.getStart()) return;
      if (safeMethodUse(ref) || booleanUse(ref)) continue;
      const forward = forwardedParameter(context, ref, references);
      if (!forward) return;
      pending.push(forward);
    }
  }

  // EN: Every connected receiver must have only rooted, acyclic origins and safe uses.
  // ES: Cada receptor conectado debe tener únicamente orígenes acíclicos con raíz y usos seguros.
  // PT: Cada receptor conectado deve ter apenas origens acíclicas com raiz e usos seguros.
  const active = new Set();
  const proved = new Set();
  function rooted(symbol) {
    if (proved.has(symbol)) return true;
    if (active.has(symbol) || !nodes.has(symbol)) return false;
    active.add(symbol);
    if (!nodes.get(symbol).every(rooted)) return false;
    active.delete(symbol);
    proved.add(symbol);
    return true;
  }
  if ([...nodes.keys()].every(rooted)) return proved;
}

export function closedWebCryptoFlowBinding(context, expression) {
  const access = memberAccess(expression);
  if (!access || !methods.has(access.name) || !ts.isIdentifier(access.receiver) ||
      !ts.isCallExpression(expression.parent) || expression.parent.expression !== expression ||
      expression.parent.questionDotToken) return;
  if (!ts.isExternalModule(context.parsed) && !/\.(?:mjs|mts)$/i.test(context.file)) return;
  const symbol = context.checker.getSymbolAtLocation(access.receiver);
  const declaration = declarationOf(symbol);
  if (!declaration || !ts.isParameter(declaration)) return;
  let results = cached.get(context);
  if (!results) { results = new Map(); cached.set(context, results); }
  if (!results.has(symbol)) {
    const proved = provenFlow(context, symbol);
    if (proved) for (const item of proved) results.set(item, true);
    else results.set(symbol, false);
  }
  if (results.get(symbol)) return { library: 'webcrypto', method: access.name };
}
