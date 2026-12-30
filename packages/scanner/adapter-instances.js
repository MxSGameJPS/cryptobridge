import ts from 'typescript';
import { memberAccess } from './module-binding.js';
import { constVariable } from './binding-flow.js';
import { erasedExpression } from './ast-values.js';
import { written } from './adapter-writes.js';

const calls = new Set(['generate', 'validate']);
const formatting = new Set(['toString', 'counter', 'remaining']);
const readable = new Set(['issuer', 'label', 'issuerInLabel', 'algorithm', 'digits', 'period', 'counter', 'secret']);

const direct = node => {
  const parent = node.parent;
  if (ts.isCallExpression(parent) && parent.expression === node && !parent.questionDotToken &&
      !node.questionDotToken) return parent;
};

const has = (node, kind) => node.modifiers?.some(modifier => modifier.kind === kind);

// EN: Follows one instance to its generate and validate calls. All or nothing: any other use returns undefined.
// ES: Sigue una instancia hasta sus llamadas generate y validate. Todo o nada: otro uso devuelve undefined.
// PT: Segue uma instância até as chamadas generate e validate. Tudo ou nada: qualquer outro uso devolve undefined.
export function instanceCalls(context, start, references, unresolved) {
  const { checker } = context;
  const found = [];
  const seen = new Set();
  let remaining = 2000;

  function follow(node, depth) {
    if (--remaining < 0 || depth > 8 || context.lookup?.expired?.()) return false;
    let use = node;
    while (erasedExpression(use.parent) && use.parent.expression === use) use = use.parent;
    const parent = use.parent;
    const member = memberAccess(parent);
    if (member?.receiver === use) return access(parent, member.name);
    if (ts.isExpressionStatement(parent)) return true;
    if (ts.isVariableDeclaration(parent) && parent.initializer === use) {
      return constVariable(parent) && ts.isIdentifier(parent.name) &&
        every(checker.getSymbolAtLocation(parent.name), parent.name, ref => follow(ref, depth + 1));
    }
    if (ts.isArrowFunction(parent) && parent.body === use) return factory(parent, depth);
    if (!ts.isReturnStatement(parent) || !ts.isBlock(parent.parent)) return false;
    const { statements } = parent.parent;
    return statements.at(-1) === parent && statements.slice(0, -1).every(ts.isVariableStatement) &&
      ts.isFunctionLike(parent.parent.parent) && factory(parent.parent.parent, depth);
  }

  function access(node, name) {
    const call = direct(node);
    if (calls.has(name)) {
      if (call) found.push({ node: call, name });
      return Boolean(call);
    }
    if (formatting.has(name) && call) return true;
    return readable.has(name) && !call && !written(checker, node);
  }

  function every(symbol, declared, visit) {
    if (!symbol || symbol.declarations?.length !== 1) return false;
    if (seen.has(symbol)) return true;
    seen.add(symbol);
    for (const ref of references.get(symbol) ?? []) {
      if (--remaining < 0) return false;
      if (ref === declared || ts.findAncestor(ref, item => ts.isTypeReferenceNode(item) || ts.isTypeQueryNode(item))) continue;
      if (!visit(ref)) return false;
    }
    return true;
  }

  // EN: A local function that returns the instance is followed only when every reference calls it directly.
  // ES: Una función local que devuelve la instancia solo se sigue si cada referencia la llama directamente.
  // PT: Uma função local que devolve a instância só é seguida quando toda referência a chama diretamente.
  function factory(fn, depth) {
    if (has(fn, ts.SyntaxKind.AsyncKeyword) || fn.asteriskToken) return false;
    let name;
    let method = false;
    if (ts.isFunctionDeclaration(fn)) {
      if (fn.modifiers?.length) return false;
      name = fn.name;
    } else if ((ts.isArrowFunction(fn) || ts.isFunctionExpression(fn) && !fn.name) &&
        constVariable(fn.parent) && fn.parent.initializer === fn) {
      name = fn.parent.name;
    } else if (ts.isMethodDeclaration(fn) && ts.isClassLike(fn.parent) && !fn.parent.typeParameters &&
        has(fn, ts.SyntaxKind.PrivateKeyword) && !has(fn, ts.SyntaxKind.AbstractKeyword) && !fn.modifiers.some(ts.isDecorator)) {
      name = fn.name;
      method = true;
      if (unresolved.has('*') || unresolved.has(name.text)) return false;
    }
    if (!name || !ts.isIdentifier(name)) return false;
    const symbol = checker.getSymbolAtLocation(name);
    if (seen.has(symbol)) return true;
    let callers = 0;
    const followed = every(symbol, name, ref => {
      let target = ref;
      if (method) {
        target = ref.parent;
        if (!ts.isPropertyAccessExpression(target) || target.name !== ref ||
            target.expression.kind !== ts.SyntaxKind.ThisKeyword) return false;
      }
      const call = direct(target);
      callers++;
      return Boolean(call) && follow(call, depth + 1);
    });
    return followed && callers > 0;
  }

  return follow(start, 0) ? found : undefined;
}

// EN: Closed instance chains use a separate budget; an escaped or changed receiver invalidates that chain.
// ES: Las cadenas cerradas tienen un límite propio; una instancia escapada o modificada invalida la cadena.
// PT: Cadeias fechadas têm limite próprio; uma instância escapada ou alterada invalida a cadeia.
export function traceInstance(context, start, references, budget, state, visit, consume) {
  const seen = new Set();
  const { checker } = context;
  function follow(node, kind, depth) {
    if (--budget.remaining < 0 || depth > 8 || context.lookup?.expired?.()) return false;
    let use = node;
    while (erasedExpression(use.parent) || ts.isAwaitExpression(use.parent)) {
      if (--budget.remaining < 0 || use.parent.expression !== use) return false;
      use = use.parent;
    }
    const parent = use.parent;
    if (ts.isExpressionStatement(parent)) return true;
    if (ts.isVariableDeclaration(parent) && parent.initializer === use) {
      if (!constVariable(parent) || !ts.isIdentifier(parent.name)) return false;
      const symbol = checker.getSymbolAtLocation(parent.name);
      if (!symbol || symbol.declarations?.length !== 1 || seen.has(symbol)) return false;
      seen.add(symbol);
      for (const ref of references.get(symbol) ?? []) {
        if (--budget.remaining < 0) return false;
        if (ref === parent.name || ts.findAncestor(ref, item => ts.isTypeReferenceNode(item) || ts.isTypeQueryNode(item))) continue;
        if (ref.getStart() < parent.getStart() || !follow(ref, kind, depth + 1)) return false;
      }
      return true;
    }
    const member = memberAccess(parent);
    const call = member?.receiver === use && direct(parent);
    if (written(checker, use)) return false;
    if (!call) return Boolean(consume?.(kind, use));
    const next = visit(kind, member.name, call);
    return next === true || Boolean(next) && follow(call, next, depth + 1);
  }
  return follow(start, state, 0);
}
