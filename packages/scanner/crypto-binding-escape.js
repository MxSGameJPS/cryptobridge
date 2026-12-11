import ts from 'typescript';
import { cryptoBinding, dynamicModule, importBinding, normalizeBinding, requireModule, unbound } from './module-binding.js';

function member(node) {
  if (ts.isPropertyAccessExpression(node)) return { receiver: node.expression, name: node.name.text };
  if (ts.isElementAccessExpression(node)) return {
    receiver: node.expression,
    name: ts.isStringLiteral(node.argumentExpression) ? node.argumentExpression.text : undefined
  };
}

function nativeBinding(context, node) {
  const { checker } = context;
  if (ts.isIdentifier(node)) {
    const parent = node.parent;
    const shorthand = ts.isShorthandPropertyAssignment(parent) && parent.name === node;
    const exported = ts.isExportSpecifier(parent) && (parent.propertyName ?? parent.name) === node;
    if (!shorthand && !exported && (parent.name === node || parent.propertyName === node)) return;
    const symbol = shorthand ? checker.getShorthandAssignmentValueSymbol(parent)
      : exported ? checker.getExportSpecifierLocalTargetSymbol(parent) : checker.getSymbolAtLocation(node);
    const declaration = symbol?.declarations?.[0];
    if (declaration?.name === node) return;
    const binding = normalizeBinding(importBinding(checker, declaration?.name ?? node));
    if (cryptoBinding(binding) || ['webcrypto', 'webcrypto-root'].includes(binding?.library)) return binding;
    if (node.text === 'crypto' && !symbol?.declarations?.length) return { library: 'webcrypto-root' };
    return;
  }
  const access = member(node);
  if (access?.name === 'crypto' && unbound(checker, access.receiver, ['globalThis', 'window', 'self'])) {
    return { library: 'webcrypto-root' };
  }
  const library = requireModule(checker, node) ?? dynamicModule(node);
  if (library === 'crypto' || library === 'node:crypto') return { library };
}

export function hasEscapedCryptoBinding(context, node, safeAlias) {
  const binding = nativeBinding(context, node);
  if (!binding || binding.method === 'constants') return false;
  for (let parent = node.parent; parent && !ts.isStatement(parent); parent = parent.parent) {
    if (ts.isTypeNode(parent)) return false;
  }

  let use = node;
  let last = binding.method;
  let optional = false;
  let depth = 0;
  while (use.parent) {
    const access = member(use.parent);
    if (access?.receiver === use) {
      if (++depth > 8 || access.name === undefined) return true;
      if (depth === 1 && cryptoBinding(binding) && !binding.method && access.name === 'constants') return false;
      optional ||= Boolean(use.parent.questionDotToken);
      last = access.name;
      use = use.parent;
    } else if (ts.isParenthesizedExpression(use.parent) && use.parent.expression === use) {
      if (++depth > 8) return true;
      use = use.parent;
    } else break;
  }
  const parent = use.parent;
  if (!parent) return true;
  if (ts.isTypeOfExpression(parent) || ts.isBinaryExpression(parent) &&
      parent.operatorToken.kind === ts.SyntaxKind.InstanceOfKeyword && parent.right === use) return false;
  // EN: An escaped handle is coverage uncertainty, never a fabricated operation.
  // ES: Una referencia escapada implica incertidumbre de cobertura, nunca una operación inventada.
  // PT: Uma referência que escapa indica incerteza de cobertura, nunca uma operação inventada.
  if (optional) return true;
  if ((ts.isCallExpression(parent) || ts.isNewExpression(parent)) && parent.expression === use) {
    return Boolean(parent.questionDotToken || ['bind', 'call', 'apply'].includes(last) || !last);
  }
  if (ts.isVariableDeclaration(parent) && parent.initializer === use) return !safeAlias(parent);
  return true;
}
