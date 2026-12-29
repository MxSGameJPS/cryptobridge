import ts from 'typescript';
import { apiClassification, coverageLibrary, cryptoApis } from './crypto-api-catalog.js';
import { directBinding, constVariable, safeReceiverReferences } from './binding-flow.js';
import { importBinding, requireModule, dynamicModule, memberAccess, tlsLibrary } from './module-binding.js';
import { ambient } from './library-coverage.js';

export function unreadApiCall(context, node, binding) {
  const resolved = binding;
  const entry = resolved && apiClassification(resolved.library, resolved.method);
  if (!entry || entry.classification === 'not-cryptographic' || ambient(node, context.file)) return;
  const pos = context.parsed.getLineAndCharacterOfPosition(node.getStart(context.parsed));
  return { library: coverageLibrary(resolved.library), method: resolved.method,
    line: pos.line + 1, column: pos.character + 1 };
}

export function newCallBinding(context, node) {
  // EN: Constructor alias validation is enabled only for coverage warnings, not operation attribution.
  // ES: La validación de alias de constructores solo se permite para avisos, no para atribuir operaciones.
  // PT: A validação de aliases de construtores só é permitida para avisos, não para atribuir operações.
  return ts.isNewExpression(node) ? directBinding(context, node.expression, 0, false, true) : undefined;
}

const tlsMethods = new Set(['tls', 'https', 'http2'].flatMap(name => Object.keys(cryptoApis[name])));

function dynamicThenLibrary(parameter) {
  const fn = parameter.parent;
  if (!(ts.isArrowFunction(fn) || ts.isFunctionExpression(fn)) || fn.parameters[0] !== parameter) return;
  const call = fn.parent;
  if (!ts.isCallExpression(call) || call.arguments[0] !== fn) return;
  const access = memberAccess(call.expression);
  const imported = access?.receiver;
  if (access?.name !== 'then' || !ts.isCallExpression(imported) ||
      imported.expression.kind !== ts.SyntaxKind.ImportKeyword || imported.arguments.length !== 1) return;
  const name = imported.arguments[0];
  if (ts.isStringLiteral(name) && tlsLibrary(name.text)) return name.text;
}

function potentialTlsBinding(context, node, selectedDeclaration) {
  const { checker } = context;
  const required = requireModule(checker, node) ?? dynamicModule(node);
  if (tlsLibrary(required)) return { library: required };
  if (!ts.isIdentifier(node)) return;
  const binding = importBinding(checker, selectedDeclaration?.name ?? node);
  if (tlsLibrary(binding?.library)) return binding;
  const declaration = selectedDeclaration ?? checker.getSymbolAtLocation(node)?.declarations?.[0];
  if (!declaration || declaration.name === node) return;
  if (ts.isParameter(declaration)) {
    const library = dynamicThenLibrary(declaration);
    if (library) return { library, acquisition: true };
  }
  const selected = ts.isBindingElement(declaration) && ts.isObjectBindingPattern(declaration.parent);
  const variable = selected ? declaration.parent.parent : declaration;
  if (!ts.isVariableDeclaration(variable) || !variable.initializer) return;
  const library = requireModule(checker, variable.initializer) ?? dynamicModule(variable.initializer);
  if (!tlsLibrary(library)) return;
  const name = selected && (declaration.propertyName ?? declaration.name);
  if (selected && !(ts.isIdentifier(name) || ts.isStringLiteral(name))) return;
  return { library, method: selected ? name.text : undefined };
}

export function unresolvedTlsUse(context, node) {
  const access = memberAccess(node);
  let potential;
  if (access && tlsMethods.has(access.name)) {
    const receiver = potentialTlsBinding(context, access.receiver);
    if (receiver && !receiver.method) potential = { ...receiver, method: access.name };
  } else if (ts.isIdentifier(node)) {
    const parent = node.parent;
    const shorthand = ts.isShorthandPropertyAssignment(parent) && parent.name === node;
    if (!shorthand && (parent.name === node || parent.propertyName === node || ts.isImportSpecifier(parent))) return;
    const symbol = shorthand ? context.checker.getShorthandAssignmentValueSymbol(parent)
      : context.checker.getSymbolAtLocation(node);
    const declaration = symbol?.declarations?.[0];
    if (!declaration || !(ts.isImportSpecifier(declaration) || ts.isBindingElement(declaration))) return;
    potential = potentialTlsBinding(context, node, declaration);
  }
  if (!potential?.method || !apiClassification(potential.library, potential.method) || ambient(node, context.file)) return;
  for (let parent = node.parent; parent && !ts.isStatement(parent); parent = parent.parent) {
    if (ts.isTypeNode(parent)) return;
  }
  const parent = node.parent;
  if ((ts.isCallExpression(parent) || ts.isNewExpression(parent)) && parent.expression === node &&
      !parent.questionDotToken && tlsLibrary(directBinding(context, node)?.library)) return;
  if (constVariable(parent) && parent.initializer === node && ts.isIdentifier(parent.name) &&
      tlsLibrary(directBinding(context, node)?.library) &&
      safeReceiverReferences(context, context.checker.getSymbolAtLocation(parent.name), undefined, true)) return;
  return potential.acquisition ? 'acquisition' : 'escape';
}
