import ts from 'typescript';
import { apiClassification, coverageLibrary, cryptoApis } from './crypto-api-catalog.js';
import { directBinding, constVariable, safeReceiverReferences } from './binding-flow.js';
import { importBinding, requireModule, dynamicModule, memberAccess, tlsLibrary } from './module-binding.js';
import { ambient } from './library-coverage.js';
import { erasedExpression } from './ast-values.js';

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

function tlsMember(node) {
  if (ts.isPropertyAccessExpression(node)) return { receiver: node.expression, name: node.name.text };
  if (ts.isElementAccessExpression(node) && ts.isStringLiteral(node.argumentExpression)) {
    return { receiver: node.expression, name: node.argumentExpression.text };
  }
}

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

function potentialTlsBinding(context, node, selectedDeclaration, depth = 0) {
  if (!node || depth >= 8) return;
  const { checker } = context;
  if (erasedExpression(node)) return potentialTlsBinding(context, node.expression, undefined, depth + 1);
  const required = requireModule(checker, node) ?? dynamicModule(node);
  if (tlsLibrary(required)) return { library: required };
  const access = tlsMember(node);
  if (access && tlsMethods.has(access.name)) {
    const origin = potentialTlsBinding(context, access.receiver, undefined, depth + 1);
    if (origin && !origin.method && apiClassification(origin.library, access.name)) return { ...origin, method: access.name };
    return;
  }
  if (!ts.isIdentifier(node)) return;
  const binding = importBinding(checker, selectedDeclaration?.name ?? node);
  if (tlsLibrary(binding?.library)) return binding;
  const declaration = selectedDeclaration ?? checker.getSymbolAtLocation(node)?.declarations?.[0];
  if (!declaration || declaration.name === node) return;
  const selected = ts.isBindingElement(declaration) && ts.isObjectBindingPattern(declaration.parent);
  const variable = selected ? declaration.parent.parent : declaration;
  const name = selected && (declaration.propertyName ?? declaration.name);
  if (selected && !(ts.isIdentifier(name) || ts.isStringLiteral(name))) return;
  if (ts.isParameter(variable)) {
    const library = dynamicThenLibrary(variable);
    if (library) return { library, method: selected ? name.text : undefined, acquisition: true };
  }
  if (!ts.isVariableDeclaration(variable) || !variable.initializer) return;
  const origin = potentialTlsBinding(context, variable.initializer, undefined, depth + 1);
  if (!origin || selected && origin.method) return;
  return selected ? { ...origin, method: name.text } : origin;
}

function tlsReference(context, node) {
  if (!ts.isIdentifier(node)) return;
  const { checker } = context;
  const parent = node.parent;
  const shorthand = ts.isShorthandPropertyAssignment(parent) && parent.name === node;
  const exported = ts.isExportSpecifier(parent) && (parent.propertyName ?? parent.name) === node;
  if (exported) {
    const statement = parent.parent.parent;
    if (parent.isTypeOnly || statement.isTypeOnly) return;
    const specifier = statement.moduleSpecifier;
    if (specifier && ts.isStringLiteral(specifier)) {
      return tlsLibrary(specifier.text) ? { library: specifier.text, method: node.text } : undefined;
    }
  }
  if (!shorthand && !exported && (parent.name === node || parent.propertyName === node || ts.isImportSpecifier(parent))) return;
  const symbol = shorthand ? checker.getShorthandAssignmentValueSymbol(parent) :
    exported ? checker.getExportSpecifierLocalTargetSymbol(parent) : checker.getSymbolAtLocation(node);
  const declaration = symbol?.declarations?.[0];
  if (!declaration || !(ts.isImportSpecifier(declaration) || ts.isBindingElement(declaration) ||
      ts.isVariableDeclaration(declaration))) return;
  return potentialTlsBinding(context, node, declaration);
}

export function unresolvedTlsUse(context, node) {
  if (ts.isExportDeclaration(node) && !node.isTypeOnly &&
      (!node.exportClause || ts.isNamespaceExport(node.exportClause)) &&
      node.moduleSpecifier && ts.isStringLiteral(node.moduleSpecifier) &&
      tlsLibrary(node.moduleSpecifier.text) && !ambient(node, context.file)) return 'escape';
  const access = tlsMember(node);
  const potential = access && tlsMethods.has(access.name) ? potentialTlsBinding(context, node) : tlsReference(context, node);
  if (!potential?.method || !apiClassification(potential.library, potential.method) || ambient(node, context.file)) return;
  for (let parent = node.parent; parent && !ts.isStatement(parent); parent = parent.parent) {
    if (ts.isTypeNode(parent)) return;
  }
  const parent = node.parent;
  if ((ts.isCallExpression(parent) || ts.isNewExpression(parent)) && parent.expression === node &&
      !parent.questionDotToken && tlsLibrary(directBinding(context, node, 0, false, ts.isNewExpression(parent))?.library)) return;
  if (constVariable(parent) && parent.initializer === node && ts.isIdentifier(parent.name) &&
      tlsLibrary(directBinding(context, node, 0, false, true)?.library) &&
      safeReceiverReferences(context, context.checker.getSymbolAtLocation(parent.name), undefined, true)) return;
  return potential.acquisition ? 'acquisition' : 'escape';
}
