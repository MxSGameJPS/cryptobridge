import ts from 'typescript';
import { recordReferences } from './source-resolver.js';
import { algorithmEvidence } from './algorithm-evidence.js';
import { property, plainOptions, unwrapKeyExpression } from './ast-values.js';
import { localRecord } from './record-values.js';
import { constant, recordProperty, arrowHelper, argumentValue } from './constant-value.js';
import { nativeKeyImportType } from './key-evidence.js';
import { callee, constVariable } from './binding-flow.js';
import { argumentsFor } from './operation-arguments.js';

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

export function operationValue(context, value, state) {
  if (value?.jweKind) return constant(context, value.argument, state);
  if (value?.nativeKeyImport) return nativeKeyImportType(context, value.binding, value.argument);
  if (value?.jwtOptions) return jwtSigningAlgorithm(context, value.argument, state);
  if (value?.jwsHeader) {
    const options = localRecord(context, value.argument, state);
    const header = plainOptions(options) ? unwrapKeyExpression(property(options, 'header')) : undefined;
    if (plainOptions(header)) return constant(context, property(header, 'alg'), state);
    return;
  }
  if (value && Object.hasOwn(value, 'fixed')) return value.fixed;
  if (value && Object.hasOwn(value, 'identifier')) return value.identifier;
  if (value && Object.hasOwn(value, 'field')) {
    const raw = value.allowString ? constant(context, value.argument, state) : undefined;
    if (raw !== undefined) return raw;
    const inline = value.allowString ? unwrapKeyExpression(value.argument) : undefined;
    return recordProperty(context, plainOptions(inline) ? inline : value.argument, value.field, state);
  }
  return constant(context, value, state);
}

export function sourcePosition(context, node) {
  const position = context.parsed.getLineAndCharacterOfPosition(node.getStart(context.parsed));
  return { file: context.file, line: position.line + 1, column: position.character + 1 };
}

export function wrapperOperation(context, node, state, trace = [], depth = 0, maxValues = 2001) {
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

export function literalUnreachableBranch(node) {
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

export function closedWrapperCall(context, node, wrapped) {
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

export function annotateClosedWrapperBodies(operations, candidates) {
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
