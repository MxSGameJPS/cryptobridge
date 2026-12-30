import ts from 'typescript';
import { createContext, createSourceResolver } from './source-resolver.js';
import { nativeRsaPadding, nativeDsaParameters } from './native-key-parameters.js';
import { requireModule, importBinding, memberAccess, cryptoBinding } from './module-binding.js';
import { algorithmEvidence } from './algorithm-evidence.js';
import { unchangedVar } from './var-binding.js';
import { hasEscapedCryptoBinding } from './crypto-binding-escape.js';
import { hasUnresolvedCryptoAcquisition } from './crypto-acquisition.js';
import { property, plainOptions } from './ast-values.js';
import { directLiteralAttribution, literalAlgorithmLocation } from './literal-attribution.js';
import { libraryEvidence, boundedLibraries } from './library-coverage.js';
import { apiClassification } from './crypto-api-catalog.js';
import { unreadApiCall, newCallBinding, unresolvedTlsUse, hasTlsCoverageSyntax } from './api-coverage.js';
import { adapterUsage, adapterOperation } from './adapter-usage.js';
import { libraryGaps } from './library-gaps.js';
import { constVariable, safeReceiverReferences, singleUseBuilder, callee } from './binding-flow.js';
import { argumentsFor } from './operation-arguments.js';
import { generatedKeyEvidence, rsaGenerationParameters, evidenceState } from './key-evidence.js';
import { joseGeneralBinding } from './jose-general.js';
import { literalJwkEvidence, secretKeyParameters } from './key-operations.js';
import { webCryptoEcEvidence, webCryptoHashParameters } from './webcrypto-evidence.js';
import { operationValue, sourcePosition, wrapperOperation, literalUnreachableBranch, closedWrapperCall, annotateClosedWrapperBodies } from './wrapper-operation.js';
export { createSourceResolver };

export function analyzeSource(file, source, lookup, maxOperations = 2000, maxNativeCalls = 32, maxAuxiliaryOperations = 2000) {
  const context = lookup ? lookup(file) : createContext(file, source);
  if (lookup?.expired?.()) return { operations: [], status: 'time-limit' };
  if (!context) return { operations: [], status: 'parse-error' };
  const { parsed, checker } = context;
  const operations = [];
  const auxiliaryOperations = [];
  let auxiliaryOperationsTruncated = false;
  const closedCandidates = [];
  let escapedCryptoBinding = false;
  let unresolvedCryptoAcquisition = false;
  const libraries = new Set();
  const suspectedTerms = new Set();
  const nativeCalls = [];
  let nativeCallLimitReached = false;
  const adapters = adapterUsage(context, file, source);
  const auxiliaryConstructor = node => {
    const binding = newCallBinding(context, node);
    return binding && apiClassification(binding.library, binding.method)?.classification === 'auxiliary';
  };
  const safeAlias = declaration => (constVariable(declaration) ||
    cryptoBinding({ library: requireModule(checker, declaration.initializer) }) && unchangedVar(checker, declaration) ||
    ts.isIdentifier(declaration.name) && ts.isVariableDeclarationList(declaration.parent) &&
    ts.isVariableStatement(declaration.parent.parent) && !declaration.parent.parent.modifiers?.length &&
    requireModule(checker, declaration.initializer) === 'jws') && (ts.isIdentifier(declaration.name)
    ? safeReceiverReferences(context, checker.getSymbolAtLocation(declaration.name), undefined, auxiliaryConstructor)
    : ts.isObjectBindingPattern(declaration.name) && declaration.name.elements.every(element =>
      !element.initializer && !element.dotDotDotToken && ts.isIdentifier(element.name) &&
      ((element.propertyName ?? element.name).text === 'constants' ||
        safeReceiverReferences(context, checker.getSymbolAtLocation(element.name), undefined, auxiliaryConstructor))));
  const gaps = libraryGaps(context, file, source, safeAlias, singleUseBuilder, libraries);
  const tlsCoverage = hasTlsCoverageSyntax(source);
  const pending = [parsed];
  let visited = 0;
  while (pending.length) {
    const node = pending.pop();
    if (++visited > 100000) return { operations, auxiliaryOperations, auxiliaryOperationsTruncated, status: 'node-limit' };
    if ((visited & 255) === 0 && lookup?.expired?.()) return { operations, auxiliaryOperations, auxiliaryOperationsTruncated, status: 'time-limit' };
    if (!escapedCryptoBinding && hasEscapedCryptoBinding(context, node, safeAlias)) escapedCryptoBinding = true;
    if (!unresolvedCryptoAcquisition && hasUnresolvedCryptoAcquisition(context, node)) unresolvedCryptoAcquisition = true;
    if (tlsCoverage && !(escapedCryptoBinding && unresolvedCryptoAcquisition)) {
      const tls = unresolvedTlsUse(context, node);
      if (tls === 'acquisition') unresolvedCryptoAcquisition = true;
      if (tls === 'escape') escapedCryptoBinding = true;
    }
    const imported = libraryEvidence(checker, node, file);
    const { library, suspected } = imported ?? {};
    if (suspected) suspectedTerms.add(suspected);
    if (library && !adapters.silent.has(node)) libraries.add(library);
    const adapted = adapters.calls.get(node);
    const generated = adapters.auxiliary.get(node);
    if (generated) {
      if (auxiliaryOperations.length >= maxAuxiliaryOperations) auxiliaryOperationsTruncated = true;
      else auxiliaryOperations.push({ ...sourcePosition(context, node), ...generated });
    }
    for (const record of adapted ?? []) {
      if (operations.length >= maxOperations) return { operations, auxiliaryOperations, auxiliaryOperationsTruncated, status: 'operation-limit' };
      operations.push(adapterOperation(sourcePosition(context, node), record));
    }
    if (!adapted && !generated && (ts.isCallExpression(node) || ts.isNewExpression(node))) {
      const call = ts.isCallExpression(node);
      const binding = call ? (callee(context, node.expression) ?? joseGeneralBinding(context, node.expression)) : newCallBinding(context, node);
      const operation = call && binding && argumentsFor(context, binding, node.arguments);
      if (!operation) {
        const unread = unreadApiCall(context, node, binding, auxiliaryOperations, maxAuxiliaryOperations);
        if (unread === true) auxiliaryOperationsTruncated = true;
        else if (unread) {
          if (nativeCalls.length < maxNativeCalls) nativeCalls.push(unread);
          else nativeCallLimitReached = true;
        }
      }
      if (operation) {
        gaps?.read(node, binding);
        const pos = parsed.getLineAndCharacterOfPosition(node.getStart(parsed));
        for (const value of operation.values.length ? operation.values : [undefined]) {
          if (operations.length >= maxOperations) return { operations, auxiliaryOperations, auxiliaryOperationsTruncated, status: 'operation-limit' };
          if (lookup?.expired?.()) return { operations, auxiliaryOperations, auxiliaryOperationsTruncated, status: 'time-limit' };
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
          Object.assign(evidence, literalJwkEvidence(value, evidence));
          const parameters = secretKeyParameters(binding, node.arguments, evidence.algorithm) ??
            rsaGenerationParameters(binding, node.arguments, evidence.algorithm) ??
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
      } else if (call && !binding) {
        const wrapped = wrapperOperation(context, node, evidenceState(), [], 0, maxOperations - operations.length + 1);
        if (wrapped) {
          const candidate = closedWrapperCall(context, node, wrapped);
          if (candidate) closedCandidates.push(candidate);
          for (const value of wrapped.values) {
            if (operations.length >= maxOperations) return { operations, auxiliaryOperations, auxiliaryOperationsTruncated, status: 'operation-limit' };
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
    gaps?.observe(node);
    const children = [];
    const unreachable = literalUnreachableBranch(node);
    ts.forEachChild(node, child => { if (child !== unreachable) children.push(child); });
    pending.push(...children.reverse());
  }
  if (lookup?.expired?.()) return { operations, auxiliaryOperations, auxiliaryOperationsTruncated, status: 'time-limit' };
  gaps?.finish();
  if (closedCandidates.length) annotateClosedWrapperBodies(operations, closedCandidates);
  return { operations, auxiliaryOperations, auxiliaryOperationsTruncated, status: lookup?.expired?.() ? 'time-limit' : 'parsed',
    ...(escapedCryptoBinding ? { escapedCryptoBinding: true } : {}),
    ...(unresolvedCryptoAcquisition ? { unresolvedCryptoAcquisition: true } : {}),
    ...(libraries.size ? { unsupportedLibraries: boundedLibraries(libraries) } : {}),
    ...(suspectedTerms.size ? { suspectedTerms: [...suspectedTerms].sort() } : {}),
    ...(nativeCalls.length ? { nativeCalls } : {}),
    ...(nativeCallLimitReached ? { nativeCallLimitReached: true } : {}),
    ...(adapters.read.size ? { adapterLibraries: [...adapters.read] } : {}),
    ...(adapters.defaultNamespaces.size ? { adapterDefaultNamespaces: [...adapters.defaultNamespaces] } : {}) };
}
