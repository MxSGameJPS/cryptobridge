import ts from 'typescript';
import { apiClassification, coverageLibrary } from './crypto-api-catalog.js';
import { directBinding } from './binding-flow.js';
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
