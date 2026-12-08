import { jweSuiteComponents } from './jwe-evidence.js';

export function staticParameterEvidence(operation) {
  if (operation?.confidence !== 'static-call') return;
  const name = operation.algorithm;
  const value = operation.parameters?.parameterSetIdentifier;
  const suite = operation.parameters?.jweSuite;
  if (operation.library === 'jose' && typeof suite === 'string') {
    const component = jweSuiteComponents(suite, operation.purpose)?.find(item =>
      item.algorithm === name && item.parameters.parameterSetIdentifier === value);
    if (component) return { ...component.parameters };
  }
  if (typeof value === 'string' && (
    /^AES-(GCM|CBC|ECB|CTR|CCM|CFB|OFB|KW)$/.test(name) && ['128', '192', '256'].includes(value) ||
    name === 'ML-KEM' && ['512', '768', '1024'].includes(value) ||
    name === 'ML-DSA' && ['44', '65', '87'].includes(value)
  )) return { parameterSetIdentifier: value };
  const bits = operation.parameters?.modulusLength;
  if (name === 'RSA' && operation.purpose === 'key-generation' &&
      Number.isSafeInteger(bits) && bits > 0 && bits <= 65536) return { modulusLength: bits };
}
