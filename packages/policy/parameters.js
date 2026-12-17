const paddings = new Set(['RSA_PKCS1_PADDING', 'RSA_PKCS1_OAEP_PADDING', 'RSA_NO_PADDING']);
const native = new Set(['crypto', 'node:crypto']);
const generation = new Set(['generateKeyPair', 'generateKeyPairSync']);
const validBits = value => Number.isSafeInteger(value) && value > 0 && value <= 65536;

export function parseParameterRules(input) {
  if (!Array.isArray(input) || input.length > 4) throw new Error('Invalid parameter policy rules');
  const seen = new Set();
  return Object.freeze(input.map(rule => {
    if (!rule || typeof rule !== 'object' || Array.isArray(rule) || Object.keys(rule).length !== 3)
      throw new Error('Invalid parameter policy rule');
    const { algorithm, purpose, minModulusLength, allowedRsaPadding } = rule;
    const key = JSON.stringify([algorithm, purpose]);
    if (seen.has(key)) throw new Error('Duplicate parameter policy rule');
    seen.add(key);
    if (['RSA', 'DSA'].includes(algorithm) && purpose === 'key-generation' &&
        Object.hasOwn(rule, 'minModulusLength') && validBits(minModulusLength))
      return Object.freeze({ algorithm, purpose, minModulusLength });
    if (algorithm === 'RSA' && ['encryption', 'decryption'].includes(purpose) &&
        Object.hasOwn(rule, 'allowedRsaPadding') && Array.isArray(allowedRsaPadding) &&
        allowedRsaPadding.length > 0 && allowedRsaPadding.length <= paddings.size &&
        allowedRsaPadding.every(value => paddings.has(value)) &&
        new Set(allowedRsaPadding).size === allowedRsaPadding.length)
      return Object.freeze({ algorithm, purpose, allowedRsaPadding: Object.freeze([...allowedRsaPadding]) });
    throw new Error('Invalid parameter policy rule');
  }));
}

export function assessParameters(operation, rules, parameters) {
  if (operation.confidence !== 'static-call' || operation.algorithmRole === 'allowlist') return;
  const rule = rules?.find(item => item.algorithm === operation.algorithm && item.purpose === operation.purpose);
  if (!rule) return;
  const isNative = native.has(operation.library);
  if (Object.hasOwn(rule, 'minModulusLength')) {
    const supported = isNative && generation.has(operation.method) ||
      operation.algorithm === 'RSA' && operation.library === 'webcrypto' && operation.method === 'generateKey';
    const value = supported && validBits(parameters?.modulusLength) ? parameters.modulusLength : undefined;
    return { parameter: 'modulusLength', status: value === undefined ? 'unknown' :
      value < rule.minModulusLength ? 'blocked' : 'meets-rule' };
  }
  const supported = isNative && (operation.purpose === 'encryption' && operation.method === 'publicEncrypt' ||
    operation.purpose === 'decryption' && operation.method === 'privateDecrypt');
  const value = supported && paddings.has(parameters?.rsaPadding) ? parameters.rsaPadding : undefined;
  return { parameter: 'rsaPadding', status: value === undefined ? 'unknown' :
    rule.allowedRsaPadding.includes(value) ? 'meets-rule' : 'blocked' };
}
