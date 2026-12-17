export async function observeGenerationParameters(count, subtle = globalThis.crypto.subtle) {
  if (!Number.isSafeInteger(count) || count < 1 || count > 256) throw new RangeError('Invalid sample count');
  const cases = [
    ['ed25519', { name: 'Ed25519' }, false],
    ['ed25519', { name: 'Ed25519' }, true],
    ['p256', { name: 'ECDSA', namedCurve: 'P-256' }, false],
    ['p256', { name: 'ECDSA', namedCurve: 'P-256' }, true]
  ];
  const names = new Set(['OperationError', 'DataError', 'NotSupportedError', 'InvalidAccessError',
    'TypeError', 'Error', 'SyntaxError', 'SecurityError', 'InvalidStateError', 'AbortError']);
  const rows = cases.map(([algorithm, , extractable]) => ({
    algorithm, extractable, total: count, passed: 0, failures: []
  }));
  const matches = (key, algorithm, type, extractable, usage) =>
    key?.type === type && key.extractable === extractable && key.algorithm?.name === algorithm.name &&
    (!algorithm.namedCurve || key.algorithm.namedCurve === algorithm.namedCurve) &&
    key.usages?.length === 1 && key.usages[0] === usage;
  for (let index = 0; index < count; index++) {
    for (let offset = 0; offset < cases.length; offset++) {
      const i = (index + offset) % cases.length;
      const [, algorithm, extractable] = cases[i];
      const row = rows[i];
      let stage = 'native';
      try {
        const pair = await subtle.generateKey({ ...algorithm }, extractable, ['sign', 'verify']);
        stage = 'key-contract';
        if (matches(pair?.privateKey, algorithm, 'private', extractable, 'sign') &&
            matches(pair?.publicKey, algorithm, 'public', true, 'verify')) row.passed++;
        else row.failures.push({ index, stage, error: 'KeyContractMismatch' });
      } catch (error) {
        row.failures.push({ index, stage, error: names.has(error?.name) ? error.name : 'OtherError' });
      }
    }
  }
  return rows;
}
