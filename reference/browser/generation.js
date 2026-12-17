const algorithms = [
  ['ed25519', { name: 'Ed25519' }],
  ['ecdsa-p256-sha256', { name: 'ECDSA', namedCurve: 'P-256' }]
];

const errorNames = new Set(['OperationError', 'DataError', 'NotSupportedError',
  'InvalidAccessError', 'TypeError', 'Error', 'SyntaxError', 'SecurityError',
  'InvalidStateError', 'AbortError']);

function matches(key, algorithm, type, usage, extractable) {
  return key?.type === type && key.extractable === extractable &&
    key.algorithm?.name === algorithm.name &&
    (!algorithm.namedCurve || key.algorithm.namedCurve === algorithm.namedCurve) &&
    key.usages?.length === 1 && key.usages[0] === usage;
}

export async function observeNativeGeneration(subtle, count) {
  if (!Number.isSafeInteger(count) || count < 1 || count > 128) throw new RangeError('Invalid sample count');
  const observations = algorithms.map(([id]) => ({ id, total: count, passed: 0, failures: [] }));
  for (let index = 0; index < count; index++) {
    for (let i = 0; i < algorithms.length; i++) {
      const [, algorithm] = algorithms[i];
      const row = observations[i];
      let stage = 'native';
      try {
        const pair = await subtle.generateKey({ ...algorithm }, false, ['sign', 'verify']);
        stage = 'key-contract';
        if (!matches(pair?.privateKey, algorithm, 'private', 'sign', false) ||
            !matches(pair?.publicKey, algorithm, 'public', 'verify', true)) {
          row.failures.push({ index, stage, error: 'KeyContractMismatch' });
        } else row.passed++;
      } catch (error) {
        row.failures.push({ index, stage, error: errorNames.has(error?.name) ? error.name : 'OtherError' });
      }
    }
  }
  return observations;
}
