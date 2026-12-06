import { createHash } from 'node:crypto';

const primitives = new Map([
  ['MD5', 'hash'], ['SHA-1', 'hash'], ['SHA-256', 'hash'],
  ['SHA-384', 'hash'], ['SHA-512', 'hash'], ['Ed25519', 'signature'],
  ['X25519', 'key-agreement'], ['ML-KEM', 'kem'], ['ML-DSA', 'signature'],
  ['SLH-DSA', 'signature'], ['HMAC', 'mac'], ['AES-GCM', 'ae'], ['AES-CBC', 'block-cipher']
]);

export function toCbom(report) {
  if (report?.schemaVersion !== '1.1' || !Array.isArray(report.operations)) {
    throw new Error('Expected a CryptoBridge 1.1 report');
  }
  const groups = new Map();
  let unresolved = 0;
  for (const operation of report.operations) {
    if (operation?.confidence !== 'static-call' || typeof operation.file !== 'string') {
      throw new Error('Invalid operation evidence');
    }
    if (typeof operation.algorithm !== 'string' || !operation.algorithm) {
      unresolved++;
      continue;
    }
    const name = operation.algorithm;
    const group = groups.get(name) ?? [];
    group.push(operation);
    groups.set(name, group);
  }
  const components = [...groups.keys()].sort().map(name => {
    const operations = groups.get(name);
    const properties = [
      { name: 'cryptobridge:evidence-kind', value: 'static-call' },
      { name: 'cryptobridge:identity-resolution', value: 'algorithm-family' },
      { name: 'cryptobridge:occurrence-count', value: String(operations.length) }
    ];
    const primitive = primitives.get(name);
    return {
      type: 'cryptographic-asset',
      'bom-ref': 'crypto:' + createHash('sha256').update(name).digest('hex'),
      name,
      cryptoProperties: {
        assetType: 'algorithm',
        ...(primitive ? { algorithmProperties: { primitive } } : {})
      },
      properties
    };
  });
  return {
    bomFormat: 'CycloneDX',
    specVersion: '1.6',
    version: 1,
    components,
    properties: [
      { name: 'cryptobridge:scope', value: 'partial static discovery; not a complete cryptographic inventory' },
      { name: 'cryptobridge:unresolved-operations', value: String(unresolved) },
      { name: 'cryptobridge:coverage', value: report.coverage &&
        report.coverage.truncated === false &&
        Array.isArray(report.skipped) && !report.skipped.length &&
        Array.isArray(report.semanticSkipped) && !report.semanticSkipped.length &&
        Array.isArray(report.inventory?.warnings) && !report.inventory.warnings.length
        ? 'no reported read or parse errors' : 'incomplete or unknown' }
    ]
  };
}
