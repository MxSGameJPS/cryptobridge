import { createHash } from 'node:crypto';

const primitives = new Map([
  ['MD5', 'hash'], ['SHA-1', 'hash'], ['SHA-256', 'hash'],
  ['SHA-384', 'hash'], ['SHA-512', 'hash'], ['Ed25519', 'signature'],
  ['X25519', 'key-agree'], ['ML-KEM', 'kem'], ['ML-DSA', 'signature'],
  ['SLH-DSA', 'signature'], ['HMAC', 'mac'], ['AES-GCM', 'ae'], ['AES-CBC', 'block-cipher'],
  ['DES', 'block-cipher'], ['3DES', 'block-cipher'], ['Blowfish', 'block-cipher'],
  ['RC4', 'stream-cipher'], ['ChaCha20', 'stream-cipher'], ['ChaCha20-Poly1305', 'ae'],
  ['AES-ECB', 'block-cipher'], ['AES-CTR', 'block-cipher'], ['AES-CCM', 'ae'],
  ['AES-CFB', 'block-cipher'], ['AES-OFB', 'block-cipher'],
  ['DSA', 'signature'], ['DH', 'key-agree'], ['PBKDF2', 'kdf'], ['HKDF', 'kdf'], ['scrypt', 'kdf'],
  ['SHA-224', 'hash'], ['SHA3-256', 'hash'], ['SHA3-512', 'hash']
]);

export function toCbom(report) {
  if (report?.schemaVersion !== '1.1' || !Array.isArray(report.operations)) {
    throw new Error('Expected a CryptoBridge 1.1 report');
  }
  const groups = new Map();
  let unresolved = 0;
  let unsigned = 0;
  const possibleCounts = new Map();
  let partiallyKnown = 0;
  for (const operation of report.operations) {
    if (operation?.confidence !== 'static-call' || typeof operation.file !== 'string') {
      throw new Error('Invalid operation evidence');
    }
    if (typeof operation.algorithm !== 'string' || !operation.algorithm) {
      unresolved++;
      if (operation.algorithm === null && Array.isArray(operation.possibleAlgorithms)) {
        for (const family of new Set(operation.possibleAlgorithms)) {
          if (typeof family !== 'string' || !family.length || family.length > 128) {
            throw new Error('Invalid possible algorithm evidence');
          }
          possibleCounts.set(family, (possibleCounts.get(family) ?? 0) + 1);
        }
        if (operation.possibleAlgorithmsIncomplete === true) partiallyKnown++;
      }
      continue;
    }
    const name = operation.algorithm;
    if (name === 'none') {
      unsigned++;
      continue;
    }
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
    const allowlistCount = operations.filter(item => item.algorithmRole === 'allowlist').length;
    if (allowlistCount) properties.push({ name: 'cryptobridge:allowlist-count', value: String(allowlistCount) });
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
      ...(unsigned ? [{ name: 'cryptobridge:unsigned-jose-evidence', value: String(unsigned) }] : []),
      ...(possibleCounts.size ? [
        { name: 'cryptobridge:possible-algorithm-counts', value: JSON.stringify(Object.fromEntries([...possibleCounts].sort(([a], [b]) => a < b ? -1 : a > b ? 1 : 0))) },
        { name: 'cryptobridge:partial-alternative-operations', value: String(partiallyKnown) }
      ] : []),
      { name: 'cryptobridge:coverage', value: report.coverage &&
        report.coverage.truncated === false &&
        Array.isArray(report.skipped) && !report.skipped.length &&
        Array.isArray(report.semanticSkipped) && !report.semanticSkipped.length &&
        Array.isArray(report.inventory?.warnings) && !report.inventory.warnings.length
        ? report.unsupportedFiles?.length || report.scopeExclusions?.some(item => item.reason !== 'infrastructure')
          ? 'partial: excluded or unsupported sources' : 'no reported read or parse errors'
        : 'incomplete or unknown' }
    ]
  };
}
