import { isXmlText } from './xml-text.js';
import { coverageEvidence } from '../core/coverage-evidence.js';
import { staticParameterEvidence } from '../core/parameter-evidence.js';
import { countCallSites } from '../core/call-sites.js';
import { createHash } from 'node:crypto';
import manifest from '../../package.json' with { type: 'json' };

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
  ['AES', 'block-cipher'], ['Argon2d', 'kdf'], ['Argon2i', 'kdf'], ['Argon2id', 'kdf'],
  ['SHA-224', 'hash'], ['SHA3-256', 'hash'], ['SHA3-512', 'hash'], ['bcrypt', 'kdf'],
  ['ECDSA', 'signature'], ['ECDH', 'key-agree'], ['Schnorr', 'signature']
]);

const purposes = new Set(['hash', 'mac', 'signature', 'verification', 'signature-digest',
  'verification-digest', 'key-agreement', 'key-generation', 'key-import', 'key-export', 'key-derivation',
  'password-hashing', 'password-verification', 'salt-generation',
  'encryption', 'decryption', 'key-management', 'key-wrap', 'key-unwrap', 'encapsulation', 'decapsulation', 'private-key-operation', 'public-key-operation']);
const curves = new Map([['P-256', 'secp256r1'], ['P-384', 'secp384r1'], ['P-521', 'secp521r1'], ['secp256k1', 'secp256k1']]);

const sshpkCurves = new Map([['nistp256', 'secp256r1'], ['nistp384', 'secp384r1'], ['nistp521', 'secp521r1']]);

function parameters(operation) {
  const name = operation.algorithm;
  const { parameterSetIdentifier: value, curve } = staticParameterEvidence(operation) ?? {};
  const result = value === undefined ? {} : { parameterSetIdentifier: value };
  if (curves.has(name)) result.curve = curves.get(name);
  else if (curve) result.curve = curves.get(curve) ?? sshpkCurves.get(curve);
  const mode = /^AES-(GCM|CBC|ECB|CTR|CCM|CFB|OFB)$/.exec(name)?.[1];
  if (mode) result.mode = mode.toLowerCase();
  return result;
}

function sourceOccurrence(operation) {
  const file = operation.file;
  if (!file || file.length > 1024 || !file.isWellFormed() || /[\uFFFE\uFFFF]/u.test(file) || /[\\:\x00-\x1f]/.test(file) ||
      file.split('/').some(part => !part || part === '.' || part === '..')) return;
  const line = Number.isSafeInteger(operation.line) && operation.line > 0 ? operation.line : undefined;
  return { location: file, ...(line !== undefined ? { line } : {}) };
}

function sortedOccurrences(values) {
  return [...values].sort((a,b) => a.location < b.location ? -1 : a.location > b.location ? 1 : (a.line ?? 0) - (b.line ?? 0));
}

function occurrences(operations) {
  const seen = new Map();
  const coverage = { withLine: 0, fileOnly: 0, omitted: 0 };
  for (const operation of operations) {
    const occurrence = sourceOccurrence(operation);
    if (occurrence) {
      coverage[occurrence.line === undefined ? 'fileOnly' : 'withLine']++;
      seen.set(JSON.stringify([occurrence.location, occurrence.line]), occurrence);
    } else coverage.omitted++;
  }
  return { locations: sortedOccurrences(seen.values()), coverage };
}

function candidateComponents(counts) {
  const families = [...counts.keys()].filter(name => name !== 'none').sort();
  if (families.length > 256) return { components: [], status: 'omitted: candidate family limit exceeded' };
  const components = families.map(name => {
    const primitive = primitives.get(name);
    const known = parameters({ algorithm: name });
    const algorithmProperties = { ...(primitive ? { primitive } : {}), ...known };
    return {
      type: 'cryptographic-asset',
      'bom-ref': 'crypto-candidate:' + createHash('sha256').update(JSON.stringify(name)).digest('hex'),
      name,
      cryptoProperties: {
        assetType: 'algorithm',
        ...(Object.keys(algorithmProperties).length ? { algorithmProperties } : {})
      },
      properties: [
        { name: 'cryptobridge:evidence-kind', value: 'unresolved-candidate' },
        { name: 'cryptobridge:identity-resolution', value: 'possible-algorithm-family' },
        { name: 'cryptobridge:candidate-operation-count', value: String(counts.get(name)) }
      ]
    };
  });
  return { components, status: 'included: unresolved candidates only' };
}

export function toCbom(report, options = {}) {
  if (report?.schemaVersion !== '1.1' || !Array.isArray(report.operations)) {
    throw new Error('Expected a CryptoBridge 1.1 report');
  }
  if (options.includeLocations !== undefined && typeof options.includeLocations !== 'boolean') {
    throw new Error('Expected includeLocations to be boolean');
  }
  if (options.includeCandidateComponents !== undefined && typeof options.includeCandidateComponents !== 'boolean') {
    throw new Error('Expected includeCandidateComponents to be boolean');
  }
  const timestamp = options.timestamp;
  const serialNumber = options.serialNumber;
  if (timestamp !== undefined && (typeof timestamp !== 'string' || !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/.test(timestamp) || !Number.isFinite(Date.parse(timestamp)) || new Date(timestamp).toISOString() !== timestamp)) throw new Error('Invalid CBOM timestamp');
  if (serialNumber !== undefined && (typeof serialNumber !== 'string' || !/^urn:uuid:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(serialNumber))) throw new Error('Invalid CBOM serial number');
  const coverage = coverageEvidence(report);
  const groups = new Map();
  let unresolved = 0;
  let unsigned = 0;
  const unresolvedPurposes = new Map();
  const possibleCounts = new Map();
  let partiallyKnown = 0;
  const candidateGroups = new Map();
  let candidateGroupLimit = false;
  const candidateLocations = new Map();
  let candidateLocationCount = 0;
  let candidateLocationLimit = false;
  for (const operation of report.operations) {
    if (operation?.confidence !== 'static-call' || typeof operation.file !== 'string') {
      throw new Error('Invalid operation evidence');
    }
    const purpose = purposes.has(operation.purpose) ? operation.purpose : 'unknown';
    if (typeof operation.algorithm !== 'string' || !operation.algorithm) {
      unresolved++;
      unresolvedPurposes.set(purpose, (unresolvedPurposes.get(purpose) ?? 0) + 1);
      if (operation.algorithm === null && Array.isArray(operation.possibleAlgorithms)) {
        const families = [...new Set(operation.possibleAlgorithms)];
        for (const family of families) {
          if (!isXmlText(family) || !family.length || family.length > 128) {
            throw new Error('Invalid possible algorithm evidence');
          }
          possibleCounts.set(family, (possibleCounts.get(family) ?? 0) + 1);
        }
        const incomplete = operation.possibleAlgorithmsIncomplete === true;
        if (incomplete && families.length) partiallyKnown++;
        if (families.length && !candidateGroupLimit) {
          const role = operation.algorithmRole === 'allowlist' ? 'allowlist' : 'operation';
          const identity = JSON.stringify([purpose, role, families.sort(), incomplete]);
          if (families.length > 32 || (!candidateGroups.has(identity) && candidateGroups.size >= 256)) {
            candidateGroupLimit = true;
            candidateGroups.clear();
            candidateLocations.clear();
          } else {
            candidateGroups.set(identity, (candidateGroups.get(identity) ?? 0) + 1);
            if (options.includeLocations && !candidateLocationLimit) {
              const detail = candidateLocations.get(identity) ?? {
                occurrences: new Map(), coverage: { withLine: 0, fileOnly: 0, omitted: 0 }
              };
              candidateLocations.set(identity, detail);
              const occurrence = sourceOccurrence(operation);
              if (!occurrence) {
                detail.coverage.omitted++;
              } else {
                detail.coverage[occurrence.line === undefined ? 'fileOnly' : 'withLine']++;
                const key = JSON.stringify([occurrence.location, occurrence.line]);
                if (!detail.occurrences.has(key)) {
                  if (candidateLocationCount >= 256) {
                    candidateLocationLimit = true;
                    candidateLocations.clear();
                  } else {
                    detail.occurrences.set(key, occurrence);
                    candidateLocationCount++;
                  }
                }
              }
            }
          }
        }
      }
      continue;
    }
    const name = operation.algorithm;
    if (!isXmlText(name)) throw new Error('Invalid XML 1.0 algorithm evidence');
    if (name === 'none') {
      unsigned++;
      continue;
    }
    const known = parameters(operation);
    const role = operation.algorithmRole === 'allowlist' ? 'allowlist' : 'operation';
    const parameterEvidence = staticParameterEvidence(operation);
    const modulusLength = parameterEvidence?.modulusLength;
    const divisorLength = parameterEvidence?.divisorLength;
    const rsaPadding = parameterEvidence?.rsaPadding;
    const jweSuite = parameterEvidence?.jweSuite;
    const joseAlgorithm = parameterEvidence?.joseAlgorithm;
    const configuredHash = parameterEvidence?.configuredHash;
    const rsaScheme = parameterEvidence?.rsaScheme;
    const identity = modulusLength === undefined ? [name, known, purpose, role] : [name, known, purpose, role, modulusLength];
    if (jweSuite) identity.push(jweSuite);
    if (joseAlgorithm) identity.push(joseAlgorithm);
    if (configuredHash) identity.push(['configured-hash', configuredHash]);
    if (rsaScheme) identity.push(['rsa-scheme', rsaScheme]);
    if (divisorLength !== undefined) identity.push(['dsa-divisor-length-bits', divisorLength]);
    if (rsaPadding) identity.push(['rsa-padding', rsaPadding]);
    const key = JSON.stringify(identity);
    const group = groups.get(key) ?? { name, known, purpose, role, modulusLength, jweSuite, joseAlgorithm, configuredHash, rsaScheme, divisorLength, rsaPadding, operations: [] };
    group.operations.push(operation);
    groups.set(key, group);
  }
  const components = [...groups.keys()].sort().map(key => {
    const { name, known, purpose, role, modulusLength, jweSuite, joseAlgorithm, configuredHash, rsaScheme, divisorLength, rsaPadding, operations } = groups.get(key);
    const properties = [
      { name: 'cryptobridge:evidence-kind', value: 'static-call' },
      { name: 'cryptobridge:identity-resolution', value: 'algorithm-family-and-known-context' },
      { name: 'cryptobridge:occurrence-count', value: String(operations.length) },
      ...(purpose !== 'unknown' ? [{ name: 'cryptobridge:purpose', value: purpose }] : [])
    ];
    if (modulusLength !== undefined) properties.push({ name: name === 'DSA' ? 'cryptobridge:dsa-modulus-length-bits' : 'cryptobridge:rsa-modulus-length-bits', value: String(modulusLength) });
    if (divisorLength !== undefined) properties.push({ name: 'cryptobridge:dsa-divisor-length-bits', value: String(divisorLength) });
    if (rsaPadding) properties.push({ name: 'cryptobridge:rsa-padding', value: rsaPadding });
    if (jweSuite) properties.push({ name: 'cryptobridge:jwe-suite', value: jweSuite });
    if (joseAlgorithm) properties.push({ name: 'cryptobridge:jose-algorithm', value: joseAlgorithm });
    if (configuredHash) properties.push({ name: 'cryptobridge:configured-hash', value: configuredHash });
    if (rsaScheme) properties.push({ name: 'cryptobridge:rsa-scheme', value: rsaScheme });
    if (role === 'allowlist') properties.push({ name: 'cryptobridge:allowlist-count', value: String(operations.length) });
    let primitive = name === 'bcrypt' && purpose === 'salt-generation' ? undefined : primitives.get(name);
    if (name === 'RSA' || curves.has(name)) {
      if (['signature', 'verification'].includes(purpose)) primitive = 'signature';
      else if (curves.has(name) && purpose === 'key-agreement') primitive = 'key-agree';
      else if (name === 'RSA' && ['encryption', 'decryption', 'key-management', 'key-wrap', 'key-unwrap'].includes(purpose)) primitive = 'pke';
    }
    const algorithmProperties = { ...(primitive ? { primitive } : {}), ...known };
    const { locations, coverage: locationCoverage } = options.includeLocations ? occurrences(operations) : { locations: [] };
    if (locationCoverage) {
      properties.push({ name: 'cryptobridge:location-coverage', value: JSON.stringify(locationCoverage) });
      if (locationCoverage.omitted) properties.push({ name: 'cryptobridge:omitted-location-count', value: String(locationCoverage.omitted) });
    }
    return {
      type: 'cryptographic-asset',
      'bom-ref': 'crypto:' + createHash('sha256').update(key).digest('hex'),
      name,
      cryptoProperties: {
        assetType: 'algorithm',
        ...(Object.keys(algorithmProperties).length ? { algorithmProperties } : {})
      },
      properties,
      ...(locations.length ? { evidence: { occurrences: locations } } : {})
    };
  });
  const projection = options.includeCandidateComponents ? candidateComponents(possibleCounts) : undefined;
  return {
    bomFormat: 'CycloneDX',
    specVersion: '1.6',
    version: 1,
    ...(serialNumber ? { serialNumber } : {}),
    metadata: { ...(timestamp ? { timestamp } : {}), tools: { components: [{ type: 'application', name: 'CryptoBridge', version: manifest.version }] } },
    components: projection ? [...components, ...projection.components] : components,
    properties: [
      ...(projection ? [{ name: 'cryptobridge:candidate-components', value: projection.status }] : []),
      { name: 'cryptobridge:scope', value: 'partial static discovery; not a complete cryptographic inventory' },
      { name: 'cryptobridge:static-operations', value: String(report.operations.length) },
      ...(report.operations.some(item => item.part !== undefined)
        ? [{ name: 'cryptobridge:static-call-sites', value: String(countCallSites(report.operations)) }] : []),
      { name: 'cryptobridge:resolved-operations', value: String(report.operations.length - unresolved) },
      { name: 'cryptobridge:algorithm-coverage', value: unresolved ? 'unresolved operations retained' : 'no reported unresolved operations' },
      { name: 'cryptobridge:unresolved-operations', value: String(unresolved) },
      ...(unresolvedPurposes.size ? [{ name: 'cryptobridge:unresolved-by-purpose', value: JSON.stringify(Object.fromEntries([...unresolvedPurposes].sort())) }] : []),
      ...(Array.isArray(report.findings) ? [{ name: 'cryptobridge:lexical-findings', value: String(report.findings.length) }] : []),
      ...(typeof report.scannerBuild === 'string' && /^[a-f0-9]{64}$/.test(report.scannerBuild)
        ? [{ name: 'cryptobridge:scanner-build', value: report.scannerBuild }] : []),
      ...(typeof report.scannerVersion === 'string' && /^[A-Za-z0-9._-]{1,64}$/.test(report.scannerVersion) ? [{ name: 'cryptobridge:scanner-version', value: report.scannerVersion }] : []),
      ...(typeof report.policyVersion === 'string' && /^[A-Za-z0-9._-]{1,64}$/.test(report.policyVersion)
        ? [{ name: 'cryptobridge:policy-version', value: report.policyVersion }] : []),
      ...(typeof report.policySha256 === 'string' && /^[a-f0-9]{64}$/.test(report.policySha256)
        ? [{ name: 'cryptobridge:policy-sha256', value: report.policySha256 }] : []),
      ...(unsigned ? [{ name: 'cryptobridge:unsigned-jose-evidence', value: String(unsigned) }] : []),
      ...(possibleCounts.size ? [
        { name: 'cryptobridge:possible-algorithm-counts', value: JSON.stringify(Object.fromEntries([...possibleCounts].sort(([a], [b]) => a < b ? -1 : a > b ? 1 : 0))) },
        { name: 'cryptobridge:partial-alternative-operations', value: String(partiallyKnown) }
      ] : []),
      ...(candidateGroupLimit ? [
        { name: 'cryptobridge:candidate-group-detail', value: 'omitted: group or family limit exceeded' }
      ] : candidateGroups.size ? [
        { name: 'cryptobridge:candidate-groups', value: JSON.stringify([...candidateGroups.keys()].sort().map(key => {
          const [purpose, role, possibleAlgorithms, incomplete] = JSON.parse(key);
          const detail = candidateLocations.get(key);
          return { purpose, role, possibleAlgorithms, incomplete, count: candidateGroups.get(key),
            ...(detail ? { locationCoverage: detail.coverage } : {}),
            ...(detail?.occurrences.size ? { occurrences: sortedOccurrences(detail.occurrences.values()) } : {}) };
        })) }
      ] : []),
      ...(!candidateGroupLimit && candidateLocationLimit ? [
        { name: 'cryptobridge:candidate-location-detail', value: 'omitted: location limit exceeded' }
      ] : []),
      ...(coverage.publicSpkiLimited ? [{ name: 'cryptobridge:analysis-limit', value: 'public-spki' }] : []),
      { name: 'cryptobridge:coverage', value: !coverage.analysisIncomplete &&
        Array.isArray(report.skipped) && Array.isArray(report.semanticSkipped) &&
        Array.isArray(report.inventory?.warnings)
        ? coverage.scopeLimited
          ? 'partial: excluded or unsupported sources' : 'no reported read or parse errors'
        : 'incomplete or unknown' }
    ]
  };
}
