import { toCbom } from '../packages/reports/cbom.js';
import { toCbomXml } from '../packages/reports/cbom-xml.js';

const algorithms = ['MD5', 'SHA-1', 'SHA-256', 'SHA-384', 'SHA-512', 'Ed25519',
  'X25519', 'ML-KEM', 'ML-DSA', 'SLH-DSA', 'HMAC', 'AES-GCM', 'AES-CBC', 'P-256', 'RSA', null];
const operations = algorithms.map(algorithm => ({
  file: 'fixture.js', line: 1, algorithm, confidence: 'static-call'
}));
operations.push(
  { file: 'src/a.js', line: 2, algorithm: 'AES-GCM', confidence: 'static-call', purpose: 'encryption', parameters: { parameterSetIdentifier: '128' } },
  { file: 'src/a.js', line: 3, algorithm: 'AES-GCM', confidence: 'static-call', purpose: 'encryption', parameters: { parameterSetIdentifier: '256' } },
  { file: 'src/b.js', line: 4, algorithm: 'RSA', confidence: 'static-call', purpose: 'signature' },
  { file: 'src/b.js', line: 5, algorithm: 'RSA', confidence: 'static-call', purpose: 'encryption' },
  { file: 'src/b.js', line: 6, algorithm: 'P-256', confidence: 'static-call', purpose: 'key-agreement' },
  { file: 'src/b.js', line: 7, algorithm: 'RSA', confidence: 'static-call', purpose: 'key-generation', parameters: { modulusLength: 2048 } },
  { file: 'src/b.js', line: 8, algorithm: 'RSA', confidence: 'static-call', purpose: 'key-generation', parameters: { modulusLength: 3072 } }
);
operations.push(
  { file: 'fixture.js', line: 1, algorithm: 'SHA-256', confidence: 'static-call' },
  { file: 'fixture.js', algorithm: 'SHA-256', confidence: 'static-call' },
  { file: '../private.js', line: 1, algorithm: 'SHA-256', confidence: 'static-call' }
);
const candidate = (file, line, purpose = 'signature', extra = {}) => ({
  file, line, algorithm: null, confidence: 'static-call', purpose,
  possibleAlgorithms: ['Ed25519', 'ML-DSA'], possibleAlgorithmsIncomplete: true, ...extra
});
operations.push(
  candidate('src/a&b.js', 9),
  candidate('src/a&b.js', 9),
  candidate('src/a&b.js', undefined),
  candidate('../private.js', 1),
  candidate('src/b.js', 10, 'verification', { algorithmRole: 'allowlist', possibleAlgorithmsIncomplete: false }),
  candidate('src/c.js', 11, 'encapsulation', { possibleAlgorithms: ['ML-KEM'] })
);
const options = { includeLocations: true, includeCandidateComponents: process.argv.includes('--include-candidate-components'), serialNumber: 'urn:uuid:01343282-efec-4e9b-8dd4-8febf3484f31', timestamp: '2026-01-01T00:00:00.000Z' };
const report = {
  schemaVersion: '1.1', operations, coverage: { truncated: false },
  skipped: [], semanticSkipped: [], inventory: { warnings: [] }
};
if (process.argv.includes('--xml')) process.stdout.write(toCbomXml(report, options));
else console.log(JSON.stringify(toCbom(report, options), null, 2));
