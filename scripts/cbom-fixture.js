import { toCbom } from '../packages/reports/cbom.js';

// Exercise every emitted primitive, including the ambiguous family cases.
const algorithms = ['MD5', 'SHA-1', 'SHA-256', 'SHA-384', 'SHA-512', 'Ed25519',
  'X25519', 'ML-KEM', 'ML-DSA', 'SLH-DSA', 'HMAC', 'AES-GCM', 'AES-CBC', 'P-256', 'RSA', null];
const operations = algorithms.map(algorithm => ({
  file: 'fixture.js', algorithm, confidence: 'static-call'
}));
const report = {
  schemaVersion: '1.1', operations, coverage: { truncated: false },
  skipped: [], semanticSkipped: [], inventory: { warnings: [] }
};
console.log(JSON.stringify(toCbom(report), null, 2));
