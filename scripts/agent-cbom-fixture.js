import assert from 'node:assert/strict';
import { exportRegisteredCbom } from '../packages/agents/cbom-export.js';

const result = exportRegisteredCbom({
  schemaVersion: '1.1', findings: [],
  operations: [
    { file: 'private.js', algorithm: 'AES-GCM', confidence: 'static-call', purpose: 'encryption',
      parameters: { parameterSetIdentifier: '256' } },
    { file: 'private.js', algorithm: 'ML-KEM', confidence: 'static-call', purpose: 'encapsulation',
      parameters: { parameterSetIdentifier: '768' } },
    { file: 'private.js', algorithm: null, confidence: 'static-call', possibleAlgorithms: ['RSA', 'ML-KEM'] }
  ],
  coverage: { truncated: false }, scopeExclusions: [], unsupportedFiles: [],
  skipped: [], semanticSkipped: [], lexicalSkipped: [], inventory: { warnings: [] }
});
assert.equal(result.status, 'available');
console.log(JSON.stringify(result.cbom, null, 2));
