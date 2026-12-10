import { test } from 'node:test';
import assert from 'node:assert/strict';
import { analyzeSource } from '../packages/scanner/semantic.js';
import { evaluate, policy } from '../packages/policy/index.js';
import { parsePolicySource } from '../packages/policy/custom.js';
import { toCbom } from '../packages/reports/cbom.js';
import { toCbomXml } from '../packages/reports/cbom-xml.js';
import { exportRegisteredCbom } from '../packages/agents/cbom-export.js';
import { validateCbomResponse } from '../packages/agents/cbom-response.js';
import { summarizePolicyCheck } from '../packages/agents/policy-check.js';

function operations(source) {
  const result = analyzeSource('private-source.mjs', "import * as c from 'node:crypto';\n" + source);
  assert.equal(result.status, 'parsed');
  return result.operations;
}

test('N-10 R-27 resolves native createHash aliases without asserting a signature scheme', () => {
  const result = operations("c.createHash('RSA-MD5'); c.createHash('md5WithRSAEncryption'); c.createHash('sha1WithRSAEncryption');");
  assert.deepEqual(result.map(item => item.algorithm), ['MD5', 'MD5', 'SHA-1']);
  assert.ok(result.every(item => item.purpose === 'hash' && !item.parameters));
  assert.ok(evaluate(result).every(item => item.status === 'review'));
  const custom = parsePolicySource('{"version":"fixture","statuses":{"MD5":"blocked","SHA-1":"blocked"}}');
  assert.ok(evaluate(result, custom).every(item => item.status === 'blocked'));
});

test('N-10 distinguishes secp256k1 from P-256 in native curve evidence', () => {
  const result = operations([
    "c.generateKeyPairSync('ec', { namedCurve: 'secp256k1' });",
    "c.createECDH('secp256k1');",
    "c.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });",
    "c.createECDH('secp256r1');",
    "c.generateKeyPairSync('secp256k1');",
    "c.createHash('secp256k1');",
    "crypto.subtle.generateKey({name:'ECDSA',namedCurve:'secp256k1'}, false, usages);"
  ].join('\n'));
  assert.deepEqual(result.map(item => item.algorithm), ['secp256k1','secp256k1','P-256','P-256',null,null,null]);
  const assessed = evaluate(result);
  assert.equal(policy.version, '0.6.1');
  assert.equal(assessed[0].status, 'review');
  const custom = parsePolicySource('{"version":"fixture","statuses":{"secp256k1":"blocked"}}');
  assert.equal(evaluate(result, custom)[0].status, 'blocked');
  assert.equal(evaluate(result, custom)[2].status, 'review');
  const report = { schemaVersion: '1.1', policyVersion: policy.version, policyBaseVersion: policy.version,
    policySha256: null, operations: assessed.slice(0,4), findings: [], coverage: { truncated: false },
    scopeExclusions: [], unsupportedFiles: [], skipped: [], semanticSkipped: [], lexicalSkipped: [], inventory: { warnings: [] } };
  const bom = toCbom(report);
  assert.equal(bom.components.length, 4);
  assert.equal(new Set(bom.components.map(item => item['bom-ref'])).size, 4);
  for (const item of bom.components) {
    const curve = item.cryptoProperties.algorithmProperties.curve;
    assert.equal(curve, item.name === 'secp256k1' ? 'secp256k1' : 'secp256r1');
  }
  assert.match(toCbomXml(report), /<curve>secp256k1<\/curve>/);
  const minimized = exportRegisteredCbom({ ...report, operations: report.operations.slice(0,2) });
  assert.equal(minimized.status, 'available');
  assert.deepEqual(validateCbomResponse(minimized), minimized);
  assert.doesNotMatch(JSON.stringify(minimized), /private-source/);
  assert.equal(summarizePolicyCheck(report).reportedPolicyMatches, true);
  assert.equal(summarizePolicyCheck({...report, policyVersion:'0.6.0',policyBaseVersion:'0.6.0'}).reportedPolicyMatches, false);
});
