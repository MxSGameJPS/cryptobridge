import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, writeFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { yarnModernPackages } from '../packages/inventory/yarn-modern.js';
import { inventory } from '../packages/inventory/index.js';
import { migrationWorklist } from '../packages/migration/evidence.js';

const header = '__metadata:\n  version: 8\n  cacheKey: 10\n\n';
const known = new Set(['jose', '@noble/hashes']);
const record = '"jose@npm:^5.0.0, jose@npm:~5.1.0":\n  version: 5.1.2\n  resolution: "jose@npm:5.1.2"\n  dependencies:\n    "@noble/hashes": "npm:^1.0.0"\n  checksum: private-test\n  languageName: node\n  linkType: hard\n';
const scoped = '"@noble/hashes@npm:^1.0.0":\n  version: 1.2.3\n  resolution: "@noble/hashes@npm:1.2.3"\n  languageName: node\n  linkType: hard\n';

test('Yarn Modern v8 extracts matching npm resolution evidence with bounded provenance', () => {
  const result = yarnModernPackages((header + record + scoped).replace(/\n/g, '\r\n'), known);
  assert.deepEqual(result.map(({ name, version }) => [name, version]), [['@noble/hashes', '1.2.3'], ['jose', '5.1.2']]);
  assert.ok(result.every(item => item.file === 'yarn.lock' && item.status === 'review-usage'));
  assert.doesNotMatch(JSON.stringify(result), /private-test|npm:/);
});

test('Yarn Modern rejects mismatched identities, unsupported protocols and ambiguous metadata', () => {
  for (const body of [
    record.replace('resolution: "jose@npm:5.1.2"', 'resolution: "other@npm:5.1.2"'),
    record.replace('resolution: "jose@npm:5.1.2"', 'resolution: "jose@npm:5.1.3"'),
    record.replace('jose@npm:^5.0.0', 'jose@npm:other@5.0.0'),
    record.replace('jose@npm:^5.0.0', 'jose@workspace:*'),
    record.replace('jose@npm:^5.0.0', 'jose@virtual:secret#npm:5.0.0'),
    record.replace('linkType: hard', 'linkType: soft'),
    record.replace('languageName: node', 'languageName: unknown'),
    record.replace('version: 5.1.2', 'version: 5.1.2\n  version: 5.1.2'),
    record.replace('checksum: private-test', 'checksum: private-test\n    unexpected: value')
  ]) assert.deepEqual(yarnModernPackages(header + body, known), [], body);
  assert.equal(yarnModernPackages(header.replace('version: 8', 'version: 6') + record, known), undefined);
  assert.equal(yarnModernPackages(header + record + '---\n' + record, known), undefined);
  assert.throws(() => yarnModernPackages(header + record + record, known), /Duplicate/);
  assert.throws(() => yarnModernPackages(header + 'x'.repeat(8193), known), /limit/);
});

test('Yarn Modern evidence is partial and separate from installation graph', async () => {
  const root = await mkdtemp(join(tmpdir(), 'cryptobridge-yarn-modern-'));
  try {
    await writeFile(join(root, 'package.json'), '{}');
    await writeFile(join(root, 'yarn.lock'), header + record + scoped);
    const result = await inventory(root);
    assert.deepEqual(result.lockfiles, [{ file: 'yarn.lock', status: 'partial' }]);
    assert.equal(result.graph, null);
    assert.deepEqual(result.resolved, []);
    assert.equal(result.lockfilePackages.length, 2);
    assert.ok(result.warnings.includes('Yarn Modern v8 lockfile evidence and selector traces only; installed dependency graph unavailable'));
    const plan = migrationWorklist({ inventory: result, coverage: { truncated: false } });
    assert.equal(plan.incomplete, true);
    assert.equal(plan.lockfilePackages.length, 2);
  } finally {
    await rm(root, { recursive: true, force: true });
  }
});
