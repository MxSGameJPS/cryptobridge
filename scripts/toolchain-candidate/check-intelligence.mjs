// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 Saulo Pavanello
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { spawnSync } from 'node:child_process';
import { evaluateBatch, mergeFindings, queries, supplementalFindings } from '../check-dependency-intelligence.js';

const [kind, input] = process.argv.slice(2);
let entries;
if (kind === 'npm') {
  const report = JSON.parse(readFileSync(input, 'utf8'));
  const config = JSON.parse(readFileSync(new URL('./npm-inputs.json', import.meta.url)));
  assert.equal(report.status, 'experimental-only');
  assert.deepEqual(report.tree, config.expectedTree);
  entries = report.identities.map(({name, version}) => ({
    package: {ecosystem: 'npm', name}, version
  }));
} else if (kind === 'python') {
  const result = spawnSync(input, ['-I', '-c',
    'import importlib.metadata as m,json;print(json.dumps([[d.metadata["Name"],d.version] for d in m.distributions()]))'],
    {encoding: 'utf8', timeout: 15000, maxBuffer: 1024 * 1024});
  assert.equal(result.status, 0);
  entries = JSON.parse(result.stdout).map(([name, version]) => ({
    package: {ecosystem: 'PyPI', name: name.toLowerCase().replace(/[-_.]+/g, '-')}, version
  }));
} else {
  throw new Error('Expected npm inventory or Python interpreter');
}
const items = queries(entries);
assert.ok(items.length > 0 && items.length <= 2000);
for (const {package: p, version} of items) {
  assert.match(p.name, /^(?:@[a-z0-9._-]+\/)?[a-z0-9._-]+$/);
  assert.match(version, /^[0-9][0-9A-Za-z.!+_-]{0,100}$/);
}
const findings = [];
for (let i = 0; i < items.length; i += 50) {
  const batch = items.slice(i, i + 50);
  const response = spawnSync('curl', ['--fail', '--silent', '--show-error', '--max-time', '30',
    '--max-filesize', String(2 * 1024 * 1024), '--proto', '=https', '-H', 'Content-Type: application/json',
    '--data-binary', '@-', 'https://api.osv.dev/v1/querybatch'],
    {input: JSON.stringify({queries: batch}), encoding: 'utf8', timeout: 35000, maxBuffer: 2 * 1024 * 1024});
  assert.equal(response.status, 0, 'OSV request did not succeed');
  findings.push(...evaluateBatch(batch, JSON.parse(response.stdout)));
}
const merged = mergeFindings(findings, supplementalFindings(items));
console.log(JSON.stringify({scope: 'experimental toolchain only', queried: items.length,
  outcome: merged.length ? 'blocked' : 'no-known-advisories', findings: merged}, null, 2));
process.exitCode = merged.length ? 1 : 0;
