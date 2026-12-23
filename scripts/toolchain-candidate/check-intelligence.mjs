// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 Saulo Pavanello
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { spawnSync } from 'node:child_process';
import { evaluateBatch, mergeFindings, queries, supplementalFindings, npmCandidateEntries, pythonCandidateEntries, readPythonCandidate, classifyFindings } from '../check-dependency-intelligence.js';

const [kind, input] = process.argv.slice(2);
let entries;
if (kind === 'npm') {
  entries = npmCandidateEntries(JSON.parse(readFileSync(input,'utf8')),
    JSON.parse(readFileSync(new URL('./npm-inputs.json',import.meta.url))));
} else if (kind === 'python') {
  entries = pythonCandidateEntries(readPythonCandidate(input),
    readFileSync(new URL('../../.github/semgrep-requirements.txt',import.meta.url),'utf8'));
} else {
  throw new Error('Expected npm inventory or Python interpreter');
}
const upstreamAliases=entries.filter(e=>e.source.startsWith('upstream-')).map(({package:p,version})=>({package:p,version}));
const historical = kind === 'npm'
  ? [{package:{ecosystem:'npm',name:'promzard'},version:'4.0.0'},
    {package:{ecosystem:'npm',name:'postcss-selector-parser'},version:'7.1.6'}]
  : [];
const items = queries([...entries,...historical]);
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
const {blocking, historicalInputFindings} = classifyFindings(merged, entries, historical);
console.log(JSON.stringify({scope: 'experimental toolchain only', queried: items.length, upstreamAliases,
  outcome: blocking.length ? 'blocked' : 'no-known-advisories', findings: blocking, historicalInputFindings}, null, 2));
process.exitCode = blocking.length ? 1 : 0;
