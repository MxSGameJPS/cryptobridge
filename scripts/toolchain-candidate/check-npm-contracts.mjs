// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 Saulo Pavanello
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { mkdtemp, mkdir, readdir, rm } from 'node:fs/promises';
import { createRequire } from 'node:module';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { spawnSync } from 'node:child_process';

const root = resolve(process.argv[2]);
const config = JSON.parse(readFileSync(new URL('./npm-inputs.json', import.meta.url)));
const require = createRequire(join(root, 'package.json'));
const Arborist = require('@npmcli/arborist');
const semver = require('semver');
const tree = await new Arborist({path: root}).loadActual();
assert.equal(tree.package.version, config.npm.variantVersion);
const overrides = new Map(config.declaredOverrides.map(entry => [entry.path, entry]));
let edges = 0;
let reviewed = 0;
let changed = 0;
for (const node of tree.inventory.values()) {
  assert.equal(node.extraneous, false, 'Unexpected extraneous package: '+node.location);
  const manifestPath = node.location ? node.location + '/package.json' : 'package.json';
  const expected = overrides.get(manifestPath);
  const candidate = node.package.cryptobridgeCandidate;
  assert.equal(Boolean(candidate), Boolean(expected), 'Unreviewed manifest adaptation');
  if (expected) {
    changed++;
    assert.equal(node.package.name, expected.name);
    assert.equal(node.package.version, expected.version);
    assert.equal(candidate.status, 'experimental-only');
    assert.equal(candidate.upstreamVersion, expected.upstreamVersion);
    assert.deepEqual(candidate.reviewedDependencyOverrides, expected.overrides);
    for (const [name, spec] of Object.entries(expected.overrides)) {
      const edge = node.edgesOut.get(name);
      assert.equal(edge.spec, spec.to);
      assert.equal(edge.to?.version, spec.to);
      assert.equal(edge.valid, true);
      assert.equal(semver.satisfies(edge.to.version, spec.from), false, 'Unnecessary override');
      reviewed++;
    }
  }
  for (const edge of node.edgesOut.values()) {
    if (edge.dev || (edge.optional && !edge.to)) continue;
    edges++;
    assert.equal(edge.valid, true, 'Invalid installed edge: '+node.location+' -> '+edge.name);
  }
}
assert.equal(changed, 11);
assert.equal(reviewed, 15);
assert.equal(tree.inventory.size, 143);
assert.equal(edges, 340);
assert.deepEqual([...tree.inventory.values()].filter(node=>node.package.name==='postcss-selector-parser').map(node=>node.version), ['7.1.8']);
for (const name of ['promzard','init-package-json','cssesc']) {
  assert.ok(![...tree.inventory.values()].some(node=>node.package.name===name), 'Removed package still present');
  assert.throws(()=>require.resolve(name), {code:'MODULE_NOT_FOUND'});
}
const home = await mkdtemp(join(tmpdir(), 'cb-npm-contracts-'));
try {
  const result = spawnSync(process.execPath, [join(root, 'bin/npm-cli.js'),
    'ls', '--prefix', root, '--omit=dev', '--all', '--json', '--offline'],
    {cwd: home, env: {PATH:'/usr/bin:/bin', HOME:home, LANG:'C.UTF-8',
     npm_config_cache:join(home,'cache'), npm_config_update_notifier:'false'},
     encoding:'utf8', timeout:60000, maxBuffer:4*1024*1024});
  assert.ifError(result.error);
  assert.equal(result.status, 0, result.stderr);
  const report = JSON.parse(result.stdout);
  assert.equal(report.version, config.npm.variantVersion);
  assert.deepEqual(report.problems ?? [], []);
  const query = spawnSync(process.execPath, [join(root, 'bin/npm-cli.js'),
    'query', '#postcss-selector-parser', '--prefix', root, '--json', '--offline'],
    {cwd: home, env: {PATH:'/usr/bin:/bin', HOME:home, LANG:'C.UTF-8',
     npm_config_cache:join(home,'cache'), npm_config_update_notifier:'false'},
     encoding:'utf8', timeout:60000, maxBuffer:4*1024*1024});
  assert.ifError(query.error);
  assert.equal(query.status, 0, query.stderr);
  assert.deepEqual(JSON.parse(query.stdout).map(item=>item.version), ['7.1.8']);
  const project = join(home, 'init-fixture');
  await mkdir(project);
  for (const command of ['init','create','innit']) {
    const init = spawnSync(process.execPath, [join(root, 'bin/npm-cli.js'), command, '--yes', '--offline'],
      {cwd: project, env: {PATH:'/usr/bin:/bin', HOME:home, LANG:'C.UTF-8',
        npm_config_cache:join(home,'cache'), npm_config_update_notifier:'false'},
        encoding:'utf8', timeout:60000, maxBuffer:4*1024*1024});
    assert.ifError(init.error);
    assert.notEqual(init.status, 0);
    assert.match(init.stderr,/npm init is disabled in the internal packaging candidate/);
    assert.deepEqual(await readdir(project), []);
  }

} finally {
  await rm(home, {recursive:true, force:true});
}
console.log(JSON.stringify({variant: config.npm.variantVersion, packages:tree.inventory.size,
  declaredOverrides:reviewed, adaptedManifests:changed, checkedEdges:edges, problems:[],removedPackages:['promzard','init-package-json','cssesc'],disabledAliasesChecked:3}));
