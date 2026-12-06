import test from 'node:test';
import assert from 'node:assert/strict';
import { dependencyGraph, traceDependencies } from '../packages/inventory/graph.js';

test('resolves nested and hoisted dependencies without loading packages', () => {
  const graph = dependencyGraph({ lockfileVersion: 3, packages: {
    '': { dependencies: { service: '1', jose: '2' } },
    'node_modules/service': { dependencies: { jose: '1', utility: '1' } },
    'node_modules/service/node_modules/jose': {},
    'node_modules/jose': {},
    'node_modules/utility': { dependencies: { service: '1' } }
  } });
  assert.ok(graph.edges.some(e => e.from === 'node_modules/service' && e.to === 'node_modules/service/node_modules/jose'));
  assert.ok(graph.edges.some(e => e.from === 'node_modules/service' && e.to === 'node_modules/utility'));
  assert.deepEqual(traceDependencies(graph, ['node_modules/service/node_modules/jose'])[0].path,
    ['', 'node_modules/service', 'node_modules/service/node_modules/jose']);
  assert.equal(graph.unresolved.length, 0);
});

test('peer dependency resolution uses the consumer parent', () => {
  const graph = dependencyGraph({ lockfileVersion: 3, packages: {
    '': { dependencies: { a: '1', jose: '1' } },
    'node_modules/a': { peerDependencies: { jose: '1' } },
    'node_modules/a/node_modules/jose': {},
    'node_modules/jose': {}
  } });
  assert.ok(graph.edges.some(e => e.from === 'node_modules/a' && e.to === 'node_modules/jose'));
});

test('reports missing and linked packages without inventing paths', () => {
  const graph = dependencyGraph({ lockfileVersion: 3, packages: {
    '': { dependencies: { missing: '1', workspace: '*' } },
    'node_modules/workspace': { link: true, resolved: 'packages/workspace' },
    'packages/workspace': {}
  } });
  assert.equal(graph.unresolved.length, 2);
  assert.equal(graph.unsupported.length, 2);
  assert.equal(traceDependencies(graph, ['node_modules/workspace'])[0].reachable, false);
});
