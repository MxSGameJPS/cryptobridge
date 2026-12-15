import { test } from 'node:test';
import assert from 'node:assert/strict';
import { performance } from 'node:perf_hooks';
import { pnpmTraces } from '../packages/inventory/pnpm-v9-graph.js';
import { lexicalFindings } from '../packages/scanner/lexical.js';
import { rules } from '../packages/scanner/rules.js';
import { pnpmV9Packages } from '../packages/inventory/pnpm-v9.js';
import { readYarnModern } from '../packages/inventory/yarn-modern.js';

const manifest = { name: 'fixture', version: '1.0.0', dependencies: { jose: '^5.0.0' } };
const known = new Set(['jose']);

function lockfile(records, metadata) {
  const names = Array.from({ length: records }, (_, index) => '  p' + index + '@1.0.0:');
  return "lockfileVersion: '9.0'\n\nimporters:\n\n  .:\n    dependencies:\n      jose:\n        specifier: ^5.0.0\n" +
    "        version: 5.2.0\n\npackages:\n\n  jose@5.2.0:\n    resolution: {integrity: sha512-x}\n\n" +
    names.map(name => name + '\n' + metadata + '\n').join('') +
    '\nsnapshots:\n\n  jose@5.2.0: {}\n' + names.map(name => name + ' {}\n').join('');
}

function elapsed(action) {
  const start = performance.now();
  action();
  return performance.now() - start;
}

test('pnpm graph parsing stays bounded for hostile separators within the accepted line limit', () => {
  const hostile = '    a' + ': '.repeat(4000) + '\u2028';
  assert.ok(hostile.length <= 8192);
  let graph;
  const duration = elapsed(() => { graph = pnpmTraces(lockfile(200, hostile), manifest, known); });
  // The replaced expression needed more than eight seconds for this input on the measured machine.
  assert.ok(duration < 3000, 'elapsed ms: ' + duration);
  assert.ok(graph);
});

test('pnpm mapping keeps first-separator, value and rejection behavior', () => {
  const trace = metadata => JSON.stringify(pnpmTraces(lockfile(1, metadata), manifest, known));
  const valid = trace('    hasBin: true');
  assert.equal(trace("    deprecated: 'a: b'"), valid);
  assert.equal(trace('    url:x: value'), trace('    a b: value'));
  assert.notEqual(trace('    engines: {node: x}'), valid);
  assert.notEqual(trace('    missing-separator'), valid);
  assert.notEqual(trace('    key: a\u2028b'), valid);
});

const prefixes = ['', 'alg', "alg' :", 'SLH-DSA-', 'ML-KEM-', 'DES-EDE3-', 'SHA-'];
const pumps = [' ', '\t', '-', '1', 'a-', 'alg ', 'SLH-DSA-', 'ML-KEM-1', '"', ':'];
const suffixes = ['', '!', '_', ': "non'];

function* attacks(length) {
  for (const prefix of prefixes) for (const pump of pumps) for (const suffix of suffixes) {
    yield (prefix + pump.repeat(Math.ceil(length / pump.length))).slice(0, length - suffix.length) + suffix;
  }
}

test('lexical rules stay bounded on one line at the source file limit', () => {
  for (const text of [...attacks(1024 * 1024)].filter((_, index) => index % 7 === 0)) {
    const duration = elapsed(() => lexicalFindings('a.js', text, 2000, 'source'));
    assert.ok(duration < 3000, 'elapsed ms: ' + duration);
  }
});

test('anchored literal rules stay bounded at the accepted literal limit', () => {
  const inputs = [...attacks(1024)];
  const duration = elapsed(() => {
    for (const { pattern } of rules) {
      const exact = new RegExp('^(?:' + pattern.source + ')$', pattern.flags);
      for (const text of inputs) { exact.test(text); pattern.test(text); }
    }
  });
  assert.ok(duration < 5000, 'elapsed ms: ' + duration);
});

function modernLock(lines) {
  return '__metadata:\n  version: 8\n\n"jose@npm:^5.0.0":\n  version: 5.2.0\n  resolution: "jose@npm:5.2.0"\n' +
    '  languageName: node\n  linkType: hard\n' + lines;
}

test('Yarn Modern parsing stays bounded for hostile blanks within the accepted line limit', () => {
  const blanks = ' '.repeat(8170) + '\u2028\n';
  for (const lines of [('  a:' + blanks).repeat(200), '  dependencies:\n' + ('    a:' + blanks).repeat(600)]) {
    let parsed;
    const duration = elapsed(() => { parsed = readYarnModern(modernLock(lines), known); });
    assert.ok(duration < 3000, 'elapsed ms: ' + duration);
    assert.ok(parsed);
  }
});

test('Yarn Modern parsing keeps field, dependency and rejection behavior', () => {
  const parse = lines => readYarnModern(modernLock(lines), known);
  const entry = parse('  dependencies:\n    "@scope/a":   "npm:^1.0.0"\n    b: npm:2.0.0\n').entries[0];
  assert.deepEqual(entry.dependencies, ['@scope/a@npm:^1.0.0', 'b@npm:2.0.0']);
  assert.equal(entry.graphInvalid, false);
  assert.equal(parse('  checksum:     abc  \n').entries[0].fields.checksum, 'abc');
  assert.equal(parse('  checksum: a\u2028b\n').unsupportedRecords, 1);
  assert.deepEqual(parse('  dependencies:\n    b:   \n').entries[0].dependencies, [null]);
});

test('pnpm section values keep blank handling without quadratic matching', () => {
  const source = value => "lockfileVersion:" + value + "\n\npackages:\n\n  jose@5.2.0:\n    resolution: {}\n";
  assert.equal(pnpmV9Packages(source(" \t '9.0'  "), known).length, 1);
  assert.equal(pnpmV9Packages(source(' '.repeat(8100) + '\u2028'), known), undefined);
});
