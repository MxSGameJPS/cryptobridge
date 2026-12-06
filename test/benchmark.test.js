import { test } from 'node:test';
import assert from 'node:assert/strict';
import { benchmark } from '../packages/laboratory/benchmark.js';

test('benchmark retains samples, rotates suite order and summarizes every operation', () => {
  const report = benchmark({
    iterations: 3, warmup: 1, rounds: 2, messageBytes: 64,
    suites: ['ed25519', 'ecdsa-p256-sha256']
  });
  assert.equal(report.schemaVersion, '1.0');
  assert.equal(report.config.messageBytes, 64);
  assert.equal(report.environment.node, process.version);
  assert.equal(report.results.length, 2);
  for (const suite of report.results) {
    assert.equal(suite.status, 'passed');
    assert.equal(suite.rounds.length, 2);
    for (const round of suite.rounds) {
      assert.equal(round.samples.length, 3);
      assert.ok(round.wallMs >= 0);
      assert.ok(round.cpuMicros.user >= 0 && round.cpuMicros.system >= 0);
      assert.ok(round.rssBeforeBytes > 0 && round.rssAfterBytes > 0);
    }
    for (const metric of ['generate', 'sign', 'verify']) {
      const stats = suite.timingsMs[metric];
      assert.equal(stats.count, 6);
      assert.ok(stats.min >= 0 && stats.min <= stats.median && stats.median <= stats.max);
      assert.ok(stats.p95 >= stats.min && stats.p95 <= stats.max);
      assert.ok(Number.isFinite(stats.mean));
    }
    assert.ok(suite.outputBytes.min > 0);
  }
  assert.deepEqual(report.results.map(suite => suite.rounds.map(round => round.order)), [[1, 2], [2, 1]]);
});

test('benchmark rejects invalid workloads and unknown suites', () => {
  for (const settings of [
    { iterations: 0 }, { iterations: 1001 }, { warmup: -1 }, { rounds: 1.5 },
    { messageBytes: 1048577 }, { suites: [] }, { suites: ['unknown'] },
    { suites: ['ed25519', 'ed25519'] }
  ]) assert.throws(() => benchmark(settings));
});

test('benchmark measures native KEM operations or reports runtime unavailability', () => {
  const result = benchmark({ iterations: 2, warmup: 1, rounds: 1, suites: ['ml-kem-768'] }).results[0];
  if (Number(process.versions.node.split('.')[0]) === 24) {
    assert.equal(result.status, 'passed');
    assert.equal(result.timingsMs.generate.count, 2);
    assert.equal(result.timingsMs.encapsulate.count, 2);
    assert.equal(result.timingsMs.decapsulate.count, 2);
    assert.deepEqual(result.outputBytes, { min: 1088, max: 1088 });
  } else if (result.status !== 'passed') {
    assert.equal(result.status, 'unavailable-or-error');
    assert.ok(result.error);
  }
});
