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

test('benchmark snapshots indexed suite selection without trusting iterators or inherited entries', () => {
  const suites = ['ed25519'];
  suites[Symbol.iterator] = function* () { yield 'ml-kem-768'; };
  suites.map = () => { throw new Error('Unexpected caller map'); };
  const report = benchmark({ suites, iterations: 1, warmup: 0, rounds: 1 });
  assert.deepEqual(report.config.suites, ['ed25519']);
  assert.deepEqual(report.results.map(result => result.id), ['ed25519']);
  assert.equal(report.results[0].status, 'passed');

  const changing = ['ed25519'];
  let reads = 0;
  Object.defineProperty(changing, 0, {
    get() { return ++reads === 1 ? 'ed25519' : 'ml-kem-768'; }
  });
  const captured = benchmark({ suites: changing, iterations: 1, warmup: 0, rounds: 1 });
  assert.equal(reads, 1);
  assert.deepEqual(captured.config.suites, ['ed25519']);
  assert.deepEqual(captured.results.map(result => result.id), ['ed25519']);

  const inherited = Array(1);
  Object.setPrototypeOf(inherited, Object.assign(Object.create(Array.prototype), { 0: 'ed25519' }));
  for (const invalid of [Array(1), ['ed25519', , 'ecdsa-p256-sha256'], inherited, Array(1000000)]) {
    assert.throws(() => benchmark({ suites: invalid, iterations: 1, warmup: 0, rounds: 1 }));
  }
});

test('benchmark pooled summaries agree exactly with retained samples', () => {
  const report = benchmark({ suites: ['ed25519', 'ecdsa-p256-sha256'], iterations: 10, warmup: 2, rounds: 3 });
  for (const result of report.results) {
    assert.equal(result.status, 'passed');
    const samples = result.rounds.flatMap(round => round.samples);
    assert.equal(samples.length, 30);
    for (const operation of ['generate', 'sign', 'verify']) {
      const values = samples.map(sample => sample.timings[operation]);
      const sorted = values.slice().sort((a, b) => a - b);
      assert.deepEqual(result.timingsMs[operation], {
        count: 30, min: sorted[0], median: (sorted[14] + sorted[15]) / 2,
        p95: sorted[28], max: sorted[29], mean: values.reduce((sum, value) => sum + value, 0) / 30
      });
    }
    assert.deepEqual(result.outputBytes, {
      min: Math.min(...samples.map(sample => sample.outputBytes)),
      max: Math.max(...samples.map(sample => sample.outputBytes))
    });
  }
});
