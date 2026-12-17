import assert from 'node:assert/strict';
import { test } from 'node:test';
import { createPlaygroundController, timeoutMs } from '../lib/playground-controller.mjs';
import { fixtureText, revision, validateResult, operationFailure } from '../public/playground/protocol.mjs';

const suite = 'ed25519';
const valid = { status: 'passed', revision, suite, provider: 'web-crypto', fixture: fixtureText, original: true, tampered: false, wrongKey: false, nonExtractable: true, signature: '00'.repeat(64), publicSpki: '00'.repeat(44) };

function harness() {
  const states = [];
  const workers = [];
  const timers = new Map();
  let id = 0;
  const controller = createPlaygroundController({
    createWorker() {
      const worker = { terminated: 0, postMessage(value) { this.request = value; }, terminate() { this.terminated++; } };
      workers.push(worker);
      return worker;
    },
    onResult: value => states.push(value),
    schedule(fn, delay) { assert.equal(delay, timeoutMs); timers.set(++id, fn); return id; },
    unschedule: timer => timers.delete(timer)
  });
  return { states, workers, timers, controller };
}

test('one active worker; valid result terminates and clears timer', () => {
  const { states, workers, timers, controller } = harness();
  assert.equal(controller.start(suite), true);
  assert.equal(controller.start(suite), false);
  assert.equal(workers.length, 1);
  assert.deepEqual(workers[0].request, { experiment: 'signature', suite });
  workers[0].onmessage({ data: valid });
  assert.deepEqual(states, [{ status: 'running' }, valid]);
  assert.equal(workers[0].terminated, 1);
  assert.equal(timers.size, 0);
});

test('cancellation and stale replies cannot replace a newer result', () => {
  const { states, workers, timers, controller } = harness();
  controller.start(suite);
  const stale = workers[0].onmessage;
  const staleTimeout = [...timers.values()][0];
  assert.equal(controller.cancel(), true);
  assert.equal(controller.cancel(), false);
  controller.start(suite);
  stale({ data: valid });
  staleTimeout();
  assert.equal(states.at(-1).status, 'running');
  workers[1].onmessage({ data: valid });
  assert.deepEqual(states.map(x => x.status), ['running', 'cancelled', 'running', 'passed']);
  assert.deepEqual(workers.map(x => x.terminated), [1, 1]);
  assert.equal(timers.size, 0);
});

test('10-second watchdog ignores late results and allows restart', () => {
  const { states, workers, timers, controller } = harness();
  controller.start(suite);
  const late = workers[0].onmessage;
  [...timers.values()][0]();
  late({ data: valid });
  assert.deepEqual(states.map(x => x.status), ['running', 'timeout']);
  assert.equal(workers[0].terminated, 1);
  assert.equal(timers.size, 0);
  assert.equal(controller.start(suite), true);
  controller.dispose();
  assert.equal(workers[1].terminated, 1);
  assert.equal(timers.size, 0);
});

test('malformed, mismatched, oversized and inconsistent responses fail closed', () => {
  for (const value of [null, [], { status: 'passed' }, { ...valid, extra: 'not permitted' }, { ...valid, suite: 'ecdsa-p256-sha256' }, { ...valid, revision: '0' }, { ...valid, fixture: 'unexpected' }, { ...valid, signature: 'a'.repeat(130) }, { ...valid, publicSpki: 'a'.repeat(2050) }, { ...valid, tampered: true }, { ...valid, wrongKey: 'false' }]) {
    assert.deepEqual(validateResult(value, suite), { status: 'unknown' });
  }
  assert.deepEqual(validateResult({ status: 'unavailable' }, suite), { status: 'unavailable' });
  assert.equal(validateResult({ ...valid, status: 'failed', wrongKey: true }, suite).status, 'failed');
  const { states, workers, controller } = harness();
  assert.equal(controller.start('rsa'), false);
  controller.start(suite);
  workers[0].onmessage({ data: { status: 'passed' } });
  assert.equal(states.at(-1).status, 'unknown');
  assert.equal(workers[0].terminated, 1);
});

test('worker errors, message errors and navigation disposal release resources', () => {
  const { states, workers, timers, controller } = harness();
  controller.start(suite);
  let prevented = false;
  workers[0].onerror({ preventDefault() { prevented = true; } });
  assert.equal(prevented, true);
  assert.equal(states.at(-1).status, 'unknown');
  controller.start(suite);
  workers[1].onmessageerror();
  assert.equal(states.at(-1).status, 'unknown');
  controller.start(suite);
  const late = workers[2].onmessage;
  const count = states.length;
  controller.dispose();
  late({ data: valid });
  assert.equal(states.length, count);
  assert.equal(timers.size, 0);
  assert.deepEqual(workers.map(x => x.terminated), [1, 1, 1]);
});

test('worker creation and postMessage failures are bounded', () => {
  for (const createWorker of [() => { throw Error('creation'); }, () => ({ postMessage() { throw Error('post'); }, terminate() {} })]) {
    const states = [];
    const controller = createPlaygroundController({ createWorker, onResult: value => states.push(value) });
    controller.start(suite);
    assert.deepEqual(states, [{ status: 'running' }, { status: 'unknown' }]);
    assert.equal(controller.cancel(), false);
  }
});

test('operation diagnostics preserve only bounded codes and consistent status', () => {
  const diagnostic = operationFailure('generate', 'NotSupportedError');
  assert.deepEqual(diagnostic, { status: 'unavailable', stage: 'generate', error: 'NotSupportedError' });
  assert.deepEqual(validateResult(diagnostic, suite), diagnostic);
  assert.deepEqual(operationFailure('import', 'arbitrary internal error'), { status: 'unknown', stage: 'import', error: 'OtherError' });
  for (const invalid of [{ ...diagnostic, stage: 'unexpected' }, { ...diagnostic, error: 'private details' }, { ...diagnostic, status: 'unknown' }, { ...diagnostic, details: 'extra' }]) {
    assert.deepEqual(validateResult(invalid, suite), { status: 'unknown' });
  }
});
