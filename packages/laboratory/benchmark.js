import { timingSafeEqual } from 'node:crypto';
import { cpus, release, totalmem } from 'node:os';
import { createBridge } from '../bridge/index.js';
import { nodeProvider } from '../providers/node.js';
import { summarize } from './index.js';

function integer(value, min, max, name) {
  if (!Number.isSafeInteger(value) || value < min || value > max) {
    throw new RangeError(name + ' must be an integer from ' + min + ' to ' + max);
  }
  return value;
}

function measure(operation) {
  const start = process.hrtime.bigint();
  const value = operation();
  return { value, ms: Number(process.hrtime.bigint() - start) / 1e6 };
}

function trial(suite, bridge, message) {
  const generated = measure(() => bridge.generate(suite.id));
  const { privateKey, publicKey } = generated.value;
  if (suite.purpose === 'signature') {
    const signed = measure(() => bridge.sign(suite.id, privateKey, message));
    const verified = measure(() => bridge.verify(suite.id, publicKey, message, signed.value));
    if (!verified.value) throw new Error('Signature verification failed');
    return {
      timings: { generate: generated.ms, sign: signed.ms, verify: verified.ms },
      outputBytes: signed.value.length
    };
  }
  const encapsulated = measure(() => bridge.encapsulate(suite.id, publicKey));
  const { ciphertext, sharedKey } = encapsulated.value;
  let decoded;
  try {
    const decapsulated = measure(() => bridge.decapsulate(suite.id, privateKey, ciphertext));
    decoded = decapsulated.value;
    if (sharedKey.length !== decoded.length || !timingSafeEqual(sharedKey, decoded)) {
      throw new Error('Shared key mismatch');
    }
    return {
      timings: { generate: generated.ms, encapsulate: encapsulated.ms, decapsulate: decapsulated.ms },
      outputBytes: ciphertext.length
    };
  } finally {
    sharedKey.fill(0);
    decoded?.fill(0);
  }
}

function selectSuites(suites) {
  if (!Array.isArray(suites)) throw new Error('Select a non-empty list of unique suites');
  const count = suites.length;
  if (count < 1 || count > nodeProvider.suites.length) throw new Error('Select a non-empty list of unique suites');
  const selected = [], seen = new Set();
  for (let index = 0; index < count; index++) {
    if (!Object.hasOwn(suites, index)) throw new Error('Select a dense list of suites');
    const id = suites[index];
    if (seen.has(id)) throw new Error('Select a non-empty list of unique suites');
    if (!nodeProvider.suites.some(suite => suite.id === id)) throw new Error('Unknown benchmark suite');
    seen.add(id);
    selected.push(id);
  }
  return selected;
}

export function benchmark({
  iterations = 100, warmup = 20, rounds = 3, messageBytes = 1024,
  suites = nodeProvider.suites.map(suite => suite.id)
} = {}) {
  integer(iterations, 1, 1000, 'Iterations');
  integer(warmup, 0, 100, 'Warmup');
  integer(rounds, 1, 10, 'Rounds');
  integer(messageBytes, 1, 1048576, 'Message bytes');
  const selected = selectSuites(suites);
  const states = selected.map(id => {
    const suite = nodeProvider.suites.find(item => item.id === id);
    return { suite, bridge: createBridge({ allowedSuites: [id] }), rounds: [], status: 'passed' };
  });
  const message = Buffer.alloc(messageBytes, 0x61);
  const environment = {
    node: process.version, openssl: process.versions.openssl, platform: process.platform,
    release: release(), arch: process.arch, cpu: cpus()[0]?.model ?? 'unknown',
    logicalCpus: cpus().length, hostMemoryBytes: totalmem()
  };
  for (const state of states) {
    try {
      for (let i = 0; i < warmup; i++) trial(state.suite, state.bridge, message);
    } catch (error) {
      state.status = 'unavailable-or-error';
      state.error = error.code ?? error.message;
    }
  }
  for (let round = 0; round < rounds; round++) {
    for (let offset = 0; offset < states.length; offset++) {
      const state = states[(round + offset) % states.length];
      if (state.status !== 'passed') continue;
      try {
        const rssBefore = process.memoryUsage().rss;
        const cpuBefore = process.cpuUsage();
        const start = process.hrtime.bigint();
        const samples = [];
        for (let i = 0; i < iterations; i++) samples.push(trial(state.suite, state.bridge, message));
        const wallMs = Number(process.hrtime.bigint() - start) / 1e6;
        const cpu = process.cpuUsage(cpuBefore);
        const rssAfter = process.memoryUsage().rss;
        state.rounds.push({
          round: round + 1, order: offset + 1, wallMs, cpuMicros: cpu,
          rssBeforeBytes: rssBefore, rssAfterBytes: rssAfter,
          samples
        });
      } catch (error) {
        state.status = 'unavailable-or-error';
        state.error = error.code ?? error.message;
      }
    }
  }
  const results = states.map(state => {
    const base = { ...state.suite, status: state.status, rounds: state.rounds };
    if (state.status !== 'passed') return { ...base, error: state.error };
    const samples = state.rounds.flatMap(round => round.samples);
    const timingsMs = Object.fromEntries(Object.keys(samples[0].timings).map(name => [
      name, summarize(samples.map(sample => sample.timings[name]))
    ]));
    const sizes = samples.map(sample => sample.outputBytes);
    return { ...base, timingsMs, outputBytes: { min: Math.min(...sizes), max: Math.max(...sizes) } };
  });
  return {
    schemaVersion: '1.0', methodology: 'native-fresh-key-rotating-rounds-v1',
    provider: nodeProvider.id, environment,
    config: { iterations, warmup, rounds, messageBytes, suites: selected },
    results,
    limitations: 'Single-process synchronous API timings with fresh random keys. CPU and RSS describe the process, not individual operations or peak memory. No GC control, CPU pinning or performance thresholds. Not a cross-provider comparison or security validation.'
  };
}
