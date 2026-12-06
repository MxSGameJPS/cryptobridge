import { timingSafeEqual } from 'node:crypto';
import { performance } from 'node:perf_hooks';
import { cpus } from 'node:os';
import { createBridge } from '../bridge/index.js';
import { nodeProvider } from '../providers/node.js';

export function summarize(samples) {
  if (!samples.length || samples.some(value => !Number.isFinite(value) || value < 0)) {
    throw new Error('Expected non-negative timing samples');
  }
  const sorted = [...samples].sort((a, b) => a - b);
  const percentile = p => sorted[Math.ceil(p * sorted.length) - 1];
  return {
    count: samples.length,
    min: sorted[0],
    median: sorted.length % 2 ? sorted[(sorted.length - 1) / 2]
      : (sorted[sorted.length / 2 - 1] + sorted[sorted.length / 2]) / 2,
    p95: percentile(0.95),
    max: sorted[sorted.length - 1],
    mean: samples.reduce((sum, value) => sum + value, 0) / samples.length
  };
}

function timed(operation) {
  const start = performance.now();
  const value = operation();
  return { value, ms: performance.now() - start };
}

function roundTrip(suite, bridge, pair, message) {
  if (suite.purpose === 'signature') {
    const first = timed(() => bridge.sign(suite.id, pair.privateKey, message));
    const second = timed(() => bridge.verify(suite.id, pair.publicKey, message, first.value));
    return {
      verified: second.value && !bridge.verify(suite.id, pair.publicKey, Buffer.from('different message'), first.value),
      firstMs: first.ms, secondMs: second.ms, outputBytes: first.value.length
    };
  }
  const first = timed(() => bridge.encapsulate(suite.id, pair.publicKey));
  const { sharedKey, ciphertext } = first.value;
  let received;
  try {
    const second = timed(() => bridge.decapsulate(suite.id, pair.privateKey, ciphertext));
    received = second.value;
    return {
      verified: sharedKey.length === received.length && timingSafeEqual(sharedKey, received),
      firstMs: first.ms, secondMs: second.ms, outputBytes: ciphertext.length
    };
  } finally {
    sharedKey.fill(0);
    received?.fill(0);
  }
}

export function laboratory(iterations = 5) {
  if (!Number.isInteger(iterations) || iterations < 1 || iterations > 100) {
    throw new Error('Iterations must be an integer from 1 to 100');
  }
  const results = [];
  const message = Buffer.from('CryptoBridge laboratory fixture');
  for (const suite of nodeProvider.suites) {
    const bridge = createBridge({ allowedSuites: [suite.id] });
    try {
      const keygen = timed(() => bridge.generate(suite.id));
      const pair = keygen.value;
      const warmup = roundTrip(suite, bridge, pair, message);
      let verified = warmup.verified;
      const first = [], second = [], sizes = [];
      for (let i = 0; i < iterations; i++) {
        const result = roundTrip(suite, bridge, pair, message);
        first.push(result.firstMs);
        second.push(result.secondMs);
        sizes.push(result.outputBytes);
        if (!result.verified) verified = false;
      }
      const firstTiming = summarize(first);
      const secondTiming = summarize(second);
      const names = suite.purpose === 'signature' ? ['sign', 'verify'] : ['encapsulate', 'decapsulate'];
      results.push({
        ...suite, status: verified ? 'passed' : 'failed',
        keygenMs: keygen.ms, meanRoundTripMs: firstTiming.mean + secondTiming.mean,
        timingsMs: { [names[0]]: firstTiming, [names[1]]: secondTiming },
        outputBytes: { min: Math.min(...sizes), max: Math.max(...sizes) }
      });
    } catch (error) {
      results.push({ ...suite, status: 'unavailable-or-error', errorCode: error.code ?? 'ERR_LABORATORY_OPERATION' });
    }
  }
  return {
    runtime: process.version,
    openssl: process.versions.openssl,
    platform: process.platform,
    arch: process.arch,
    cpu: cpus()[0]?.model ?? 'unknown',
    iterations,
    warmupIterations: 1,
    messageBytes: message.length,
    results,
    note: 'Single-process local timings using one generated keypair per suite. Negative signature checks are not timed. Not a cross-provider benchmark, known-answer test, or certification.'
  };
}
