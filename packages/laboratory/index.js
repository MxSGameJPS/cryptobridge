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
    const altered = Buffer.from(message);
    altered[0] ^= 1;
    const negativeVerified = !bridge.verify(suite.id, pair.publicKey, altered, first.value);
    return {
      verified: second.value && negativeVerified, negativeVerified,
      firstMs: first.ms, secondMs: second.ms, outputBytes: first.value.length
    };
  }
  const first = timed(() => bridge.encapsulate(suite.id, pair.publicKey));
  const { sharedKey, ciphertext } = first.value;
  let received, rejected;
  try {
    const second = timed(() => bridge.decapsulate(suite.id, pair.privateKey, ciphertext));
    received = second.value;
    const altered = Buffer.from(ciphertext);
    altered[0] ^= 1;
    rejected = bridge.decapsulate(suite.id, pair.privateKey, altered);
    const negativeVerified = rejected.length === sharedKey.length && !timingSafeEqual(sharedKey, rejected);
    return {
      verified: sharedKey.length === received.length && timingSafeEqual(sharedKey, received) && negativeVerified,
      negativeVerified,
      firstMs: first.ms, secondMs: second.ms, outputBytes: ciphertext.length
    };
  } finally {
    sharedKey.fill(0);
    received?.fill(0);
    rejected?.fill(0);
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
      let negativePassed = Number(warmup.negativeVerified);
      const first = [], second = [], sizes = [];
      for (let i = 0; i < iterations; i++) {
        const result = roundTrip(suite, bridge, pair, message);
        first.push(result.firstMs);
        second.push(result.secondMs);
        sizes.push(result.outputBytes);
        if (!result.verified) verified = false;
        negativePassed += Number(result.negativeVerified);
      }
      const firstTiming = summarize(first);
      const secondTiming = summarize(second);
      const names = suite.purpose === 'signature' ? ['sign', 'verify'] : ['encapsulate', 'decapsulate'];
      results.push({
        ...suite, status: verified ? 'passed' : 'failed',
        negativeChecks: { attempted: iterations + 1, passed: negativePassed },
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
    note: 'Single-process local timings using one generated keypair per suite. Same-length altered-message and altered-ciphertext checks include warmup and are not timed. Negative KEM checks require implicit rejection with a different same-length shared secret. Not a cross-provider benchmark, known-answer test, or certification.'
  };
}
