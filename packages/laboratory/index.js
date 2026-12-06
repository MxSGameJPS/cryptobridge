import { timingSafeEqual } from 'node:crypto';
import { performance } from 'node:perf_hooks';
import { createBridge } from '../bridge/index.js';
import { nodeProvider } from '../providers/node.js';

function roundTrip(suite, bridge, pair, message) {
  if (suite.purpose === 'signature') {
    const signature = bridge.sign(suite.id, pair.privateKey, message);
    return bridge.verify(suite.id, pair.publicKey, message, signature) &&
      !bridge.verify(suite.id, pair.publicKey, Buffer.from('different message'), signature);
  }
  const { sharedKey, ciphertext } = bridge.encapsulate(suite.id, pair.publicKey);
  let received;
  try {
    received = bridge.decapsulate(suite.id, pair.privateKey, ciphertext);
    return sharedKey.length === received.length && timingSafeEqual(sharedKey, received);
  } finally {
    sharedKey.fill(0);
    received?.fill(0);
  }
}

export function laboratory(iterations = 5) {
  if (!Number.isInteger(iterations) || iterations < 1 || iterations > 100) throw new Error('Iterations must be an integer from 1 to 100');
  const results = [];
  const message = Buffer.from('CryptoBridge laboratory fixture');
  for (const suite of nodeProvider.suites) {
    const bridge = createBridge({ allowedSuites: [suite.id] });
    try {
      const start = performance.now();
      const pair = bridge.generate(suite.id);
      const keygenMs = performance.now() - start;
      const begin = performance.now();
      let verified = true;
      for (let i = 0; i < iterations; i++) {
        if (!roundTrip(suite, bridge, pair, message)) verified = false;
      }
      results.push({ ...suite, status: verified ? 'passed' : 'failed', keygenMs, meanRoundTripMs: (performance.now() - begin) / iterations });
    } catch (error) {
      results.push({ ...suite, status: 'unavailable-or-error', errorCode: error.code ?? 'ERR_LABORATORY_OPERATION' });
    }
  }
  return {
    runtime: process.version,
    openssl: process.versions.openssl,
    platform: process.platform,
    arch: process.arch,
    iterations,
    results,
    note: 'Local round trips with generated keys and synthetic messages. Not known-answer tests, cross-provider interoperability, or security certification.'
  };
}
