import { test } from 'node:test';
import assert from 'node:assert/strict';
import { webCryptoCapabilities } from '../packages/bridge/webcrypto.js';

const ids = ['ed25519', 'ecdsa-p256-sha256'];
const unknown = { generate: 'unknown', sign: 'unknown', verify: 'unknown' };
const available = { generate: 'available', sign: 'available', verify: 'available' };

function installCrypto(t, subtle) {
  const original = Object.getOwnPropertyDescriptor(globalThis, 'crypto');
  Object.defineProperty(globalThis, 'crypto', { configurable: true, value: subtle ? { subtle } : undefined });
  t.after(() => Object.defineProperty(globalThis, 'crypto', original));
}

test('enumeration does not generate keys or claim algorithms are available', async t => {
  let calls = 0;
  const operation = () => { calls++; throw new Error('unexpected'); };
  installCrypto(t, { generateKey: operation, sign: operation, verify: operation });
  const report = await webCryptoCapabilities();
  assert.equal(report.provider, 'web-crypto');
  assert.equal(report.webCrypto, true);
  assert.equal(report.probed, false);
  assert.deepEqual(report.suites.map(row => row.id), ids);
  assert.ok(report.suites.every(row => row.purpose === 'signature'));
  assert.deepEqual(report.suites.map(row => row.operations), [unknown, unknown]);
  assert.equal(calls, 0);
  await assert.rejects(webCryptoCapabilities({ probeSuites: 'true' }), TypeError);
});

test('real native probes check each suite and return no key material', async () => {
  const report = await webCryptoCapabilities({ probeSuites: true });
  assert.equal(report.probed, true);
  assert.equal(report.webCrypto, true);
  assert.deepEqual(report.suites.map(row => row.operations), [available, available]);
  assert.deepEqual(Object.keys(report).sort(), ['probed', 'provider', 'secureContext', 'suites', 'webCrypto']);
  for (const row of report.suites) assert.deepEqual(Object.keys(row).sort(), ['id', 'operations', 'purpose']);
});

test('absent Web Crypto is reported without attempting a fallback', async t => {
  installCrypto(t);
  const report = await webCryptoCapabilities({ probeSuites: true });
  assert.equal(report.webCrypto, false);
  const missing = { generate: 'unavailable', sign: 'unavailable', verify: 'unavailable' };
  assert.deepEqual(report.suites.map(row => row.operations), [missing, missing]);
});

test('unsupported generation does not invent downstream operation support', async t => {
  const native = globalThis.crypto.subtle;
  installCrypto(t, {
    generateKey(algorithm, ...args) {
      if (algorithm.name === 'Ed25519') throw new DOMException('unsupported', 'NotSupportedError');
      return native.generateKey(algorithm, ...args);
    },
    sign: native.sign.bind(native), verify: native.verify.bind(native)
  });
  const report = await webCryptoCapabilities({ probeSuites: true });
  assert.deepEqual(report.suites.map(row => row.operations), [
    { generate: 'unavailable', sign: 'unknown', verify: 'unknown' }, available
  ]);
});

test('signing errors preserve generation evidence without leaking diagnostics', async t => {
  const native = globalThis.crypto.subtle;
  installCrypto(t, {
    generateKey: native.generateKey.bind(native),
    sign(algorithm) { throw new DOMException('private diagnostic', algorithm.name === 'Ed25519' ? 'NotSupportedError' : 'OperationError'); },
    verify: native.verify.bind(native)
  });
  const report = await webCryptoCapabilities({ probeSuites: true });
  assert.deepEqual(report.suites.map(row => row.operations), [
    { generate: 'available', sign: 'unavailable', verify: 'unknown' },
    { generate: 'available', sign: 'unknown', verify: 'unknown' }
  ]);
  assert.ok(!JSON.stringify(report).includes('private diagnostic'));
});

test('verification that accepts tampering cannot be marked available', async t => {
  const native = globalThis.crypto.subtle;
  installCrypto(t, { generateKey: native.generateKey.bind(native), sign: native.sign.bind(native), verify: async () => true });
  const report = await webCryptoCapabilities({ probeSuites: true });
  assert.deepEqual(report.suites.map(row => row.operations), ids.map(() => ({ ...available, verify: 'unknown' })));
});

test('missing verification method is distinguished from an untested one', async t => {
  const native = globalThis.crypto.subtle;
  installCrypto(t, { generateKey: native.generateKey.bind(native), sign: native.sign.bind(native) });
  const report = await webCryptoCapabilities({ probeSuites: true });
  assert.deepEqual(report.suites.map(row => row.operations), ids.map(() => ({ ...available, verify: 'unavailable' })));
});


test('opt-in diagnostics distinguish native generation rejection from key contract rejection', async t => {
  let calls = 0;
  installCrypto(t, {
    async generateKey(algorithm) {
      calls++;
      if (algorithm.name === 'Ed25519') throw new DOMException('secret provider message', 'OperationError');
      return { privateKey: { type: 'private', algorithm: { name: 'ECDSA', namedCurve: 'P-256' }, usages: ['sign'], extractable: true },
        publicKey: { type: 'public', algorithm: { name: 'ECDSA', namedCurve: 'P-256' }, usages: ['verify'] } };
    },
    sign() { throw new Error('must not sign'); }, verify() { throw new Error('must not verify'); }
  });
  const report = await webCryptoCapabilities({ probeSuites: true, includeProbeDiagnostics: true });
  assert.deepEqual(report.suites.map(row => row.operations), [unknown, unknown]);
  assert.deepEqual(report.suites.map(row => row.probeFailure), [
    { operation: 'generate', stage: 'native', error: 'OperationError' },
    { operation: 'generate', stage: 'key-contract', error: 'Error' }
  ]);
  assert.equal(calls, 2);
  assert.ok(!JSON.stringify(report).includes('secret provider message'));
});

test('diagnostics are opt-in, bounded and never initiate passive probes', async t => {
  let calls = 0;
  installCrypto(t, {
    generateKey() { calls++; throw { name: 'secret custom name', message: 'secret provider message' }; },
    sign() {}, verify() {}
  });
  const passive = await webCryptoCapabilities({ includeProbeDiagnostics: true });
  assert.equal(calls, 0);
  assert.ok(passive.suites.every(row => !Object.hasOwn(row, 'probeFailure')));
  const ordinary = await webCryptoCapabilities({ probeSuites: true });
  assert.ok(ordinary.suites.every(row => !Object.hasOwn(row, 'probeFailure')));
  const diagnostic = await webCryptoCapabilities({ probeSuites: true, includeProbeDiagnostics: true });
  assert.deepEqual(diagnostic.suites.map(row => row.probeFailure),
    ids.map(() => ({ operation: 'generate', stage: 'native', error: 'OtherError' })));
  assert.equal(calls, 4);
  assert.ok(!JSON.stringify(diagnostic).includes('secret'));
  await assert.rejects(webCryptoCapabilities({ includeProbeDiagnostics: 'yes' }), TypeError);
});

test('diagnostics retain signature and verification failures without claiming support', async t => {
  const native = globalThis.crypto.subtle;
  installCrypto(t, {
    generateKey: native.generateKey.bind(native),
    sign(algorithm, ...args) {
      if (algorithm.name === 'Ed25519') throw new DOMException('private diagnostic', 'DataError');
      return native.sign(algorithm, ...args);
    },
    verify: async () => true
  });
  const report = await webCryptoCapabilities({ probeSuites: true, includeProbeDiagnostics: true });
  assert.deepEqual(report.suites.map(row => row.operations), [
    { generate: 'available', sign: 'unknown', verify: 'unknown' },
    { ...available, verify: 'unknown' }
  ]);
  assert.deepEqual(report.suites.map(row => row.probeFailure), [
    { operation: 'sign', stage: 'operation', error: 'DataError' },
    { operation: 'verify', stage: 'operation', error: 'VerificationMismatch' }
  ]);
  assert.ok(!JSON.stringify(report).includes('private diagnostic'));
});

test('non-boolean provider verification leaves capability unknown with bounded diagnostics', async t => {
  const native = globalThis.crypto.subtle;
  installCrypto(t, { generateKey: native.generateKey.bind(native),
    sign: native.sign.bind(native), verify: async () => 'private invalid response' });
  const report = await webCryptoCapabilities({ probeSuites: true, includeProbeDiagnostics: true });
  assert.deepEqual(report.suites.map(row => row.operations), ids.map(() => ({ ...available, verify: 'unknown' })));
  assert.deepEqual(report.suites.map(row => row.probeFailure),
    ids.map(() => ({ operation: 'verify', stage: 'operation', error: 'TypeError' })));
  assert.ok(!JSON.stringify(report).includes('private invalid response'));
});
