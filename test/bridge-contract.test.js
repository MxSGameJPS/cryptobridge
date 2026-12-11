import { test } from 'node:test';
import assert from 'node:assert/strict';
import * as crypto from 'node:crypto';
import { createBridge } from '../packages/bridge/index.js';

const suite = 'ecdsa-p256-sha256';
const order = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n;
const raw = { dsaEncoding: 'ieee-p1363' };
const canonical = { ...raw, lowS: true };
const message = Buffer.from('bridge interoperability fixture');

test('review CB-09 ECDSA explicit formats interoperate with Node crypto and Web Crypto', async () => {
  const bridge = createBridge({ allowedSuites: [suite] });
  const { privateKey, publicKey } = bridge.generate(suite);
  const der = bridge.sign(suite, privateKey, message);
  assert.equal(crypto.verify('sha256', message, publicKey, der), true);
  assert.equal(bridge.verify(suite, publicKey, message, crypto.sign('sha256', message, privateKey), { dsaEncoding: 'der' }), true);

  const signature = bridge.sign(suite, privateKey, message, raw);
  assert.equal(signature.length, 64);
  assert.equal(crypto.verify('sha256', message, { key: publicKey, ...raw }, signature), true);
  assert.equal(bridge.verify(suite, publicKey, message, crypto.sign('sha256', message, { key: privateKey, ...raw }), raw), true);
  const algorithm = { name: 'ECDSA', namedCurve: 'P-256' };
  const webPublic = await crypto.webcrypto.subtle.importKey('spki', publicKey.export({ type: 'spki', format: 'der' }), algorithm, false, ['verify']);
  const webPrivate = await crypto.webcrypto.subtle.importKey('pkcs8', privateKey.export({ type: 'pkcs8', format: 'der' }), algorithm, false, ['sign']);
  const operation = { name: 'ECDSA', hash: 'SHA-256' };
  assert.equal(await crypto.webcrypto.subtle.verify(operation, webPublic, signature, message), true);
  const webSignature = new Uint8Array(await crypto.webcrypto.subtle.sign(operation, webPrivate, message));
  assert.equal(bridge.verify(suite, publicKey, message, webSignature, raw), true);
  assert.equal(bridge.verify(suite, publicKey, message, signature.subarray(1), raw), false);
  assert.throws(() => bridge.sign(suite, privateKey, message, { dsaEncoding: 'der', lowS: true }), /Low-S/);
  assert.throws(() => bridge.sign(suite, privateKey, message, { dsaEncoding: 'auto' }), /encoding/);
});

test('review CB-09 rejects the high-S twin of the same signature in explicit canonical mode', () => {
  const bridge = createBridge({ allowedSuites: [suite] });
  const { privateKey, publicKey } = bridge.generate(suite);
  const signature = bridge.sign(suite, privateKey, message, canonical);
  const s = BigInt('0x' + signature.subarray(32).toString('hex'));
  assert.ok(s > 0n && s <= (order >> 1n));
  const high = Buffer.concat([signature.subarray(0, 32), Buffer.from((order - s).toString(16).padStart(64, '0'), 'hex')]);
  assert.notDeepEqual(high, signature);
  assert.equal(bridge.verify(suite, publicKey, message, signature, canonical), true);
  assert.equal(bridge.verify(suite, publicKey, message, high, raw), true);
  assert.equal(bridge.verify(suite, publicKey, message, high, canonical), false);
  assert.equal(bridge.verify(suite, publicKey, Buffer.from('different'), signature, canonical), false);
  assert.equal(bridge.verify(suite, publicKey, message, Buffer.alloc(64), canonical), false);
});

function custom() {
  return {
    id: 'fixture-provider', suites: [{ id: 'test-sign', purpose: 'signature' }, { id: 'test-kem', purpose: 'kem' }],
    generate: () => ({ privateKey: 'private', publicKey: 'public' }),
    sign: () => Uint8Array.of(1),
    verify: () => false,
    encapsulate: () => ({ sharedKey: Uint8Array.of(2), ciphertext: Uint8Array.of(3) }),
    decapsulate: () => Uint8Array.of(2)
  };
}

test('review CB-09 rejects invalid provider contracts, suite metadata and outputs', () => {
  for (const provider of [null, {}, { ...custom(), verify: undefined }, { ...custom(), suites: [] },
    { ...custom(), suites: [{ id: 'test-sign', purpose: 'signature' }, { id: 'test-sign', purpose: 'kem' }] },
    { ...custom(), suites: [{ id: 'test-sign', purpose: 'invalid' }] }]) {
    assert.throws(() => createBridge({ allowedSuites: ['test-sign'], provider }), /provider/i);
  }
  const bridge = createBridge({ allowedSuites: ['test-sign', 'test-kem'], provider: {
    ...custom(), generate: () => ({}), sign: () => 'signature', verify: () => 'true',
    encapsulate: () => ({ sharedKey: Uint8Array.of(2), ciphertext: '' }), decapsulate: () => undefined
  } });
  assert.throws(() => bridge.generate('test-sign'), /key pair/);
  assert.throws(() => bridge.sign('test-sign', 'private', message), /byte output/);
  assert.throws(() => bridge.verify('test-sign', 'public', message, Uint8Array.of(1)), /verification result/);
  assert.throws(() => bridge.encapsulate('test-kem', 'public'), /byte output/);
  assert.throws(() => bridge.decapsulate('test-kem', 'private', Uint8Array.of(3)), /byte output/);
});

test('review CB-09 snapshots provider dispatch and suite metadata without claiming trust', () => {
  const provider = custom();
  const allowlist = ['test-sign'];
  const bridge = createBridge({ allowedSuites: allowlist, provider });
  provider.verify = () => true;
  provider.id = 'changed';
  provider.suites[0].purpose = 'kem';
  allowlist.push('test-kem');
  assert.equal(bridge.provider, 'fixture-provider');
  assert.equal(bridge.verify('test-sign', 'public', message, Uint8Array.of(1)), false);
  assert.throws(() => bridge.verify('test-sign', 'public', null, null), /byte data/);
  assert.throws(() => bridge.encapsulate('test-kem', 'public'), /not authorized/);
  assert.equal(createBridge({ allowedSuites: ['test-sign'], provider: { ...custom(), verify: () => true } })
    .verify('test-sign', 'public', message, Uint8Array.of(1)), true);
});

test('Bridge snapshots indexed allowlist entries before inspecting provider metadata', () => {
  const allowedSuites = ['test-sign'];
  const provider = custom();
  Object.defineProperty(provider, 'id', { get() {
    allowedSuites.push('test-kem');
    return 'fixture-provider';
  } });
  const bridge = createBridge({ allowedSuites, provider });
  assert.equal(bridge.verify('test-sign', 'public', message, Uint8Array.of(1)), false);
  assert.throws(() => bridge.encapsulate('test-kem', 'public'), /not authorized/);

  const overridden = ['test-sign'];
  overridden[Symbol.iterator] = function* () { yield 'test-kem'; };
  const indexed = createBridge({ allowedSuites: overridden, provider: custom() });
  assert.equal(indexed.verify('test-sign', 'public', message, Uint8Array.of(1)), false);
  assert.throws(() => indexed.encapsulate('test-kem', 'public'), /not authorized/);
  assert.throws(() => createBridge({ allowedSuites: Array(1), provider: custom() }), /allowlist/);
});

test('Bridge reads provider identity and indexed suite metadata once', () => {
  const provider = custom();
  let identityReads = 0, suiteReads = 0, purposeReads = 0;
  Object.defineProperty(provider, 'id', { get() {
    return ++identityReads === 1 ? 'fixture-provider' : 'changed';
  } });
  const suite = { get id() { return ++suiteReads === 1 ? 'test-sign' : 'test-kem'; },
    get purpose() { return ++purposeReads === 1 ? 'signature' : 'kem'; } };
  provider.suites = [suite];
  provider.suites[Symbol.iterator] = function* () { yield { id: 'test-kem', purpose: 'kem' }; };
  const bridge = createBridge({ allowedSuites: ['test-sign'], provider });
  assert.equal(bridge.provider, 'fixture-provider');
  assert.equal(bridge.verify('test-sign', 'public', message, Uint8Array.of(1)), false);
  assert.throws(() => bridge.encapsulate('test-sign', 'public'), /not authorized/);
  assert.deepEqual([identityReads, suiteReads, purposeReads], [1, 1, 1]);
  assert.throws(() => createBridge({ allowedSuites: ['test-sign'], provider: { ...custom(), suites: Array(1) } }), /provider suite/);
});


test('N-12 native ECDSA snapshots explicit data options without invoking accessors', () => {
  const bridge = createBridge({ allowedSuites: [suite, 'ed25519'] });
  const { privateKey, publicKey } = bridge.generate(suite);
  const options = Object.freeze({ dsaEncoding: 'ieee-p1363', lowS: true });
  const signature = bridge.sign(suite, privateKey, message, options);
  assert.equal(signature.length, 64);
  assert.equal(bridge.verify(suite, publicKey, message, signature, options), true);
  let reads = 0;
  const accessor = { get dsaEncoding() { reads++; return 'ieee-p1363'; } };
  const lowSAccessor = { dsaEncoding: 'ieee-p1363', get lowS() { reads++; return true; } };
  const inherited = Object.create({ dsaEncoding: 'ieee-p1363' });
  const hidden = Object.defineProperty({ dsaEncoding: 'der' }, 'context', { value: message });
  const symbol = Object.defineProperty({ dsaEncoding: 'der' }, Symbol('context'), { value: message });
  const nonEnumerableEncoding = Object.defineProperty({}, 'dsaEncoding', { value: 'ieee-p1363' });
  const encoded = bridge.sign(suite, privateKey, message, nonEnumerableEncoding);
  assert.equal(encoded.length, 64);
  assert.equal(bridge.verify(suite, publicKey, message, encoded, nonEnumerableEncoding), true);
  for (const invalid of [message, null, accessor, lowSAccessor, inherited, hidden, symbol,
    { dsaEncoding: 'ieee-p1363', lowS: 'true' }, { dsaEncoding: 'der', context: message }]) {
    assert.throws(() => bridge.sign(suite, privateKey, message, invalid), /encoding options/);
    assert.throws(() => bridge.verify(suite, publicKey, message, signature, invalid), /encoding options/);
  }
  assert.equal(reads, 0);
  const ed = bridge.generate('ed25519');
  assert.throws(() => bridge.sign('ed25519', ed.privateKey, message, options), /not supported/);
  assert.throws(() => bridge.verify('ed25519', ed.publicKey, message, signature, options), /not supported/);
});

test('N-12 custom provider byte context remains unchanged', () => {
  const context = Uint8Array.of(1,2,3);
  const calls = [];
  const provider = { ...custom(),
    sign(id,key,data,argument) { calls.push(argument); return Uint8Array.of(1); },
    verify(id,key,data,signature,argument) { calls.push(argument); return true; }
  };
  const bridge = createBridge({ allowedSuites: ['test-sign'], provider });
  const signature = bridge.sign('test-sign','private',message,context);
  assert.equal(bridge.verify('test-sign','public',message,signature,context),true);
  assert.equal(calls[0],context);
  assert.equal(calls[1],context);
});
