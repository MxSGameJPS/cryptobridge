import { createWebCryptoBridge, webCryptoCapabilities } from './webcrypto.js';

function check(condition, label) {
  if (!condition) throw new Error(label);
}

async function rejects(run, name, message) {
  try { await run(); } catch (error) {
    check(error.name === name && (!message || error.message.includes(message)), 'Unexpected rejection: ' + error.name);
    return;
  }
  throw new Error('Expected rejection: ' + name);
}

export async function checkBrowser(fixtures) {
  let stage = 'secure context';
  let suite = 'session';
  let observedCapabilities;
  try {
    check(globalThis.isSecureContext && globalThis.crypto?.subtle, 'Secure Web Crypto context required');
    stage = 'allowlist validation';
    for (const allowedSuites of [undefined, [], Array(1), ['ed25519', 'ed25519'], ['ml-kem-768']]) {
      await rejects(() => createWebCryptoBridge({ allowedSuites }), 'Error', 'allowlist');
    }
    stage = 'passive capability inventory';
    const inventory = await webCryptoCapabilities();
    check(inventory.webCrypto && inventory.secureContext === true && !inventory.probed, 'Passive capabilities');
    check(inventory.suites.length === fixtures.length && inventory.suites.every(row =>
      Object.values(row.operations).every(status => status === 'unknown')), 'No inferred algorithm availability');
    stage = 'active capability probe';
    const capabilities = await webCryptoCapabilities({ probeSuites: true, includeProbeDiagnostics: true });
    observedCapabilities = capabilities.suites;
    check(capabilities.probed && capabilities.secureContext === true, 'Active capabilities');
    const results = [];
    for (const fixture of fixtures) {
      const { id } = fixture;
      suite = id;
      stage = 'suite allowlist';
      const allowedSuites = [id];
      const bridge = createWebCryptoBridge({ allowedSuites });
      allowedSuites[0] = 'ml-kem-768';
      await rejects(() => bridge.generate('ml-kem-768'), 'Error', 'not authorized');
      stage = 'key generation';
      let pair;
      try { pair = await bridge.generate(id); } catch (error) {
        if (error.name !== 'NotSupportedError') throw error;
        results.push({ id, status: 'unsupported', operation: 'generate', error: error.name });
        continue;
      }
      const { privateKey, publicKey } = pair;
      const message = Uint8Array.from(fixture.message);
      check(privateKey.extractable === false, 'Private key must not be extractable');
      stage = 'private key export rejection';
      await rejects(() => crypto.subtle.exportKey('pkcs8', privateKey), 'InvalidAccessError');
      stage = 'sign';
      const signature = await bridge.sign(id, privateKey, message);
      check(signature.length === 64, 'Signature size');
      stage = 'valid signature verification';
      check(await bridge.verify(id, publicKey, message, signature), 'Round trip');
      const changed = message.slice(); changed[0] ^= 1;
      stage = 'changed message verification';
      check(!await bridge.verify(id, publicKey, changed, signature), 'Tampered message');
      stage = 'truncated signature verification';
      check(!await bridge.verify(id, publicKey, message, signature.slice(1)), 'Truncated signature');
      const changedSignature = signature.slice(); changedSignature[0] ^= 1;
      stage = 'changed signature verification';
      check(!await bridge.verify(id, publicKey, message, changedSignature), 'Tampered signature');
      stage = 'key and options rejection';
      await rejects(() => bridge.sign(id, publicKey, message), 'TypeError', 'Key does not match');
      await rejects(() => bridge.verify(id, privateKey, message, signature), 'TypeError', 'Key does not match');
      await rejects(() => bridge.sign(id, privateKey, message, { lowS: true }), 'TypeError', 'options');
      await rejects(() => bridge.sign(id, privateKey, 'message'), 'TypeError', 'byte data');
      stage = 'wrong curve rejection';
      if (id === 'ecdsa-p256-sha256') {
        const wrong = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-384' }, false, ['sign', 'verify']);
        await rejects(() => bridge.sign(id, wrong.privateKey, message), 'TypeError', 'Key does not match');
      }
      stage = 'Node public key import';
      const nativePublic = await bridge.importPublicKey(id, Uint8Array.from(fixture.spki));
      check(nativePublic.type === 'public' && nativePublic.extractable &&
        nativePublic.usages.length === 1 && nativePublic.usages[0] === 'verify', 'Imported public key contract');
      stage = 'Node signature verification';
      check(await bridge.verify(id, nativePublic, message, Uint8Array.from(fixture.signature)), 'Node to browser verification');
      stage = 'wrong public key verification';
      check(!await bridge.verify(id, nativePublic, message, signature), 'Wrong public key');
      stage = 'public key export';
      const spki = await bridge.exportPublicKey(id, publicKey);
      stage = 'browser public key import';
      const imported = await bridge.importPublicKey(id, spki);
      stage = 'imported key verification';
      check(await bridge.verify(id, imported, message, signature), 'Public exchange round trip');
      stage = 'canonical public key export';
      check((await bridge.exportPublicKey(id, imported)).every((value, index) => value === spki[index]), 'Canonical SPKI');
      stage = 'invalid public key exchange rejection';
      await rejects(() => bridge.exportPublicKey(id, privateKey), 'TypeError', 'Key does not match');
      await rejects(() => bridge.importPublicKey(id, new Uint8Array(1025)), 'TypeError', 'SPKI size');
      await rejects(() => bridge.importPublicKey('ml-kem-768', spki), 'Error', 'not authorized');
      stage = 'malformed SPKI rejection';
      const trailing = new Uint8Array(spki.length + 1); trailing.set(spki);
      for (const data of [spki.slice(0, -1), trailing]) {
        let rejected = false;
        try { await bridge.importPublicKey(id, data); }
        catch (error) {
          if (!['DataError', 'TypeError'].includes(error.name)) throw error;
          rejected = true;
        }
        check(rejected, 'Malformed SPKI must be rejected');
      }
      results.push({ id, status: 'passed', spki: [...spki], signature: [...signature], publicKeyExchange: true });
    }
    stage = 'active capability comparison';
    for (const row of results) {
      suite = row.id;
      const observed = capabilities.suites.find(item => item.id === row.id)?.operations;
      check(!!observed, 'Missing capability evidence');
      if (row.status === 'passed') {
        check(Object.values(observed).every(status => status === 'available'),
          'Active capability mismatch: ' + row.id + ' ' + JSON.stringify(observed));
      } else {
        check(observed.generate === 'unavailable' && observed.sign === 'unknown' &&
          observed.verify === 'unknown', 'Unsupported capability mismatch');
      }
    }
    return { secureContext: globalThis.isSecureContext, results, inventory, capabilities };
  } catch (error) {
    throw new Error(suite + ' / ' + stage + ': ' + error.name + ': ' + error.message +
      '; capabilities: ' + JSON.stringify(observedCapabilities ?? []), { cause: error });
  }
}

export async function checkFixedWidthEd25519(vectors) {
  const subtle = globalThis.crypto.subtle;
  const bridge = createWebCryptoBridge({ allowedSuites: ['ed25519'] });
  const results = [];
  for (const vector of vectors) {
    const spki = Uint8Array.from(vector.spki);
    const signature = Uint8Array.from(vector.signature);
    const message = Uint8Array.from(vector.message);
    const changed = message.slice();
    changed[0] ^= 1;
    const row = { id: vector.id };
    for (const [name, provider] of [
      ['native', {
        importKey: () => subtle.importKey('spki', spki, 'Ed25519', true, ['verify']),
        exportKey: async key => new Uint8Array(await subtle.exportKey('spki', key)),
        verify: (key, data) => subtle.verify('Ed25519', key, signature, data)
      }],
      ['bridge', {
        importKey: () => bridge.importPublicKey('ed25519', spki),
        exportKey: key => bridge.exportPublicKey('ed25519', key),
        verify: (key, data) => bridge.verify('ed25519', key, data, signature)
      }]
    ]) {
      let stage = 'import';
      try {
        const key = await provider.importKey();
        stage = 'export';
        const exported = await provider.exportKey(key);
        check(exported.length === spki.length && exported.every((value, index) => value === spki[index]), 'SPKI mismatch');
        stage = 'verify';
        check(await provider.verify(key, message) === true, 'Valid signature rejected');
        stage = 'changed message';
        check(await provider.verify(key, changed) === false, 'Changed message accepted');
        row[name] = { status: 'passed' };
      } catch (error) {
        row[name] = { status: 'failed', stage, error: error.name, message: error.message };
      }
    }
    row.alternateFormats = {};
    for (const [format, encoded] of [['raw', Uint8Array.from(vector.raw)], ['jwk', vector.jwk]]) {
      let stage = 'import';
      try {
        const key = await subtle.importKey(format, encoded, 'Ed25519', true, ['verify']);
        check(key.type === 'public' && key.algorithm.name === 'Ed25519' && key.extractable &&
          key.usages.length === 1 && key.usages[0] === 'verify', 'Public key contract mismatch');
        stage = 'raw export';
        const raw = new Uint8Array(await subtle.exportKey('raw', key));
        check(raw.length === vector.raw.length && raw.every((value, index) => value === vector.raw[index]), 'Raw key mismatch');
        stage = 'SPKI export';
        const exported = new Uint8Array(await subtle.exportKey('spki', key));
        check(exported.length === spki.length && exported.every((value, index) => value === spki[index]), 'SPKI mismatch');
        stage = 'verify';
        check(await subtle.verify('Ed25519', key, signature, message) === true, 'Valid signature rejected');
        stage = 'changed message';
        check(await subtle.verify('Ed25519', key, signature, changed) === false, 'Changed message accepted');
        row.alternateFormats[format] = { status: 'passed' };
      } catch (error) {
        row.alternateFormats[format] = { status: 'failed', stage, error: error.name, message: error.message };
      }
    }
    results.push(row);
  }
  return results;
}
