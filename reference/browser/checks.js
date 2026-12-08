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
  check(globalThis.isSecureContext && globalThis.crypto?.subtle, 'Secure Web Crypto context required');
  for (const allowedSuites of [undefined, [], Array(1), ['ed25519', 'ed25519'], ['ml-kem-768']]) {
    await rejects(() => createWebCryptoBridge({ allowedSuites }), 'Error', 'allowlist');
  }
  const inventory = await webCryptoCapabilities();
  check(inventory.webCrypto && inventory.secureContext === true && !inventory.probed, 'Passive capabilities');
  check(inventory.suites.length === fixtures.length && inventory.suites.every(row =>
    Object.values(row.operations).every(status => status === 'unknown')), 'No inferred algorithm availability');
  const capabilities = await webCryptoCapabilities({ probeSuites: true });
  check(capabilities.probed && capabilities.secureContext === true, 'Active capabilities');
  const results = [];
  for (const fixture of fixtures) {
    const { id, algorithm } = fixture;
    const allowedSuites = [id];
    const bridge = createWebCryptoBridge({ allowedSuites });
    allowedSuites[0] = 'ml-kem-768';
    await rejects(() => bridge.generate('ml-kem-768'), 'Error', 'not authorized');
    let pair;
    try { pair = await bridge.generate(id); } catch (error) {
      if (error.name !== 'NotSupportedError') throw error;
      results.push({ id, status: 'unsupported', operation: 'generate', error: error.name });
      continue;
    }
    const { privateKey, publicKey } = pair;
    const message = Uint8Array.from(fixture.message);
    check(privateKey.extractable === false, 'Private key must not be extractable');
    await rejects(() => crypto.subtle.exportKey('pkcs8', privateKey), 'InvalidAccessError');
    const signature = await bridge.sign(id, privateKey, message);
    check(signature.length === 64, 'Signature size');
    check(await bridge.verify(id, publicKey, message, signature), 'Round trip');
    const changed = message.slice(); changed[0] ^= 1;
    check(!await bridge.verify(id, publicKey, changed, signature), 'Tampered message');
    check(!await bridge.verify(id, publicKey, message, signature.slice(1)), 'Truncated signature');
    const changedSignature = signature.slice(); changedSignature[0] ^= 1;
    check(!await bridge.verify(id, publicKey, message, changedSignature), 'Tampered signature');
    await rejects(() => bridge.sign(id, publicKey, message), 'TypeError', 'Key does not match');
    await rejects(() => bridge.verify(id, privateKey, message, signature), 'TypeError', 'Key does not match');
    await rejects(() => bridge.sign(id, privateKey, message, { lowS: true }), 'TypeError', 'options');
    await rejects(() => bridge.sign(id, privateKey, 'message'), 'TypeError', 'byte data');
    if (id === 'ecdsa-p256-sha256') {
      const wrong = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-384' }, false, ['sign', 'verify']);
      await rejects(() => bridge.sign(id, wrong.privateKey, message), 'TypeError', 'Key does not match');
    }
    const nativePublic = await crypto.subtle.importKey('spki', Uint8Array.from(fixture.spki), algorithm, true, ['verify']);
    check(await bridge.verify(id, nativePublic, message, Uint8Array.from(fixture.signature)), 'Node to browser verification');
    check(!await bridge.verify(id, nativePublic, message, signature), 'Wrong public key');
    const spki = await crypto.subtle.exportKey('spki', publicKey);
    results.push({ id, status: 'passed', spki: [...new Uint8Array(spki)], signature: [...signature] });
  }
  for (const row of results) {
    const observed = capabilities.suites.find(item => item.id === row.id)?.operations;
    check(!!observed, 'Missing capability evidence');
    if (row.status === 'passed') {
      check(Object.values(observed).every(status => status === 'available'), 'Active capability mismatch');
    } else {
      check(observed.generate === 'unavailable' && observed.sign === 'unknown' &&
        observed.verify === 'unknown', 'Unsupported capability mismatch');
    }
  }
  return { secureContext: globalThis.isSecureContext, results, inventory, capabilities };
}
