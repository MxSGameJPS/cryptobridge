import { createWebCryptoBridge } from './bridge.mjs';

import { validRequest, suites, revision, fixtureText } from './protocol.mjs';
export { validRequest, suites, revision };

const fixture = new TextEncoder().encode(fixtureText);
const altered = new TextEncoder().encode('CryptoBridge altered signature fixture');
const hex = bytes => Array.from(bytes, byte => byte.toString(16).padStart(2, '0')).join('');

export async function runExperiment(request) {
  if (!validRequest(request)) return { status: 'invalid-request' };
  const { suite } = request;
  if (!globalThis.crypto?.subtle || globalThis.isSecureContext === false) return { status: 'unavailable' };
  try {
    const bridge = createWebCryptoBridge({ allowedSuites: [suite] });
    const pair = await bridge.generate(suite);
    const other = await bridge.generate(suite);
    const signature = await bridge.sign(suite, pair.privateKey, fixture);
    const spki = await bridge.exportPublicKey(suite, pair.publicKey);
    const imported = await bridge.importPublicKey(suite, spki);
    const original = await bridge.verify(suite, imported, fixture, signature);
    const tampered = await bridge.verify(suite, imported, altered, signature);
    const wrongKey = await bridge.verify(suite, other.publicKey, fixture, signature);
    const nonExtractable = pair.privateKey.extractable === false && other.privateKey.extractable === false;
    return {
      status: original === true && tampered === false && wrongKey === false && nonExtractable ? 'passed' : 'failed',
      revision, suite, provider: bridge.provider, fixture: new TextDecoder().decode(fixture),
      original, tampered, wrongKey, nonExtractable, signature: hex(signature), publicSpki: hex(spki)
    };
  } catch (error) {
    return { status: error?.name === 'NotSupportedError' ? 'unavailable' : 'unknown' };
  }
}
