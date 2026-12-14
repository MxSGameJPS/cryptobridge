import { createWebCryptoBridge } from './bridge.mjs';

export const suites = Object.freeze(['ed25519', 'ecdsa-p256-sha256']);
export const revision = '7596eea4f2f83af42084a85f7930a5cb53f031b9';
const fixture = new TextEncoder().encode('CryptoBridge synthetic signature fixture');
const altered = new TextEncoder().encode('CryptoBridge altered signature fixture');
const hex = bytes => Array.from(bytes, byte => byte.toString(16).padStart(2, '0')).join('');

export function validRequest(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value) &&
    Object.keys(value).length === 2 && Object.hasOwn(value, 'experiment') &&
    Object.hasOwn(value, 'suite') && value.experiment === 'signature' && suites.includes(value.suite);
}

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
