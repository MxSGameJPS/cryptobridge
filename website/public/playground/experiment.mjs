import { createWebCryptoBridge } from './bridge.mjs';

import { validRequest, suites, revision, fixtureText, operationFailure } from './protocol.mjs';
export { validRequest, suites, revision };

const fixture = new TextEncoder().encode(fixtureText);
const altered = new TextEncoder().encode('CryptoBridge altered signature fixture');
const hex = bytes => Array.from(bytes, byte => byte.toString(16).padStart(2, '0')).join('');

export async function runExperiment(request) {
  if (!validRequest(request)) return { status: 'invalid-request' };
  const { suite } = request;
  if (!globalThis.crypto?.subtle || globalThis.isSecureContext === false) return operationFailure('context', 'WebCryptoUnavailable');
  let stage = 'bridge';
  try {
    const bridge = createWebCryptoBridge({ allowedSuites: [suite] });
    stage = 'generate';
    const pair = await bridge.generate(suite);
    stage = 'generate-other';
    const other = await bridge.generate(suite);
    stage = 'sign';
    const signature = await bridge.sign(suite, pair.privateKey, fixture);
    stage = 'export';
    const spki = await bridge.exportPublicKey(suite, pair.publicKey);
    stage = 'import';
    const imported = await bridge.importPublicKey(suite, spki);
    stage = 'verify-original';
    const original = await bridge.verify(suite, imported, fixture, signature);
    stage = 'verify-altered';
    const tampered = await bridge.verify(suite, imported, altered, signature);
    stage = 'verify-wrong-key';
    const wrongKey = await bridge.verify(suite, other.publicKey, fixture, signature);
    const nonExtractable = pair.privateKey.extractable === false && other.privateKey.extractable === false;
    return {
      status: original === true && tampered === false && wrongKey === false && nonExtractable ? 'passed' : 'failed',
      revision, suite, provider: bridge.provider, fixture: new TextDecoder().decode(fixture),
      original, tampered, wrongKey, nonExtractable, signature: hex(signature), publicSpki: hex(spki)
    };
  } catch (error) {
    return operationFailure(stage, error?.name);
  }
}
