import { createWebCryptoBridge } from './bridge.mjs';

import { validRequest, suites, revision, fixtureText, operationFailure } from './protocol.mjs';
export { validRequest, suites, revision };

const fixture = new TextEncoder().encode(fixtureText);
const altered = new TextEncoder().encode('CryptoBridge altered signature fixture');
const negativePublicSpki = Object.freeze({
  ed25519: '302a300506032b6570032100de7bda5cc983ca612af29cc04c016d4dacb551b9c494cede2136571701d5fa5d',
  'ecdsa-p256-sha256': '3059301306072a8648ce3d020106082a8648ce3d03010703420004cd9ae581804cc27dd223dbd69a8f6dc80c18e2dfe5b7f42e8439bf2e9a9e86be993594f9ee33ef8b62ebc370e992feaf93ba36ec8031bb9070749f95a2e7ce4b'
});
const fromHex = value => Uint8Array.from(value.match(/../g), byte => parseInt(byte, 16));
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
    stage = 'import-other';
    if (hex(spki) === negativePublicSpki[suite]) throw new Error('Negative fixture must be distinct');
    const other = await bridge.importPublicKey(suite, fromHex(negativePublicSpki[suite]));
    stage = 'verify-wrong-key';
    const wrongKey = await bridge.verify(suite, other, fixture, signature);
    const nonExtractable = pair.privateKey.extractable === false;
    return {
      status: original === true && tampered === false && wrongKey === false && nonExtractable ? 'passed' : 'failed',
      revision, suite, provider: bridge.provider, fixture: new TextDecoder().decode(fixture),
      original, tampered, wrongKey, nonExtractable, signature: hex(signature), publicSpki: hex(spki)
    };
  } catch (error) {
    return operationFailure(stage, error?.name);
  }
}
