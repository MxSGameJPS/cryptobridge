const part = (purpose, algorithm, parameters) =>
  Object.freeze({ purpose, algorithm, ...(parameters ? { parameters: Object.freeze(parameters) } : {}) });
const curve = { curve: 'secp256k1' };
const sha = { configuredHash: 'SHA-256' };
const sig = [part('signature', 'Schnorr', { ...curve, ...sha })];
const ver = [part('verification', 'Schnorr', { ...curve, ...sha })];
const key = [part('key-generation', 'secp256k1')];
const hash = [part('hash', 'SHA-256')];
const ecdh = part('key-agreement', 'ECDH', curve);
const cbc = purpose => part(purpose, 'AES-CBC', { parameterSetIdentifier: '256' });
const hkdf = part('key-derivation', 'HKDF', sha);
const mac = part('mac', 'HMAC', sha);
const encrypt = [hkdf, part('encryption', 'ChaCha20'), mac];
const decrypt = [hkdf, mac, part('decryption', 'ChaCha20')];
const seal = [ecdh, ...encrypt, ...sig];
const wrap = [...key, ...seal];

const legacy = [['1.0.0', '1.17.0']];
const current = [['2.0.0', '2.27.0']];
const nip44 = [['2.6.0', '2.27.0']];
const nip59 = [['2.8.1', '2.27.0']];
// EN: Each row is [function, parts, intervals checked version by version].
// ES: Cada fila es [función, partes, intervalos conferidos versión a versión].
// PT: Cada linha é [função, partes, intervalos conferidos versão a versão].
const table = [
  ['finalizeEvent', sig, current], ['finishEvent', sig, [['1.5.0', '1.17.0']]],
  ['signEvent', sig, legacy], ['getSignature', sig, [['1.11.1', '1.17.0']]],
  ['verifyEvent', ver, current], ['verifySignature', ver, legacy],
  ['generateSecretKey', key, current], ['generatePrivateKey', key, legacy],
  ['getEventHash', hash, [...legacy, ...current]],
  ['nip04.encrypt', [ecdh, cbc('encryption')], current], ['nip04.decrypt', [ecdh, cbc('decryption')], current],
  ['nip44.getConversationKey', [ecdh, hkdf], nip44], ['nip44.encrypt', encrypt, nip44], ['nip44.decrypt', decrypt, nip44],
  ['nip59.createSeal', seal, nip59], ['nip59.createWrap', wrap, nip59], ['nip59.wrapEvent', wrap, nip59],
  // EN: Earlier releases unwrap without checking the signature.
  // ES: Las versiones anteriores abren sin verificar la firma.
  // PT: Versões anteriores abrem sem conferir a assinatura.
  ['nip59.unwrapEvent', [ecdh, ...decrypt, ...ver], [['2.24.3', '2.27.0']]]
];

// EN: `/pure` exists only in 2.x, so its functions never use the 1.x interval.
// ES: `/pure` solo existe en 2.x; sus funciones nunca usan el intervalo 1.x.
// PT: `/pure` só existe na 2.x; suas funções nunca usam o intervalo 1.x.
const pure = ['finalizeEvent', 'verifyEvent', 'generateSecretKey', 'getEventHash'];

export const nostrTools = Object.freeze({
  name: 'nostr-tools',
  ranges: [...legacy, ...current],
  methodRanges: Object.freeze(Object.fromEntries([...table.map(([name, , ranges]) => [name, ranges]),
    ...pure.map(name => ['pure/' + name, current])])),
  operations: Object.freeze(Object.fromEntries(table.map(([name, parts]) => [name, Object.freeze(parts)]))),
  pure: Object.freeze(pure),
  subpaths: Object.freeze({ pure: '', nip04: 'nip04.', nip44: 'nip44.', nip59: 'nip59.' }),
  auxiliaries: Object.freeze([])
});
