import { joseFamily } from '../core/jose-evidence.js';
import { nativeSignatureDigestAlias } from './native-signature-aliases.js';
import { cryptoBinding } from './module-binding.js';

const algorithms = new Map([
  ['es256', 'P-256'], ['p-256', 'P-256'], ['prime256v1', 'P-256'], ['secp256r1', 'P-256'],
  ['rsa', 'RSA'], ['rsa-pss', 'RSA'], ['rs256', 'RSA'], ['rs384', 'RSA'], ['rs512', 'RSA'],
  ['ps256', 'RSA'], ['ps384', 'RSA'], ['ps512', 'RSA'],
  ['ed25519', 'Ed25519'], ['x25519', 'X25519'],
  ['aes-gcm', 'AES-GCM'], ['aes-cbc', 'AES-CBC'], ['hmac', 'HMAC'],
  ['rsassa-pkcs1-v1_5', 'RSA'], ['rsa-oaep', 'RSA'],
  ['md5', 'MD5'], ['sha1', 'SHA-1'], ['sha-1', 'SHA-1'],
  ['sha256', 'SHA-256'], ['sha-256', 'SHA-256'], ['sha384', 'SHA-384'], ['sha-384', 'SHA-384'], ['sha512', 'SHA-512'], ['sha-512', 'SHA-512'],
  ['ml-kem-512', 'ML-KEM'], ['ml-kem-768', 'ML-KEM'], ['ml-kem-1024', 'ML-KEM'],
  ['ml-dsa-44', 'ML-DSA'], ['ml-dsa-65', 'ML-DSA'], ['ml-dsa-87', 'ML-DSA'],
  ['p-384', 'P-384'], ['secp384r1', 'P-384'], ['p-521', 'P-521'], ['secp521r1', 'P-521'],
  ['dsa', 'DSA'], ['dh', 'DH'], ['des', 'DES'], ['des3', '3DES'], ['rc4', 'RC4'], ['rc4-40', 'RC4'],
  ['bf', 'Blowfish'], ['blowfish', 'Blowfish'], ['chacha20', 'ChaCha20'], ['chacha20-poly1305', 'ChaCha20-Poly1305'],
  ['aes-ecb', 'AES-ECB'], ['aes-ctr', 'AES-CTR'], ['aes-ccm', 'AES-CCM'], ['aes-kw', 'AES-KW'],
  ['pbkdf2', 'PBKDF2'], ['hkdf', 'HKDF'], ['scrypt', 'scrypt'],
  ['sha224', 'SHA-224'], ['sha-224', 'SHA-224'], ['sha3-256', 'SHA3-256'], ['sha3-512', 'SHA3-512'],
  ['rsa-sha1', 'SHA-1'], ['rsa-sha256', 'SHA-256'], ['rsa-sha384', 'SHA-384'], ['rsa-sha512', 'SHA-512']
]);

function familyOf(raw, binding, jweKind) {
  if (typeof raw !== 'string') return;
  if (['jsonwebtoken', 'jws', 'jose'].includes(binding?.library)) {
    const family = joseFamily(raw, jweKind);
    return family === 'ML-DSA' && binding.library !== 'jose' ? undefined : family;
  }
  if (cryptoBinding(binding) && ['generateKey', 'generateKeySync'].includes(binding.method)) {
    return new Map([['aes', 'AES'], ['hmac', 'HMAC']]).get(raw);
  }
  if (cryptoBinding(binding) && ['argon2', 'argon2Sync'].includes(binding.method)) {
    return new Map([['argon2d', 'Argon2d'], ['argon2i', 'Argon2i'], ['argon2id', 'Argon2id']]).get(raw);
  }
  if (binding?.webWrapping) {
    return new Map([['aes-kw', 'AES-KW'], ['aes-cbc', 'AES-CBC'], ['aes-gcm', 'AES-GCM'],
      ['aes-ctr', 'AES-CTR'], ['rsa-oaep', 'RSA']]).get(raw.toLowerCase());
  }
  const name = raw.toLowerCase();
  let family = algorithms.get(name) ?? nativeSignatureDigestAlias(name, binding);
  if (raw === 'secp256k1' && cryptoBinding(binding) &&
      (['createECDH', 'createPrivateKey', 'createPublicKey'].includes(binding.method) ||
        binding.nativeCurve === true)) family = 'secp256k1';
  if (!family) {
    const aes = /^aes-(128|192|256)-(gcm|cbc|ecb|ctr|ccm|cfb|ofb)$/.exec(name);
    if (aes) family = 'AES-' + aes[2].toUpperCase();
    else if (/^des-ede(?:3)?(?:-(?:cbc|ecb|cfb|ofb))?$/.test(name)) family = '3DES';
    else if (/^des-(?:cbc|ecb|cfb|ofb)$/.test(name)) family = 'DES';
    else if (/^bf-(?:cbc|ecb|cfb|ofb)$/.test(name)) family = 'Blowfish';
  }
  if (binding?.library === 'webcrypto' && /^(?:en|de)capsulate(?:Bits|Key)$/.test(binding.method)) {
    return family === 'ML-KEM' ? family : undefined;
  }
  if (cryptoBinding(binding)) {
    const method = binding.method;
    const digest = /^(?:MD5|SHA-\d+|SHA3-\d+)$/.test(family ?? '');
    if (['createHash', 'hash', 'createHmac', 'pbkdf2', 'pbkdf2Sync', 'hkdf', 'hkdfSync', 'createSign', 'createVerify', 'sign', 'verify'].includes(method)) {
      return digest ? family : undefined;
    }
    if (['createCipheriv', 'createDecipheriv', 'createCipher', 'createDecipher'].includes(method)) {
      return /^(?:AES-|DES$|3DES$|RC4$|Blowfish$|ChaCha20)/.test(family ?? '') ? family : undefined;
    }
    if (['generateKeyPair', 'generateKeyPairSync', 'createECDH'].includes(method)) {
      return /^(?:P-(?:256|384|521)|secp256k1|RSA|Ed25519|X25519|DSA|DH|ML-KEM|ML-DSA|SLH-DSA)$/.test(family ?? '') ? family : undefined;
    }
  }
  return family;
}

export function algorithmEvidence(raw, binding, jweKind) {
  if (typeof raw === 'string') {
    const algorithm = familyOf(raw, binding, jweKind) ?? null;
    if (!algorithm) return { algorithm };
    const name = raw.toLowerCase();
    const aes = /^aes-(128|192|256)-(gcm|cbc|ecb|ctr|ccm|cfb|ofb)$/.exec(name);
    const pq = /^ml-(kem|dsa)-(512|768|1024|44|65|87)$/.exec(name);
    const parameters = {};
    if (['jose', 'jws', 'jsonwebtoken'].includes(binding?.library)) parameters.joseAlgorithm = raw;
    const jweSize = jweKind && /^A(128|192|256)(?:KW|GCM|GCMKW)$/.exec(raw);
    if (jweSize && ['AES-KW', 'AES-GCM'].includes(algorithm)) parameters.parameterSetIdentifier = jweSize[1];
    if (aes && algorithm === 'AES-' + aes[2].toUpperCase()) parameters.parameterSetIdentifier = aes[1];
    if (pq && algorithm === 'ML-' + pq[1].toUpperCase() &&
        (pq[1] === 'kem' ? ['512', '768', '1024'] : ['44', '65', '87']).includes(pq[2])) {
      parameters.parameterSetIdentifier = pq[2];
    }
    return { algorithm, ...(Object.keys(parameters).length ? { parameters } : {}) };
  }
  if (!raw?.alternatives) return { algorithm: null };
  const families = raw.alternatives.map(value =>
    familyOf(value, binding, jweKind));
  const possibleAlgorithms = [...new Set(families.filter(Boolean))].sort();
  return {
    algorithm: null,
    ...(possibleAlgorithms.length ? {
      possibleAlgorithms,
      possibleAlgorithmsIncomplete: families.some(value => value === undefined)
    } : {})
  };
}
