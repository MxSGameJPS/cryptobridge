import { createPublicKey } from 'node:crypto';

const curves = new Map([
  ['prime256v1', 'P-256'], ['secp256r1', 'P-256'],
  ['secp384r1', 'P-384'], ['secp521r1', 'P-521']
]);

const publicKeyTypes = new Set([
  'ed25519', 'x25519',
  'ml-kem-512', 'ml-kem-768', 'ml-kem-1024',
  'ml-dsa-44', 'ml-dsa-65', 'ml-dsa-87'
]);

function decodeSpki(text, encoding) {
  if (typeof text !== 'string' || text.length > 16384) return;
  if (encoding === 'pem') {
    const match = /^-----BEGIN PUBLIC KEY-----\r?\n([A-Za-z0-9+/=\r\n]+)\r?\n-----END PUBLIC KEY-----(?:\r?\n)?$/.exec(text);
    if (!match) return;
    text = match[1].replace(/\r?\n/g, '');
    encoding = 'base64';
  }
  if (encoding === 'hex') {
    if (!/^(?:[0-9a-fA-F]{2})+$/.test(text)) return;
  } else if (encoding === 'base64') {
    if (!/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(text)) return;
  } else return;
  const bytes = Buffer.from(text, encoding);
  if (!bytes.length || bytes.length > 8192 ||
      bytes.toString(encoding) !== (encoding === 'hex' ? text.toLowerCase() : text)) return;
  return bytes;
}

export function publicSpkiType(text, encoding) {
  const bytes = decodeSpki(text, encoding);
  if (!bytes) return;
  try {
    const key = createPublicKey({ key: bytes, format: 'der', type: 'spki' });
    if (key.type !== 'public' || !key.export({ format: 'der', type: 'spki' }).equals(bytes)) return;
    if (['rsa', 'rsa-pss'].includes(key.asymmetricKeyType)) return 'rsa';
    if (publicKeyTypes.has(key.asymmetricKeyType)) return key.asymmetricKeyType;
    if (key.asymmetricKeyType === 'ec') return curves.get(key.asymmetricKeyDetails?.namedCurve);
  } catch {
    return;
  }
}
