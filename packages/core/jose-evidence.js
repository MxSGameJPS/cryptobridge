const signatureFamilies = new Map([
  ['none', 'none'], ['HS256', 'HMAC'], ['HS384', 'HMAC'], ['HS512', 'HMAC'],
  ['ES256', 'P-256'], ['ES384', 'P-384'], ['ES512', 'P-521'],
  ['RS256', 'RSA'], ['RS384', 'RSA'], ['RS512', 'RSA'],
  ['PS256', 'RSA'], ['PS384', 'RSA'], ['PS512', 'RSA'], ['Ed25519', 'Ed25519'],
  ['ML-DSA-44', 'ML-DSA'], ['ML-DSA-65', 'ML-DSA'], ['ML-DSA-87', 'ML-DSA']
]);

export function joseFamily(identifier, domain) {
  if (typeof identifier !== 'string') return;
  if (domain === 'key') {
    if (['RSA-OAEP', 'RSA-OAEP-256'].includes(identifier)) return 'RSA';
    if (/^A(?:128|192|256)KW$/.test(identifier)) return 'AES-KW';
    if (/^A(?:128|192|256)GCMKW$/.test(identifier)) return 'AES-GCM';
    return;
  }
  if (domain === 'content') return /^A(?:128|192|256)GCM$/.test(identifier) ? 'AES-GCM' : undefined;
  if (domain === undefined) return signatureFamilies.get(identifier);
}
