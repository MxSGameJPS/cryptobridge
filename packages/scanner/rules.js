// These are lexical indicators, not proof that a cryptographic operation runs.
export const rules = [
  { algorithm: 'P-256', pattern: /\b(?:P-256|prime256v1|secp256r1|ES256)\b/i },
  { algorithm: 'RSA', pattern: /\b(?:RSA|RS256|RS384|RS512|PS256|PS384|PS512)\b/i },
  { algorithm: 'Ed25519', pattern: /\bEd25519\b/i },
  { algorithm: 'X25519', pattern: /\bX25519\b/i },
  { algorithm: 'ML-KEM', pattern: /\bML-KEM(?:-\d+)?\b/i },
  { algorithm: 'ML-DSA', pattern: /\bML-DSA(?:-\d+)?\b/i },
  { algorithm: 'SLH-DSA', pattern: /\bSLH-DSA(?:-[a-z0-9-]+)?\b/i },
  { algorithm: 'SHA-1', pattern: /\bSHA-?1\b/i },
  { algorithm: 'MD5', pattern: /\bMD5\b/i }
];
