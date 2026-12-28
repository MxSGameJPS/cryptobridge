const signed = Object.freeze([Object.freeze({ purpose: 'mac', algorithm: 'HMAC', parameters: Object.freeze({ configuredHash: 'SHA-256' }) })]);

// EN: Version 1.0.0 signs with SHA-512, so it stays outside the interval on purpose.
// ES: La versión 1.0.0 firma con SHA-512; queda fuera del intervalo a propósito.
// PT: A versão 1.0.0 assina com SHA-512; fica fora do intervalo de propósito.
export const cookieSignature = Object.freeze({
  name: 'cookie-signature',
  ranges: [['1.0.1', '1.2.2']],
  operations: Object.freeze({ sign: signed, unsign: signed }),
  auxiliaries: Object.freeze([])
});
