const otp = Object.freeze([Object.freeze({ purpose: 'mac', algorithm: 'HMAC', parameters: Object.freeze({ configuredHash: 'SHA-1' }) })]);

export const notp = Object.freeze({
  name: 'notp',
  ranges: [['2.0.0', '2.0.3']],
  operations: Object.freeze({ 'hotp.gen': otp, 'hotp.verify': otp, 'totp.gen': otp, 'totp.verify': otp }),
  auxiliaries: Object.freeze([])
});
