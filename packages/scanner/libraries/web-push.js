const part = (purpose, algorithm, parameters) =>
  Object.freeze({ purpose, algorithm, ...(parameters ? { parameters: Object.freeze(parameters) } : {}) });
const vapid = part('signature', 'ECDSA', { curve: 'P-256', configuredHash: 'SHA-256' });
const sealed = [part('key-agreement', 'ECDH', { curve: 'P-256' }),
  part('key-derivation', 'HKDF', { configuredHash: 'SHA-256' }),
  part('encryption', 'AES-GCM', { parameterSetIdentifier: '128' })];
const request = Object.freeze([vapid, ...sealed].map(item => Object.freeze({ ...item, conditional: true })));

export const webPush = Object.freeze({
  name: 'web-push',
  ranges: [['3.1.0', '3.6.7'], ['4.0.0', '4.0.0']],
  operations: Object.freeze({
    generateVAPIDKeys: Object.freeze([part('key-generation', 'P-256')]),
    getVapidHeaders: Object.freeze([vapid]),
    encrypt: Object.freeze(sealed),
    sendNotification: request,
    generateRequestDetails: request
  }),
  auxiliaries: Object.freeze(['setVapidDetails', 'setGCMAPIKey']),
  values: Object.freeze(['WebPushError', 'supportedContentEncodings'])
});
