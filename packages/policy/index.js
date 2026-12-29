import { staticParameterEvidence } from '../core/parameter-evidence.js';
import { assessParameters } from './parameters.js';

export const policy = Object.freeze({
  version: '0.6.4',
  statuses: Object.freeze({
    'P-256': 'review',
    secp256k1: 'review',
    RSA: 'review',
    Ed25519: 'review',
    X25519: 'review',
    'ML-KEM': 'verify-context',
    'ML-DSA': 'verify-context',
    'SLH-DSA': 'verify-context',
    'SHA-1': 'review',
    MD5: 'review',
    'SHA-256': 'verify-context',
    'SHA-384': 'verify-context',
    'SHA-512': 'verify-context',
    'AES-GCM': 'verify-context',
    'AES-CBC': 'review',
    HMAC: 'verify-context',
    none: 'blocked',
    'P-384': 'review', 'P-521': 'review', DSA: 'review', DH: 'review',
    DES: 'review', '3DES': 'review', RC4: 'review', Blowfish: 'review',
    'AES-ECB': 'review', 'AES-CTR': 'verify-context', 'AES-CCM': 'verify-context',
    'AES-CFB': 'review', 'AES-OFB': 'review', 'AES-KW': 'verify-context',
    ChaCha20: 'review', 'ChaCha20-Poly1305': 'verify-context',
    PBKDF2: 'verify-context', HKDF: 'verify-context', scrypt: 'verify-context',
    AES: 'verify-context', Argon2d: 'verify-context', Argon2i: 'verify-context', Argon2id: 'verify-context',
    'SHA-224': 'verify-context', 'SHA3-256': 'verify-context', 'SHA3-512': 'verify-context',
    bcrypt: 'verify-context', ECDSA: 'review', ECDH: 'review', Schnorr: 'review'
  }),
  risks: Object.freeze({
    MD5: 'high', 'SHA-1': 'high', none: 'high', DES: 'high', '3DES': 'high',
    RC4: 'high', 'AES-ECB': 'high', Blowfish: 'elevated', DSA: 'elevated',
    'AES-CBC': 'context-dependent', RSA: 'context-dependent',
    Ed25519: 'context-dependent', 'P-256': 'context-dependent', secp256k1: 'context-dependent',
    'ML-KEM': 'context-dependent', 'ML-DSA': 'context-dependent', ECDSA: 'context-dependent',
    ECDH: 'context-dependent', Schnorr: 'context-dependent'
  }),
  rules: Object.freeze(['MD5', 'SHA-1'].flatMap(algorithm =>
    ['signature', 'signature-digest', 'verification', 'verification-digest'].map(purpose =>
      Object.freeze({ algorithm, purpose, status: 'blocked' }))))
});

function assessment(algorithm, finding, activePolicy) {
  if (typeof algorithm !== 'string') return { status: 'unknown' };
  const status = Object.hasOwn(activePolicy.statuses, algorithm)
    ? activePolicy.statuses[algorithm] : 'unknown';
  const rule = finding.confidence === 'static-call' && activePolicy.rules?.find(item =>
    item.algorithm === algorithm && item.purpose === finding.purpose);
  const risk = activePolicy.risks && Object.hasOwn(activePolicy.risks, algorithm)
    ? activePolicy.risks[algorithm] : undefined;
  return {
    status: rule ? rule.status : status,
    ...(risk ? { risk } : {}),
    ...(rule ? { policyContext: rule.purpose } : {})
  };
}

export function evaluate(findings, activePolicy = policy) {
  return findings.map(finding => {
    const { status, risk, policyContext, possibleAlgorithmStatuses, configuredHashAssessment, parameterAssessment, ...evidence } = finding;
    const primary = assessment(evidence.algorithm, evidence, activePolicy);
    const parameters = staticParameterEvidence(evidence);
    const configuredHash = parameters?.configuredHash;
    const assessedParameters = assessParameters(evidence, activePolicy.parameterRules, parameters);
    const hashAssessment = configuredHash
      ? { algorithm: configuredHash, ...assessment(configuredHash, evidence, activePolicy) } : undefined;
    return {
      ...evidence,
      ...primary,
      ...(hashAssessment ? {
        configuredHashAssessment: hashAssessment,
        ...(hashAssessment.status === 'blocked' ? { status: 'blocked' } : {})
      } : {}),
      ...(assessedParameters ? {
        parameterAssessment: assessedParameters,
        ...(assessedParameters.status === 'blocked' ? { status: 'blocked' } :
          assessedParameters.status === 'unknown' && primary.status !== 'blocked' && hashAssessment?.status !== 'blocked'
            ? { status: 'unknown' } : {})
      } : {}),
      ...(evidence.algorithm === null && Array.isArray(evidence.possibleAlgorithms) ? {
        possibleAlgorithmStatuses: evidence.possibleAlgorithms.map(algorithm => ({
          algorithm,
          ...assessment(algorithm, evidence, activePolicy)
        }))
      } : {})
    };
  });
}
