import ts from 'typescript';
import { memberAccess } from './module-binding.js';
import { stringLiteralValue, property, plainOptions, unwrapKeyExpression } from './ast-values.js';
import { localRecord } from './record-values.js';
import { evidenceState, destructuredKeyGeneration } from './key-evidence.js';
import { singleUseBuilder, callee } from './binding-flow.js';

function webCryptoEcOptions(context, argument) {
  const options = localRecord(context, unwrapKeyExpression(argument), evidenceState());
  if (!plainOptions(options)) return;
  const name = stringLiteralValue(unwrapKeyExpression(property(options, 'name')))?.toUpperCase();
  const curve = stringLiteralValue(unwrapKeyExpression(property(options, 'namedCurve')));
  if (['ECDSA', 'ECDH'].includes(name) && ['P-256', 'P-384', 'P-521'].includes(curve)) {
    return { name, curve, literal: unwrapKeyExpression(property(options, 'namedCurve')) };
  }
}

function webCryptoEcKey(context, key, role, name) {
  key = unwrapKeyExpression(key);
  if (!key) return;
  const member = memberAccess(key);
  const pair = member?.name === role && ts.isIdentifier(member.receiver)
    ? singleUseBuilder(context, member.receiver) : undefined;
  const generation = destructuredKeyGeneration(context, key, role) ?? pair;
  let initializer = generation ?? (ts.isIdentifier(key) ? singleUseBuilder(context, key) : undefined);
  initializer = unwrapKeyExpression(initializer);
  if (!initializer || !ts.isAwaitExpression(initializer)) return;
  const call = unwrapKeyExpression(initializer.expression);
  if (!call || !ts.isCallExpression(call) || call.questionDotToken || call.arguments.some(ts.isSpreadElement)) return;
  const binding = callee(context, call.expression);
  if (binding?.library !== 'webcrypto') return;
  if (generation) {
    if (binding.method !== 'generateKey' || call.arguments.length !== 3) return;
  } else {
    if (binding.method !== 'importKey' || call.arguments.length !== 5 ||
        stringLiteralValue(call.arguments[0]) !== (role === 'privateKey' ? 'pkcs8' : 'spki')) return;
  }
  const result = webCryptoEcOptions(context, call.arguments[generation ? 0 : 2]);
  if (result?.name === name) return result.curve;
}

export function webCryptoEcEvidence(context, binding, call, value, raw) {
  if (binding.library !== 'webcrypto' || value?.webWrapping ||
      call.questionDotToken || call.arguments.some(ts.isSpreadElement) ||
      typeof raw !== 'string' || !['ECDSA', 'ECDH'].includes(raw.toUpperCase())) return;
  const name = raw.toUpperCase();
  const method = binding.method;
  if (['generateKey', 'importKey', 'unwrapKey'].includes(method)) {
    if (call.arguments.length !== ({ generateKey: 3, importKey: 5, unwrapKey: 7 })[method]) return;
    const result = webCryptoEcOptions(context, value.argument);
    if (result?.name === name) return { algorithm: result.curve, literal: result.literal };
    return;
  }
  const args = call.arguments;
  if (name === 'ECDSA' && ['sign', 'verify'].includes(method) &&
      args.length === (method === 'sign' ? 3 : 4)) {
    const options = localRecord(context, unwrapKeyExpression(value.argument), evidenceState());
    if (!plainOptions(options)) return;
    const hash = unwrapKeyExpression(property(options, 'hash'));
    const literal = plainOptions(hash) ? unwrapKeyExpression(property(hash, 'name')) : hash;
    const configuredHash = stringLiteralValue(literal)?.toUpperCase();
    if (!['SHA-1', 'SHA-256', 'SHA-384', 'SHA-512'].includes(configuredHash)) return;
    const curve = webCryptoEcKey(context, args[1], method === 'sign' ? 'privateKey' : 'publicKey', name);
    if (curve) return { algorithm: curve, parameters: { configuredHash } };
  }
  if (name === 'ECDH' && ['deriveBits', 'deriveKey'].includes(method) &&
      args.length === (method === 'deriveBits' ? 3 : 5)) {
    const options = unwrapKeyExpression(value.argument);
    if (!plainOptions(options)) return;
    const privateCurve = webCryptoEcKey(context, args[1], 'privateKey', name);
    const publicCurve = webCryptoEcKey(context, property(options, 'public'), 'publicKey', name);
    if (privateCurve && privateCurve === publicCurve) return { algorithm: privateCurve, purpose: 'key-agreement' };
  }
}

export function webCryptoHashParameters(binding, value, raw) {
  if (binding.library !== 'webcrypto' || value?.webWrapping || typeof raw !== 'string') return;
  const keyHash = ['generateKey', 'importKey', 'unwrapKey'].includes(binding.method) &&
    /^(?:RSA-OAEP|RSA-PSS|RSASSA-PKCS1-v1_5|HMAC)$/i.test(raw);
  const derivationHash = ['deriveBits', 'deriveKey'].includes(binding.method) && /^(?:HKDF|PBKDF2)$/i.test(raw);
  if (!keyHash && !derivationHash) return;
  const options = unwrapKeyExpression(value.argument);
  if (!plainOptions(options)) return;
  const name = stringLiteralValue(unwrapKeyExpression(property(options, 'name')));
  if (name !== raw) return;
  const hash = unwrapKeyExpression(property(options, 'hash'));
  const literal = plainOptions(hash) ? unwrapKeyExpression(property(hash, 'name')) : hash;
  const configuredHash = stringLiteralValue(literal)?.toUpperCase();
  if (!/^(?:SHA-1|SHA-256|SHA-384|SHA-512)$/.test(configuredHash ?? '')) return;
  const rsaScheme = ['RSA-PSS', 'RSA-OAEP', 'RSASSA-PKCS1-v1_5'].find(
    scheme => scheme.toUpperCase() === raw.toUpperCase());
  return { configuredHash, ...(keyHash && rsaScheme ? { rsaScheme } : {}) };
}
