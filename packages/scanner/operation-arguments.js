import ts from 'typescript';
import { jweSuiteComponents } from '../core/jwe-evidence.js';
import { cryptoBinding } from './module-binding.js';
import { stringLiteralValue, property, plainOptions, unwrapKeyExpression } from './ast-values.js';
import { singleUseBuilder } from './binding-flow.js';

function verificationAllowlist(context, argument, field = 'algorithms') {
  const options = unwrapKeyExpression(argument);
  const record = options && unwrapKeyExpression(ts.isIdentifier(options) ? singleUseBuilder(context, options) : options);
  if (!plainOptions(record)) return [undefined];
  const propertyValue = unwrapKeyExpression(property(record, field));
  const value = propertyValue && unwrapKeyExpression(ts.isIdentifier(propertyValue)
    ? singleUseBuilder(context, propertyValue) : propertyValue);
  return value && ts.isArrayLiteralExpression(value) && value.elements.length
    ? [...value.elements] : [undefined];
}

export function argumentsFor(context, binding, args) {
  const operation = operationArguments(context, binding, args);
  if (operation && args.some(ts.isSpreadElement)) {
    if (binding.library === 'webcrypto' && ['wrapKey', 'unwrapKey'].includes(binding.method)) {
      return { ...operation, values: operation.values.map(value => ({ ...value, argument: undefined })) };
    }
    return { ...operation, values: operation.values.some(value => value?.jweKind)
      ? [...new Map(operation.values.map(value => [value.jweKind, { jweKind: value.jweKind, purpose: value.purpose }])).values()]
      : [undefined] };
  }
  if (!operation || binding.library !== 'jose') return operation;
  return { ...operation, values: operation.values.flatMap(value => {
    if (!value?.jweKind) return [value];
    const suite = stringLiteralValue(unwrapKeyExpression(value.argument));
    const components = jweSuiteComponents(suite, value.purpose);
    return components ? components.map(component => ({ ...value, jweComponent: component })) : [value];
  }) };
}

function operationArguments(context, binding, args) {
  const { library, method } = binding;
  if (library === 'webcrypto') {
    if (method === 'wrapKey' || method === 'unwrapKey') {
      const purpose = method === 'wrapKey' ? 'key-wrap' : 'key-unwrap';
      return { purpose, values: [
        { argument: args[3], field: 'name', allowString: true, purpose, webWrapping: true },
        ...(method === 'unwrapKey' ? [{ argument: args[4], field: 'name', allowString: true, purpose: 'key-import' }] : [])
      ] };
    }
    if (method === 'exportKey' || method === 'getPublicKey') return { purpose: 'key-export', values: [undefined] };
    const encapsulation = /^(en|de)capsulate(?:Bits|Key)$/.exec(method);
    if (encapsulation) {
      return { purpose: encapsulation[1] + 'capsulation', values: [{ argument: args[0], field: 'name', allowString: true }] };
    }
    const positions = { digest: ['hash', 0], generateKey: ['key-generation', 0],
      sign: ['signature', 0], verify: ['verification', 0], encrypt: ['encryption', 0],
      decrypt: ['decryption', 0], deriveBits: ['key-derivation', 0], deriveKey: ['key-derivation', 0],
      importKey: ['key-import', 2] };
    if (!Object.hasOwn(positions, method)) return;
    const [purpose, index] = positions[method];
    const argument = args[index];
    return { purpose, values: [{ argument, field: 'name', allowString: true,
      ...(method === 'importKey' && stringLiteralValue(args[0]) === 'jwk' ? { webJwk: args[1] } : {}) }] };
  }
  if (library === 'jws') {
    if (['sign', 'createSign'].includes(method)) {
      return { purpose: 'signature', values: [{ jwsHeader: true, argument: args[0] }] };
    }
    if (method === 'verify') return { purpose: 'verification', values: [args[1]] };
    return;
  }
  if (library === 'jsonwebtoken') {
    if (method === 'sign') return { purpose: 'signature', values: [{ jwtOptions: true, argument: args[2] }] };
    if (method === 'verify') {
      return { purpose: 'verification', algorithmRole: 'allowlist', values: verificationAllowlist(context, args[2]) };
    }
    return;
  }
  if (library === 'jose') {
    if (['EncryptJWT.encrypt', 'CompactEncrypt.encrypt', 'FlattenedEncrypt.encrypt'].includes(method)) {
      const header = plainOptions(binding.header) ? binding.header : undefined;
      return { purpose: 'encryption', values: [
        { jweKind: 'key', purpose: 'key-management', argument: property(header, 'alg') },
        { jweKind: 'content', purpose: 'encryption', argument: property(header, 'enc') }
      ] };
    }
    if (['jwtDecrypt', 'compactDecrypt', 'flattenedDecrypt', 'generalDecrypt'].includes(method)) {
      return { purpose: 'decryption', algorithmRole: 'allowlist', values: [
        ...verificationAllowlist(context, args[2], 'keyManagementAlgorithms').map(argument =>
          ({ jweKind: 'key', purpose: 'key-management', argument })),
        ...verificationAllowlist(context, args[2], 'contentEncryptionAlgorithms').map(argument =>
          ({ jweKind: 'content', purpose: 'decryption', argument }))
      ] };
    }
    if (['SignJWT.sign', 'CompactSign.sign', 'FlattenedSign.sign'].includes(method)) {
      return { purpose: 'signature', values: [{ argument: binding.header, field: 'alg' }] };
    }
    if (['jwtVerify', 'compactVerify', 'flattenedVerify', 'generalVerify'].includes(method)) {
      return { purpose: 'verification', algorithmRole: 'allowlist', values: verificationAllowlist(context, args[2]) };
    }
    if (method === 'importJWK') {
      return { purpose: 'key-import', values: [args[1] ?? { argument: args[0], field: 'alg', joseJwk: true }] };
    }
    if (method === 'GeneralSign.sign') return { purpose: 'signature', values: binding.entries };
    if (method === 'GeneralEncrypt.encrypt') return { purpose: 'encryption', values: binding.entries };
    if (method === 'UnsecuredJWT.encode' || method === 'UnsecuredJWT.decode') {
      return { purpose: method.endsWith('encode') ? 'signature' : 'verification', values: [{ identifier: 'none' }] };
    }
    if (['exportJWK', 'exportPKCS8', 'exportSPKI'].includes(method)) return { purpose: 'key-export', values: [undefined] };
    if (method === 'calculateJwkThumbprint' || method === 'calculateJwkThumbprintUri') {
      const digest = new Map([['sha256', 'SHA-256'], ['sha384', 'SHA-384'], ['sha512', 'SHA-512']])
        .get(stringLiteralValue(unwrapKeyExpression(args[1])));
      return { purpose: 'hash', values: [digest ? { fixed: digest } : undefined] };
    }
    if (['createLocalJWKSet', 'createRemoteJWKSet', 'EmbeddedJWK'].includes(method)) {
      return { purpose: 'key-import', values: [undefined] };
    }
    if (['importSPKI', 'importPKCS8', 'importX509', 'generateKeyPair', 'generateSecret'].includes(method)) {
      return { purpose: method.startsWith('import') ? 'key-import' : 'key-generation', values: [args[method.startsWith('import') ? 1 : 0]] };
    }
    return;
  }
  if (library === 'crypto-js') {
    const hashes = new Map([['MD5','MD5'], ['SHA1','SHA-1'], ['SHA224','SHA-224'], ['SHA256','SHA-256'], ['SHA384','SHA-384'], ['SHA512','SHA-512']]);
    if (hashes.has(method)) return { purpose: 'hash', values: [{ fixed: hashes.get(method) }] };
    const mac = /^Hmac(MD5|SHA1|SHA224|SHA256|SHA384|SHA512)$/.exec(method);
    if (mac) return { purpose: 'mac', values: [{ fixed: 'HMAC' }, { fixed: hashes.get(mac[1]) }] };
    if (method === 'PBKDF2') return { purpose: 'key-derivation', values: [{ fixed: 'PBKDF2' }] };
    return;
  }
  if (library === 'node-forge') {
    if (method === 'pki.rsa.generateKeyPair') return { purpose: 'key-generation', values: [{ fixed: 'RSA' }] };
    return;
  }
  if (!cryptoBinding(binding)) return;
  if (['createPrivateKey', 'createPublicKey', 'createSecretKey'].includes(method)) {
    return { purpose: 'key-import', values: [args.length === 1 && method !== 'createSecretKey'
      ? { nativeKeyImport: true, binding, argument: args[0] } : undefined] };
  }
  const positions = {
    createHash: ['hash', 0], hash: ['hash', 0], createHmac: ['mac', 0],
    createECDH: ['key-agreement', 0],
    generateKey: ['key-generation', 0], generateKeySync: ['key-generation', 0],
    argon2: ['key-derivation', 0], argon2Sync: ['key-derivation', 0], 'KeyObject.from': ['key-import', null],
    generateKeyPair: ['key-generation', 0], generateKeyPairSync: ['key-generation', 0],
    createSign: ['signature-digest', 0], createVerify: ['verification-digest', 0],
    sign: ['signature', 0], verify: ['verification', 0],
    createCipheriv: ['encryption', 0], createDecipheriv: ['decryption', 0],
    createCipher: ['encryption', 0], createDecipher: ['decryption', 0],
    pbkdf2: ['key-derivation', 4], pbkdf2Sync: ['key-derivation', 4],
    hkdf: ['key-derivation', 0], hkdfSync: ['key-derivation', 0],
    scrypt: ['key-derivation', null], scryptSync: ['key-derivation', null],
    publicEncrypt: ['encryption', null], privateDecrypt: ['decryption', null],
    privateEncrypt: ['private-key-operation', null], publicDecrypt: ['public-key-operation', null],
    createDiffieHellman: ['key-agreement', null], createDiffieHellmanGroup: ['key-agreement', null],
    getDiffieHellman: ['key-agreement', null], diffieHellman: ['key-agreement', null],
    encapsulate: ['encapsulation', null], decapsulate: ['decapsulation', null]
  };
  if (!Object.hasOwn(positions, method)) return;
  const [purpose, index] = positions[method];
  let value = index === null ? undefined : args[index];
  if ((method === 'generateKeyPair' || method === 'generateKeyPairSync') &&
      value && ts.isStringLiteral(value) && value.text === 'ec') value = { argument: args[1], field: 'namedCurve', nativeCurve: true };
  if (['createDiffieHellman', 'createDiffieHellmanGroup', 'getDiffieHellman'].includes(method)) value = { fixed: 'DH' };
  const values = [value];
  if (['pbkdf2', 'pbkdf2Sync', 'hkdf', 'hkdfSync'].includes(method)) {
    values.unshift({ fixed: method.startsWith('pbkdf2') ? 'PBKDF2' : 'HKDF' });
  } else if (['scrypt', 'scryptSync'].includes(method)) {
    values[0] = { fixed: 'scrypt' };
  }
  return { purpose, values };
}
