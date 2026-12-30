import ts from 'typescript';
import { erasedExpression, plainOptions, property, stringLiteralValue, unwrapKeyExpression } from '../ast-values.js';

const curves = new Set(['nistp256', 'nistp384', 'nistp521']);
const hashes = new Map([['md5', 'MD5'], ['sha1', 'SHA-1'], ['sha256', 'SHA-256'],
  ['sha384', 'SHA-384'], ['sha512', 'SHA-512']]);
const encryptedFormats = new Set(['openssh', 'ssh-private', 'ssh']);
const knownCipher = /^(?:3des-cbc|blowfish-cbc|aes(?:128|192|256)-(?:cbc|ctr|gcm@openssh\.com))$/;
const plainFormats = new Set(['pem', 'pkcs1', 'pkcs8', 'rfc4253', 'dnssec', 'putty']);
const generation = new Set(['generatePrivateKey', 'PrivateKey.generate']);
const publicKeys = new Set(['parseKey', 'Key.parse']);
const privateKeys = new Set(['parsePrivateKey', 'PrivateKey.parse']);
const certificates = new Set(['parseCertificate', 'Certificate.parse']);
const signedCertificates = new Set(['createCertificate', 'createSelfSignedCertificate', 'Certificate.create', 'Certificate.createSelfSigned']);
const top = [...generation, ...publicKeys, ...privateKeys, ...certificates, ...signedCertificates];
const auxiliaryCategories = Object.fromEntries([...certificates].map(name => [name, 'certificate']));
const keyData = new Set(['type', 'size', 'curve', 'comment', 'source']);
const certificateData = new Set(['serial', 'validFrom', 'validUntil', 'purposes']);
const nonCrypto = ['Key.isKey', 'PrivateKey.isPrivateKey', 'Certificate.isCertificate'];

const literal = node => stringLiteralValue(unwrapKeyExpression(node));
const hash = node => hashes.get(literal(node)?.toLowerCase()) ?? null;
const spread = call => call.arguments.some(ts.isSpreadElement);
const state = (kind, algorithm = null) => ({ kind, algorithm });

function generated(call) {
  if (spread(call)) return {};
  const type = literal(call.arguments[0]);
  if (type === 'ed25519') return { algorithm: 'Ed25519' };
  if (type !== 'ecdsa') return {};
  const options = unwrapKeyExpression(call.arguments[1]);
  const curve = !call.arguments[1] ? 'nistp256' : plainOptions(options)
    ? property(options, 'curve') ? literal(property(options, 'curve')) : 'nistp256' : undefined;
  return { algorithm: 'ECDSA', ...(curves.has(curve) ? { parameters: { curve } } : {}) };
}

// EN: Only private SSH-format writers honor passphrase; PEM and PKCS writers do not.
// ES: Solo los escritores SSH privados usan passphrase; PEM y PKCS no lo usan.
// PT: Só os gravadores SSH privados usam passphrase; PEM e PKCS não a usam.
function serialization(kind, call) {
  if (spread(call)) return;
  const [formatArg, optionsArg] = call.arguments;
  if (!optionsArg) return true;
  const format = literal(formatArg);
  const options = unwrapKeyExpression(optionsArg);
  if (!plainOptions(options)) return;
  const passphrase = property(options, 'passphrase');
  if (!passphrase) return true;
  if (kind === 'certificate' || kind === 'public' || plainFormats.has(format)) return true;
  if (!encryptedFormats.has(format)) return;
  const value = unwrapKeyExpression(passphrase);
  if (!value || ts.isIdentifier(value) && value.text === 'undefined' || value.kind === ts.SyntaxKind.NullKeyword) return;
  // EN: A cipher override can change or defeat encryption.
  // ES: Una cifra alternativa puede cambiar o impedir el cifrado.
  // PT: Uma cifra alternativa pode mudar ou impedir a cifragem.
  const cipher = property(options, 'cipher');
  if (cipher && !knownCipher.test(literal(cipher) ?? '')) return;
  return 'encrypt';
}

function inspect(method, call, trace) {
  const records = [];
  const derived = [];
  const add = (list, node, method, purpose, algorithm = null, parameters) =>
    list.push({ node, method, purpose, algorithm, ...(parameters ? { parameters } : {}) });
  let root;
  if (generation.has(method)) {
    const { algorithm = null, parameters } = generated(call);
    add(records, call, method, 'key-generation', algorithm, parameters);
    root = state('private', algorithm);
  } else if (publicKeys.has(method) || privateKeys.has(method)) {
    add(records, call, method, 'key-import');
    root = state(privateKeys.has(method) ? 'private' : 'public');
  } else if (certificates.has(method)) {
    records.push({ node: call, method, category: 'certificate' });
    root = state('certificate');
  } else if (signedCertificates.has(method)) {
    add(records, call, method, 'signature');
    root = state('certificate');
  } else if (nonCrypto.includes(method)) return { records, complete: true };
  else return;

  function member(current, name, node) {
    const { kind, algorithm } = current;
    // EN: Nested calls use the outer member's location to keep distinct sites.
    // ES: Las llamadas anidadas usan la ubicación del miembro exterior.
    // PT: Chamadas aninhadas usam a posição do membro externo.
    const at = ts.isCallExpression(node.expression.expression)
      ? node.expression.name ?? node.expression.argumentExpression : node;
    if (kind === 'signer' || kind === 'verifier') {
      if (name === 'update') return current;
      return name === (kind === 'signer' ? 'sign' : 'verify');
    }
    if (kind === 'dh') {
      if (name !== 'computeSecret') return false;
      add(derived, at, name, 'key-agreement', algorithm);
      return true;
    }
    if (kind === 'fingerprint') return name === 'toString' || name === 'matches';
    if (name === 'hash' || name === 'fingerprint') {
      const digest = !node.arguments.length && name === 'fingerprint' ? 'SHA-256' : hash(node.arguments[0]);
      add(derived, at, name, 'hash', digest);
      return name === 'fingerprint' ? state('fingerprint') : true;
    }
    if (name === 'toString' || name === 'toBuffer') {
      const decision = serialization(kind, node);
      if (decision === 'encrypt') add(derived, at, name, 'encryption');
      return Boolean(decision);
    }
    if (kind === 'certificate') {
      if (name === 'signWith' || name === 'isSignedBy' || name === 'isSignedByKey') {
        add(derived, at, name, name === 'signWith' ? 'signature' : 'verification');
        return true;
      }
      return ['isExpired', 'getExtension', 'getExtensions'].includes(name);
    }
    if (name === 'toPublic' && kind === 'private') return state('public', algorithm);
    if (name === 'createSign' && kind === 'private' || name === 'createVerify') {
      const digest = spread(node) ? null : hash(node.arguments[0]);
      add(derived, at, name, name === 'createSign' ? 'signature' : 'verification', algorithm,
        digest ? { configuredHash: digest } : undefined);
      return state(name === 'createSign' ? 'signer' : 'verifier');
    }
    if (name === 'createDiffieHellman' || name === 'createDH') {
      const agreement = algorithm === 'ECDSA' ? 'ECDH' : null;
      add(derived, at, name, 'key-agreement', agreement);
      return state('dh', agreement);
    }
    return false;
  }

  function readData({ kind }, use) {
    let access = use.parent;
    const fields = kind === 'certificate' ? certificateData
      : kind === 'private' || kind === 'public' ? keyData : undefined;
    if (!fields || !ts.isPropertyAccessExpression(access) || access.expression !== use ||
        access.questionDotToken || !fields.has(access.name.text)) return false;
    let remaining = 8;
    while (erasedExpression(access.parent)) {
      if (--remaining < 0) return false;
      access = access.parent;
    }
    const parent = access.parent;
    return !((ts.isCallExpression(parent) || ts.isNewExpression(parent) ||
      ts.isPropertyAccessExpression(parent) || ts.isElementAccessExpression(parent)) && parent.expression === access ||
      ts.isTaggedTemplateExpression(parent) && parent.tag === access);
  }

  const complete = trace(call, root, member, readData);
  return { records: complete ? [...records, ...derived] : records, complete };
}

export const sshpk = Object.freeze({
  name: 'sshpk',
  ranges: [['1.18.0', '1.18.0']],
  operations: Object.freeze(Object.fromEntries([...top, ...nonCrypto].map(name => [name, []]))),
  auxiliaries: Object.freeze([]),
  auxiliaryCategories,
  warningOnly: true,
  inspect
});
