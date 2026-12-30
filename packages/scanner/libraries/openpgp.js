import ts from 'typescript';
import { erasedExpression, plainOptions, property, stringLiteralValue, unwrapKeyExpression } from '../ast-values.js';

const purposes = Object.freeze({
  generateKey: 'key-generation',
  readKey: 'key-import', readKeys: 'key-import', readPrivateKey: 'key-import', readPrivateKeys: 'key-import',
  encryptKey: 'encryption', decryptKey: 'decryption',
  encrypt: 'encryption', decrypt: 'decryption', sign: 'signature', verify: 'verification',
  generateSessionKey: 'key-generation', encryptSessionKey: 'key-management', decryptSessionKeys: 'key-management',
  reformatKey: 'key-management', revokeKey: 'key-management'
});
const formatting = ['createMessage', 'readMessage', 'readSignature', 'createCleartextMessage', 'readCleartextMessage', 'armor', 'unarmor'];
const instances = new Set(['readKey', 'readKeys', 'readPrivateKey', 'readPrivateKeys', 'encryptKey', 'decryptKey',
  'createMessage', 'readMessage', 'readSignature', 'createCleartextMessage', 'readCleartextMessage']);
const formatted = new Set(['generateKey', 'reformatKey', 'revokeKey', 'encrypt', 'encryptSessionKey', 'sign']);

const optionFields = Object.freeze({
  encrypt: ['message', 'encryptionKeys', 'signingKeys', 'signature'],
  decrypt: ['message', 'decryptionKeys', 'verificationKeys', 'signature'],
  sign: ['message', 'signingKeys'], verify: ['message', 'verificationKeys', 'signature'],
  encryptKey: ['privateKey'], decryptKey: ['privateKey'], reformatKey: ['privateKey'], revokeKey: ['key'],
  generateSessionKey: ['encryptionKeys'], encryptSessionKey: ['encryptionKeys'],
  decryptSessionKeys: ['message', 'decryptionKeys']
});
const listFields = new Set(['encryptionKeys', 'signingKeys', 'decryptionKeys', 'verificationKeys']);

// EN: Only a direct, closed options argument of a resolved OpenPGP call consumes an instance.
// ES: Solo un argumento de opciones cerrado de una llamada OpenPGP resuelta consume una instancia.
// PT: Só um argumento fechado de opções de uma chamada OpenPGP resolvida consome uma instância.
function instanceOption(use, targets) {
  let parent = use.parent;
  let list = false;
  if (ts.isArrayLiteralExpression(parent)) {
    if (parent.elements.length > 64 || !parent.elements.includes(use) || parent.elements.some(ts.isSpreadElement)) return false;
    list = true;
    use = parent;
    let remaining = 8;
    while (erasedExpression(use.parent)) {
      if (--remaining < 0) return false;
      use = use.parent;
    }
    parent = use.parent;
  }
  if (!(ts.isPropertyAssignment(parent) && parent.initializer === use ||
      ts.isShorthandPropertyAssignment(parent) && parent.name === use && !parent.objectAssignmentInitializer)) return false;
  const options = parent.parent;
  if (!plainOptions(options)) return false;
  const field = parent.name.text;
  if (list && !listFields.has(field)) return false;
  let argument = options;
  let remaining = 8;
  while (erasedExpression(argument.parent)) {
    if (--remaining < 0) return false;
    argument = argument.parent;
  }
  const call = argument.parent;
  const method = targets.get(call);
  return Boolean(method && call.arguments.length === 1 && call.arguments[0] === argument &&
    optionFields[method]?.includes(field));
}

const literal = node => stringLiteralValue(unwrapKeyExpression(node));

function generation(options, configured) {
  if (!options || literal(property(options, 'type')) !== 'rsa') return { algorithm: null };
  const raw = property(options, 'rsaBits');
  const bits = unwrapKeyExpression(raw);
  const number = bits && ts.isNumericLiteral(bits) ? Number(bits.text)
    : !raw && !configured && !property(options, 'config') ? 4096 : undefined;
  return { algorithm: 'RSA', ...(Number.isSafeInteger(number) && number > 0 && number <= 65536
    ? { parameters: { modulusLength: number } } : {}) };
}

// EN: A possible second action belongs to the same call-site, not a duplicate warning.
// ES: Una segunda acción posible pertenece al mismo sitio de llamada, no a un aviso duplicado.
// PT: Uma segunda ação possível pertence ao mesmo ponto de chamada, não a um aviso duplicado.
function additional(method, options) {
  const name = method === 'encrypt' ? 'signingKeys' : 'verificationKeys';
  const value = unwrapKeyExpression(property(options, name));
  if (!value || value.kind === ts.SyntaxKind.NullKeyword || ts.isArrayLiteralExpression(value) && !value.elements.length) return;
  return method === 'encrypt' ? 'signature' : 'verification';
}

function inspect(method, call, trace, configured) {
  if (!Object.hasOwn(purposes, method) && !formatting.includes(method)) return;
  const arg = unwrapKeyExpression(call.arguments[0]);
  const options = !call.arguments.some(ts.isSpreadElement) && plainOptions(arg) ? arg : undefined;
  const combined = method === 'encrypt' || method === 'decrypt';
  // EN: Hidden signing or verification options cannot be ruled out.
  // ES: No se pueden descartar opciones de firma o verificación ocultas.
  // PT: Não é possível descartar opções ocultas de assinatura ou verificação.
  if (combined && !options) return { records: [], complete: false };

  const records = [];
  if (Object.hasOwn(purposes, method)) {
    records.push({ node: call, method, purpose: purposes[method],
      ...(method === 'generateKey' ? generation(options, configured) : { algorithm: null }) });
    const secondary = combined && additional(method, options);
    if (secondary) records.push({ node: call, method, purpose: secondary, algorithm: null, conditional: true });
  }
  const format = options && property(options, 'format');
  const objectResult = instances.has(method) || formatted.has(method) &&
    (!options || format && !['armored', 'binary'].includes(literal(format)));
  // Object methods are intentionally not interpreted in this adapter.
  const complete = !objectResult || trace(call, {}, () => false);
  return { records, complete };
}

const v5 = ['5.11.3', '5.11.3'];
export const openpgp = Object.freeze({
  name: 'openpgp',
  ranges: [v5, ['6.4.0', '6.4.0']],
  methodRanges: { defaultNamespace: [v5] },
  defaultNamespaceInterval: 'defaultNamespace',
  configuration: 'config',
  operations: Object.freeze(Object.fromEntries(Object.keys(purposes).map(name => [name, []]))),
  auxiliaries: Object.freeze(formatting),
  values: Object.freeze(['config']),
  warningOnly: true,
  instanceOption,
  inspect
});
