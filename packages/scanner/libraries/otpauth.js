import ts from 'typescript';
import { erasedExpression } from '../ast-values.js';

const accepted = /^SHA-?(1|256|384|512)$/i;

const bare = expression => {
  while (expression && erasedExpression(expression)) expression = expression.expression;
  return expression;
};

// EN: `open` marks options that cannot be read in full; `hidden`, those that may carry an unseen `hmac`.
// ES: `open` marca opciones que no se pueden leer por completo; `hidden`, las que pueden traer un `hmac` no visto.
// PT: `open` marca opções que não dão para ler por inteiro; `hidden`, as que podem trazer um `hmac` não visto.
function readOptions({ arguments: args = [] }) {
  const fields = new Map();
  if (!args.length) return { fields, open: false };
  const record = bare(args[0]);
  if (args.some(ts.isSpreadElement) || !ts.isObjectLiteralExpression(record)) return { fields, open: true, hidden: true };
  const seen = new Set();
  let open = false, hidden = false;
  for (const property of record.properties) {
    const { name } = property;
    const readable = name && (ts.isIdentifier(name) || ts.isStringLiteral(name)) && name.text !== '__proto__';
    if (!readable || seen.has(name.text) ||
        !(ts.isPropertyAssignment(property) || ts.isShorthandPropertyAssignment(property) || ts.isMethodDeclaration(property))) {
      open = true;
      hidden ||= !readable || name.text === 'hmac';
      continue;
    }
    seen.add(name.text);
    const value = ts.isPropertyAssignment(property) ? property.initializer
      : ts.isShorthandPropertyAssignment(property) ? name : property;
    const literal = bare(value);
    if (!(ts.isIdentifier(literal) && literal.text === 'undefined')) fields.set(name.text, value);
  }
  return { fields, open, hidden };
}

// EN: SHA-1 only when the options prove the default; an unread hash stays off.
// ES: SHA-1 solo cuando las opciones prueban el valor predeterminado; un hash no leído queda fuera.
// PT: SHA-1 só quando as opções provam o padrão; hash não lido fica de fora.
function evidence(origin, constant) {
  if (ts.isCallExpression(origin) && !origin.arguments.length) return {};
  const { fields, open, hidden } = readOptions(origin);
  if (hidden || fields.has('hmac')) return { algorithm: null };
  if (open) return {};
  if (!fields.has('algorithm')) return { parameters: { configuredHash: 'SHA-1' } };
  const match = accepted.exec(constant(fields.get('algorithm')) ?? '');
  return match ? { parameters: { configuredHash: 'SHA-' + match[1] } } : {};
}

// EN: What a constructor call does, and whether its instance has calls to follow.
// ES: Lo que hace un constructor y si su instancia tiene llamadas que seguir.
// PT: O que o construtor faz e se a instância tem chamadas a seguir.
function construct(group, node) {
  if (group !== 'Secret' && group !== 'HOTP' && group !== 'TOTP') return;
  const { fields, open } = readOptions(node);
  if (group === 'Secret') {
    if (open) return { warn: true };
    return { register: fields.has('buffer') ? 'operation' : 'auxiliary' };
  }
  const register = fields.has('secret') || open ? undefined : 'auxiliary';
  return { register, warn: open, follow: true };
}

const mac = Object.freeze([Object.freeze({ purpose: 'mac', algorithm: 'HMAC', evidence })]);
const imported = Object.freeze([Object.freeze({ purpose: 'key-import', algorithm: null })]);

export const otpauth = Object.freeze({
  name: 'otpauth',
  ranges: [['9.0.2', '9.0.2'], ['9.6.0', '9.6.0']],
  operations: Object.freeze({
    'HOTP.generate': mac, 'HOTP.validate': mac, 'TOTP.generate': mac, 'TOTP.validate': mac,
    Secret: imported, 'Secret.fromBase32': imported, 'Secret.fromHex': imported, 'Secret.fromUTF8': imported,
    'Secret.fromLatin1': imported, 'URI.parse': imported
  }),
  auxiliaries: Object.freeze(['URI.stringify', 'TOTP.counter', 'TOTP.remaining']),
  values: Object.freeze(['version']),
  random: Object.freeze({ Secret: 'randomness', HOTP: 'randomness', TOTP: 'randomness' }),
  returnsInstance: Object.freeze(['URI.parse']),
  construct
});
