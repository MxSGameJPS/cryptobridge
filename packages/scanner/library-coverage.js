import ts from 'typescript';
import { unbound } from './module-binding.js';
import { fileRole } from './lexical.js';

// EN: Closed list; only these names, or a supported name loaded by an unread subpath, may reach a report.
// ES: Lista cerrada; solo estos nombres, o un nombre soportado cargado por una subruta no leída, llegan a un informe.
// PT: Lista fechada; só estes nomes, ou um nome suportado carregado por subcaminho não lido, chegam a um relatório.
const unsupported = new Set(['cookie-signature', '@noble/hashes', '@noble/ciphers', '@noble/curves',
  '@noble/post-quantum', '@noble/ed25519', '@noble/secp256k1', 'jwa', 'tweetnacl', '@peculiar/x509',
  '@peculiar/webcrypto', 'webcrypto-core', 'hash.js', 'sha.js', 'ssh2', 'md5', 'sha1', 'pkijs', 'bcrypt',
  'bcryptjs', 'argon2', 'web-push', 'elliptic', 'create-hash', 'create-hmac', 'browserify-aes',
  'crypto-browserify', 'libsodium-wrappers', 'libsodium-wrappers-sumo', 'sodium-native', 'node-rsa',
  'js-sha256', 'js-sha3', 'js-sha512', 'otplib', 'speakeasy', 'ethereum-cryptography', 'hash-wasm',
  'iron-session', '@hapi/iron', 'openpgp', 'secp256k1', 'keccak', 'scrypt-js', 'node-jose', 'bip39',
  'nostr-tools', 'jwt-simple', 'sjcl', 'paseto', '@aws-crypto/sha256-js', '@node-rs/argon2',
  '@node-rs/bcrypt', 'blakejs', 'notp', 'password-hash', 'radius']);
const supported = new Set(['jsonwebtoken', 'jws', 'jose', 'crypto-js', 'node-forge']);
const maxLibraries = 16;

function typeOnlyElements(named) {
  return named.elements.length > 0 && named.elements.every(element => element.isTypeOnly);
}

function declaredSpecifier(node) {
  if (ts.isImportDeclaration(node)) {
    const clause = node.importClause;
    const named = clause?.namedBindings;
    if (clause?.isTypeOnly || clause && !clause.name && named && ts.isNamedImports(named) && typeOnlyElements(named)) return;
    return node.moduleSpecifier;
  }
  if (ts.isExportDeclaration(node)) {
    const clause = node.exportClause;
    if (node.isTypeOnly || clause && ts.isNamedExports(clause) && typeOnlyElements(clause)) return;
    return node.moduleSpecifier;
  }
  if (ts.isImportEqualsDeclaration(node) && !node.isTypeOnly && ts.isExternalModuleReference(node.moduleReference)) {
    return node.moduleReference.expression;
  }
}

function calledSpecifier(checker, node) {
  if (node.expression.kind === ts.SyntaxKind.ImportKeyword) return node.arguments[0];
  if (node.arguments.length === 1 && unbound(checker, node.expression, ['require'])) return node.arguments[0];
}

export function ambient(node, file) {
  return fileRole(file) === 'declaration' || Boolean(ts.findAncestor(node, item =>
    ts.isModuleDeclaration(item) && item.modifiers?.some(modifier => modifier.kind === ts.SyntaxKind.DeclareKeyword)));
}

export function unsupportedLibrary(checker, node, file) {
  const specifier = ts.isCallExpression(node) ? calledSpecifier(checker, node) : declaredSpecifier(node);
  if (!specifier || !ts.isStringLiteralLike(specifier)) return;
  const parts = specifier.text.split('/');
  const name = specifier.text.startsWith('@') ? parts.slice(0, 2).join('/') : parts[0];
  if (!(unsupported.has(name) || supported.has(name) && name !== specifier.text) || ambient(node, file)) return;
  return name;
}

export function boundedLibraries(names) {
  return [...names].sort().slice(0, maxLibraries);
}
