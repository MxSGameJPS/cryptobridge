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
  '@node-rs/bcrypt', 'blakejs', 'notp', 'password-hash', 'radius', 'sshpk', 'otpauth', 'apache-md5', 'unix-crypt-td-js',
  'jsrsasign', 'ed2curve', 'eccrypto', 'blake3', 'blake2b', 'mlkem', 'selfsigned', 'diffie-hellman',
  '@node-rs/jsonwebtoken', 'iron-webcrypto', 'openid-client', 'oauth4webapi', 'acme-client']);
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

function packageImport(checker, node, file) {
  const specifier = ts.isCallExpression(node) ? calledSpecifier(checker, node) : declaredSpecifier(node);
  if (!specifier || !ts.isStringLiteralLike(specifier) || ambient(node, file)) return;
  const text = specifier.text;
  const firstSlash = text.indexOf('/');
  const end = text.startsWith('@') && firstSlash !== -1 ? text.indexOf('/', firstSlash + 1) : firstSlash;
  return { name: end === -1 ? text : text.slice(0, end), text };
}

// EN: Emit only a fixed term, never the untrusted package specifier.
// ES: Emitir solo un término fijo, nunca el nombre de paquete no confiable.
// PT: Emitir apenas um termo fixo, nunca o nome do pacote não confiável.
const suspectedPattern = /(?:^|[-_./@])(crypto|cryptography|cryptographic|crypt|cipher|encryption|encrypt|decryption|decrypt|hash|hashing|hmac|aes|rsa|ecdsa|ed25519|x25519|sha1|sha256|sha512|md5|bcrypt|argon2|scrypt|pbkdf2|hkdf|otp|tls|ssl|jwt|jwk|pgp|signing|signature|secp256k1|pqc)(?=$|[-_./@])/i;
const ambiguousTerms = new Set(['hash', 'signature', 'otp']);
const ordinaryPattern = /(?:^|[-_./@])(?:react|router|link|location|map|set|geo|postcss|rollup|plugin|pad|canvas|email|function|method|input)(?=$|[-_./@])/i;
const strongPattern = new RegExp(suspectedPattern.source.replace('hash|', '').replace('otp|', '').replace('signature|', ''), 'i');
const knownNative = new Set(['crypto', 'tls', 'https', 'http2']);

export function libraryEvidence(checker, node, file) {
  const imported = packageImport(checker, node, file);
  if (!imported) return;
  const { name, text } = imported;
  if (unsupported.has(name) || supported.has(name) && name !== text) return { library: name };
  if (supported.has(name) || knownNative.has(name) || !text || text.startsWith('.') ||
      text.startsWith('/') || text.startsWith('#') || text.includes(':') || text.includes('\\')) return;
  let suspected = suspectedPattern.exec(text)?.[1].toLowerCase();
  if (ambiguousTerms.has(suspected) && ordinaryPattern.test(name)) suspected = strongPattern.exec(text)?.[1].toLowerCase();
  if (suspected) return { suspected };
}

export function boundedLibraries(names) {
  return [...names].sort().slice(0, maxLibraries);
}
