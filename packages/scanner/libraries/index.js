import { apacheMd5 } from './apache-md5.js';
import { bcrypt } from './bcrypt.js';
import { bcryptjs } from './bcryptjs.js';
import { cookieSignature } from './cookie-signature.js';
import { nostrTools } from './nostr-tools.js';
import { notp } from './notp.js';
import { openpgp } from './openpgp.js';
import { otpauth } from './otpauth.js';
import { passwordHash } from './password-hash.js';
import { radius } from './radius.js';
import { sshpk } from './sshpk.js';
import { unixCryptTd } from './unix-crypt-td-js.js';
import { webPush } from './web-push.js';

export const adapters = new Map([bcrypt, bcryptjs, cookieSignature, notp, passwordHash, radius, webPush, nostrTools,
  otpauth, apacheMd5, unixCryptTd, sshpk, openpgp]
  .map(adapter => [adapter.name, adapter]));

// EN: What each specifier exposes; a subpath is a narrowed view of its package.
// ES: Lo que expone cada especificador; una subruta es una vista reducida de su paquete.
// PT: O que cada especificador expõe; um subcaminho é uma visão reduzida do pacote.
export const entries = new Map();
for (const adapter of adapters.values()) {
  entries.set(adapter.name, { ...adapter, library: adapter.name, prefix: '', interval: '' });
  for (const [subpath, prefix] of Object.entries(adapter.subpaths ?? {})) {
    const operations = Object.fromEntries(Object.entries(adapter.operations)
      .filter(([name]) => prefix ? name.startsWith(prefix) : adapter.pure.includes(name))
      .map(([name, parts]) => [name.slice(prefix.length), parts]));
    entries.set(adapter.name + '/' + subpath, { library: adapter.name, prefix, interval: prefix || subpath + '/', operations, auxiliaries: [] });
  }
}

const exact = /^(0|[1-9]\d{0,8})\.(0|[1-9]\d{0,8})\.(0|[1-9]\d{0,8})$/;

export function exactVersion(value) {
  return typeof value === 'string' && exact.test(value);
}

export function compareVersions(left, right) {
  const a = exact.exec(left);
  const b = exact.exec(right);
  for (let i = 1; i <= 3; i++) {
    if (Number(a[i]) !== Number(b[i])) return Number(a[i]) - Number(b[i]);
  }
  return 0;
}

export function supportedVersion(name, version, method) {
  const adapter = adapters.get(name);
  return exactVersion(version) && (adapter.methodRanges?.[method] ?? adapter.ranges).some(([low, high]) =>
    compareVersions(version, low) >= 0 && compareVersions(version, high) <= 0);
}

export function auxiliaryCategory(library, method) {
  const adapter = adapters.get(library);
  const random = adapter?.auxiliaryCategories ?? adapter?.random;
  return random && Object.hasOwn(random, method) ? random[method] : undefined;
}
