import { bcrypt } from './bcrypt.js';
import { bcryptjs } from './bcryptjs.js';
import { cookieSignature } from './cookie-signature.js';

export const adapters = new Map([bcrypt, bcryptjs, cookieSignature].map(adapter => [adapter.name, adapter]));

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

export function supportedVersion(name, version) {
  return exactVersion(version) && adapters.get(name).ranges.some(([low, high]) =>
    compareVersions(version, low) >= 0 && compareVersions(version, high) <= 0);
}
