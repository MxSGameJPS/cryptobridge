const aliases = new Map([
  ['rsa-md5', 'MD5'],
  ['md5withrsaencryption', 'MD5'],
  ['sha1withrsaencryption', 'SHA-1']
]);

const digestMethods = new Set(['createHash', 'createSign', 'createVerify', 'sign', 'verify']);

export function nativeSignatureDigestAlias(name, binding) {
  if (!['crypto', 'node:crypto'].includes(binding?.library) ||
      !digestMethods.has(binding.method)) return;
  return aliases.get(name);
}
