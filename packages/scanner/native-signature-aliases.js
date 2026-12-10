const aliases = new Map([
  ['rsa-md5', 'MD5'],
  ['md5withrsaencryption', 'MD5'],
  ['sha1withrsaencryption', 'SHA-1']
]);

const signatureMethods = new Set(['createSign', 'createVerify', 'sign', 'verify']);

export function nativeSignatureDigestAlias(name, binding) {
  if (!['crypto', 'node:crypto'].includes(binding?.library) ||
      !signatureMethods.has(binding.method)) return;
  return aliases.get(name);
}
