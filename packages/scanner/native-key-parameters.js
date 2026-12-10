import ts from 'typescript';

const paddingNames = new Set(['RSA_PKCS1_PADDING', 'RSA_PKCS1_OAEP_PADDING', 'RSA_NO_PADDING']);

export function nativeRsaPadding(context, binding, call, plainOptions, property, memberAccess, importBinding) {
  if (!['crypto', 'node:crypto'].includes(binding.library) ||
      !['publicEncrypt', 'privateDecrypt'].includes(binding.method) ||
      call.questionDotToken || call.arguments.length !== 2 || call.arguments.some(ts.isSpreadElement)) return;
  const options = call.arguments[0];
  if (!plainOptions(options) || !property(options, 'key')) return;
  const padding = property(options, 'padding');
  const access = padding && memberAccess(padding);
  if (!access || !paddingNames.has(access.name)) return;
  const receiver = access.receiver;
  const constants = ts.isIdentifier(receiver) ? importBinding(context.checker, receiver) : undefined;
  const namespace = memberAccess(receiver);
  const library = namespace?.name === 'constants' && ts.isIdentifier(namespace.receiver)
    ? importBinding(context.checker, namespace.receiver) : undefined;
  if (['crypto', 'node:crypto'].includes(constants?.library) && constants.method === 'constants' ||
      ['crypto', 'node:crypto'].includes(library?.library) && library.method === undefined) {
    return { algorithm: 'RSA', parameters: { rsaPadding: access.name } };
  }
}

export function nativeDsaParameters(binding, args, algorithm, plainOptions, property) {
  if (algorithm !== 'DSA' || !['crypto', 'node:crypto'].includes(binding.library) ||
      !['generateKeyPair', 'generateKeyPairSync'].includes(binding.method) ||
      args.some(ts.isSpreadElement) || !args[0] || !ts.isStringLiteral(args[0]) ||
      args[0].text !== 'dsa' || !plainOptions(args[1])) return;
  const parameters = {};
  for (const name of ['modulusLength', 'divisorLength']) {
    const value = property(args[1], name);
    const bits = value && ts.isNumericLiteral(value) ? Number(value.text) : undefined;
    if (Number.isSafeInteger(bits) && bits > 0 && bits <= 65536) parameters[name] = bits;
  }
  if (Object.keys(parameters).length) return parameters;
}
