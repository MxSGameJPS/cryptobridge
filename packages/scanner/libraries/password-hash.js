import ts from 'typescript';

const accepted = /^(?:sha-?(1|256|384|512)|md5)$/i;

// EN: Never assume the default for unread options.
// ES: Nunca suponer el valor predeterminado.
// PT: Nunca supor o padrão em opção não lida.
function configuredHash({ arguments: args }) {
  if (args.some(ts.isSpreadElement)) return;
  if (args.length === 1) return { configuredHash: 'SHA-1' };
  if (args.length !== 2 || !ts.isObjectLiteralExpression(args[1])) return;
  const seen = new Set();
  let algorithm = 'sha1';
  for (const property of args[1].properties) {
    if (!ts.isPropertyAssignment(property) && !ts.isShorthandPropertyAssignment(property)) return;
    const { name, initializer } = property;
    if (ts.isComputedPropertyName(name) || name.text === '__proto__' || seen.has(name.text)) return;
    seen.add(name.text);
    if (name.text !== 'algorithm') continue;
    if (!initializer || !ts.isStringLiteralLike(initializer)) return;
    algorithm = initializer.text;
  }
  const match = accepted.exec(algorithm);
  if (match) return { configuredHash: match[1] ? 'SHA-' + match[1] : 'MD5' };
}

export const passwordHash = Object.freeze({
  name: 'password-hash',
  ranges: [['1.1.3', '1.2.2']],
  operations: Object.freeze({
    generate: Object.freeze([Object.freeze({ purpose: 'password-hashing', algorithm: 'HMAC', parameters: configuredHash })]),
    verify: Object.freeze([Object.freeze({ purpose: 'password-verification', algorithm: 'HMAC' })])
  }),
  auxiliaries: Object.freeze(['isHashed'])
});
