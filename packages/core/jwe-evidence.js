const suites = new Map();
for (const [size, digest] of [['128', '256'], ['192', '384'], ['256', '512']]) {
  suites.set('A' + size + 'CBC-HS' + digest, {
    domain: 'content', components: [['AES-CBC', size], ['HMAC'], ['SHA-' + digest]]
  });
  suites.set('PBES2-HS' + digest + '+A' + size + 'KW', {
    domain: 'key', components: [['PBKDF2'], ['HMAC'], ['SHA-' + digest], ['AES-KW', size]]
  });
}

export function jweSuiteComponents(suite, purpose) {
  const entry = suites.get(suite);
  if (!entry || (entry.domain === 'key' ? purpose !== 'key-management' :
      !['encryption', 'decryption'].includes(purpose))) return;
  return entry.components.map(([algorithm, size]) => ({
    algorithm,
    parameters: { ...(size === undefined ? {} : { parameterSetIdentifier: size }), jweSuite: suite }
  }));
}
