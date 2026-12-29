import { generateKeyPairSync } from 'node:crypto';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { analyzeSource, createSourceResolver } from '../packages/scanner/semantic.js';
import { evaluate } from '../packages/policy/index.js';
import { toCbom } from '../packages/reports/cbom.js';
import { toCbomXml } from '../packages/reports/cbom-xml.js';

function operations(source) {
  const result = analyzeSource('native.mjs', "import * as c from 'node:crypto';\n" + source);
  assert.equal(result.status, 'parsed');
  return result.operations;
}

test('review CB-02 detects legacy and modern cipher families without equating DES and 3DES', () => {
  const result = operations([
    "c.createCipheriv('des-ede3-cbc', k, iv);",
    "c.createCipheriv('aes-128-ecb', k, null);",
    "c.createCipheriv('rc4', k, '');",
    "c.createDecipheriv('aes-256-gcm', k, iv);",
    "c.createCipheriv('des-cbc', k, iv);",
    "c.createCipheriv('bf-cbc', k, iv);",
    "c.createCipheriv('chacha20-poly1305', k, iv);",
    "c.createCipheriv('unrecognized', k, iv);"
  ].join('\n'));
  assert.deepEqual(result.map(x => x.algorithm), [
    '3DES', 'AES-ECB', 'RC4', 'AES-GCM', 'DES', 'Blowfish', 'ChaCha20-Poly1305', null
  ]);
  const checked = evaluate(result);
  assert.ok(checked.slice(0, -1).every(x => x.status !== 'unknown'));
  const bom = toCbom({ schemaVersion: '1.1', operations: result });
  assert.equal(bom.components.length, 7);
  assert.equal(bom.components.find(x => x.name === '3DES').cryptoProperties.algorithmProperties.primitive, 'block-cipher');
});

test('review CB-02 distinguishes key derivation and its digest evidence', () => {
  const result = operations([
    "c.pbkdf2Sync(pw, salt, 1, 16, 'md5');",
    "c.pbkdf2(pw, salt, 10, 32, 'sha256', cb);",
    "c.hkdfSync('sha512', k, salt, info, 32);",
    "c.scryptSync(pw, salt, 32);"
  ].join('\n'));
  assert.deepEqual(result.map(x => x.algorithm), ['PBKDF2', 'MD5', 'PBKDF2', 'SHA-256', 'HKDF', 'SHA-512', 'scrypt']);
  assert.ok(result.every(x => x.purpose === 'key-derivation'));
});

test('review CB-02 detects signature digests and curve names', () => {
  const result = operations([
    "c.sign('sha1', msg, key);",
    "c.verify('sha256', msg, key, signature);",
    "c.createSign('RSA-SHA1');",
    "c.generateKeyPairSync('dsa', { modulusLength: 1024 });",
    "c.generateKeyPairSync('ec', { namedCurve: 'secp384r1' });",
    "c.createECDH('secp521r1');"
  ].join('\n'));
  assert.deepEqual(result.map(x => x.algorithm), ['SHA-1', 'SHA-256', 'SHA-1', 'DSA', 'P-384', 'P-521']);
});

test('review CB-02 retains key-dependent operations without guessing algorithms', () => {
  const result = operations([
    "c.publicEncrypt(key, msg);",
    "c.privateDecrypt(key, msg);",
    "c.sign(null, msg, key);",
    "c.createDiffieHellman(512);",
    "c.diffieHellman(options);",
    "c.encapsulate(key);",
    "c.decapsulate(key, ciphertext);"
  ].join('\n'));
  assert.equal(result.length, 7);
  // createDiffieHellman names its own family; every key-dependent operation stays unknown.
  assert.deepEqual(result.map(x => x.algorithm), [null, null, null, 'DH', null, null, null]);
  assert.deepEqual(result.map(x => x.purpose), ['encryption', 'decryption', 'signature', 'key-agreement', 'key-agreement', 'encapsulation', 'decapsulation']);
});

test('does not assign unrelated families to a digest or cipher argument', () => {
  const result = operations("c.createHash('ed25519'); c.createCipheriv('sha256', k, iv); c.pbkdf2Sync(p,s,1,16,'pbkdf2');");
  assert.deepEqual(result.map(x => x.algorithm), [null, null, 'PBKDF2', null]);
});

import { migrationWorklist } from '../packages/migration/evidence.js';


test('native key constructors inventory declared JWK and raw import metadata without exporting key material', () => {
  const result = operations([
    "c.createPublicKey({ format: 'jwk', key: { kty: 'OKP', crv: 'Ed25519', x: 'fixture-public-material' } });",
    "c.createPrivateKey({ format: 'jwk', key: { kty: 'OKP', crv: 'X25519', x, d: 'fixture-private-material' } });",
    "c.createPublicKey({ format: 'jwk', key: { kty: 'EC', crv: 'P-256', x, y } });",
    "c.createPublicKey({ format: 'jwk', key: { kty: 'EC', crv: 'P-384', x, y } });",
    "c.createPrivateKey({ format: 'jwk', key: { kty: 'EC', crv: 'P-521', x, y, d } });",
    "c.createPublicKey({ format: 'jwk', key: { kty: 'RSA', n, e } });",
    "c.createPublicKey({ key: bytes, format: 'raw-public', asymmetricKeyType: 'ed25519' });",
    "c.createPrivateKey({ key: bytes, format: 'raw-private', asymmetricKeyType: 'x25519' });",
    ...['ml-dsa-44', 'ml-dsa-65', 'ml-dsa-87', 'ml-kem-512', 'ml-kem-768', 'ml-kem-1024'].flatMap(type => [
      "c.createPublicKey({ key: bytes, format: 'raw-public', asymmetricKeyType: '" + type + "' });",
      "c.createPrivateKey({ key: seed, format: 'raw-seed', asymmetricKeyType: '" + type + "' });"
    ])
  ].join('\n'));
  assert.deepEqual(result.slice(0, 8).map(item => item.algorithm), ['Ed25519', 'X25519', 'P-256', 'P-384', 'P-521', 'RSA', 'Ed25519', 'X25519']);
  assert.deepEqual(result.slice(8).map(item => item.parameters.parameterSetIdentifier), ['44','44','65','65','87','87','512','512','768','768','1024','1024']);
  assert.ok(result.every(item => item.purpose === 'key-import' && item.confidence === 'static-call'));
  const report = { schemaVersion: '1.1', operations: evaluate(result), findings: [] };
  for (const output of [report, toCbom(report), migrationWorklist(report)]) {
    assert.doesNotMatch(JSON.stringify(output), /fixture-(?:public|private)-material/);
  }
});

test('native key import evidence leaves opaque formats and ambiguous metadata unknown', () => {
  const result = operations([
    "c.createPublicKey(pem);",
    "c.createPrivateKey({ key: bytes, format: 'der', type: 'pkcs8' });",
    "c.createSecretKey(secret);",
    "c.createPublicKey({ format: 'jwk', key: { kty: 'OKP', crv: 'Ed25519' } });",
    "c.createPrivateKey({ format: 'jwk', key: { kty: 'OKP', crv: 'Ed25519', x } });",
    "c.createPublicKey({ format: 'jwk', key: { kty: 'EC', crv: 'Ed25519', x, y } });",
    "c.createPublicKey({ format: 'jwk', key: { kty: 'OKP', crv: 'Ed25519', crv: 'X25519', x } });",
    "c.createPublicKey({ format: 'jwk', key: { kty: 'OKP', crv: 'Ed25519', ...dynamic, x } });",
    "c.createPublicKey({ format: 'jwk', key: { kty: 'RSA', n, e, crv: 'P-256' } });",
    "c.createPublicKey({ format: 'jwk', key: { kty: 'OKP', crv: curve, x } });",
    "c.createPublicKey({ key: bytes, format: 'der', asymmetricKeyType: 'ml-dsa-65' });",
    "c.createPublicKey({ key: bytes, format: 'raw-public', asymmetricKeyType: 'ml-dsa-512' });",
    "c.createPrivateKey({ key: bytes, format: 'raw-private', asymmetricKeyType: 'ml-dsa-65' });",
    "c.createPrivateKey({ key: bytes, format: 'raw-seed', asymmetricKeyType: 'ed25519' });",
    "c.createPublicKey({ key: bytes, format: 'raw-seed', asymmetricKeyType: 'ml-kem-768' });",
    "c.createPublicKey({ key: bytes, format: 'raw-public', asymmetricKeyType: type });",
    "c.createPublicKey({ format: 'raw-public', asymmetricKeyType: 'ml-dsa-65' });",
    "c.createPublicKey({ key: bytes, format: 'raw-public', asymmetricKeyType: 'ml-dsa-65', ...options });",
    "c.createPublicKey(...options);"
  ].join('\n'));
  assert.equal(result.length, 19);
  assert.ok(result.every(item => item.algorithm === null && item.purpose === 'key-import' && item.parameters === undefined));
});


test('literal public SPKI imports use native parsing and retain only recognized metadata', () => {
  for (const [kind, options, expected] of [
    ['ed25519', {}, 'Ed25519'],
    ['x25519', {}, 'X25519'],
    ['ec', { namedCurve: 'prime256v1' }, 'P-256'],
    ['ec', { namedCurve: 'secp384r1' }, 'P-384'],
    ['ec', { namedCurve: 'secp521r1' }, 'P-521'],
    ['rsa', { modulusLength: 2048 }, 'RSA']
  ]) {
    const { publicKey } = generateKeyPairSync(kind, options);
    const pem = publicKey.export({ format: 'pem', type: 'spki' });
    const der = publicKey.export({ format: 'der', type: 'spki' });
    for (const source of [
      "c.createPublicKey(" + JSON.stringify(pem) + ");",
      "c.createPublicKey({ key: " + JSON.stringify(pem) + ", format: 'pem' });",
      "c.createPublicKey({ key: Buffer.from('" + der.toString('hex') + "', 'hex'), format: 'der', type: 'spki' });",
      "c.createPublicKey({ key: Buffer.from('" + der.toString('base64') + "', 'base64'), format: 'der', type: 'spki' });"
    ]) {
      const [operation] = operations(source);
      assert.equal(operation.algorithm, expected, source.slice(0, 40));
      assert.equal(operation.purpose, 'key-import');
      assert.ok(!JSON.stringify(operation).includes(der.toString('base64')));
      assert.ok(!JSON.stringify(operation).includes(der.toString('hex')));
    }
  }
});

test('SPKI analysis rejects private material, noncanonical encodings, invalid formats and shadowed buffers', () => {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  const der = publicKey.export({ format: 'der', type: 'spki' });
  const pem = publicKey.export({ format: 'pem', type: 'spki' });
  const privatePem = privateKey.export({ format: 'pem', type: 'pkcs8' });
  const privateDer = privateKey.export({ format: 'der', type: 'pkcs8' });
  const hex = der.toString('hex');
  const derCall = (value, encoding = 'hex', type = 'spki') =>
    "c.createPublicKey({ key: Buffer.from(" + JSON.stringify(value) + ", '" + encoding + "'), format: 'der', type: '" + type + "' });";
  for (const source of [
    "c.createPublicKey(" + JSON.stringify(privatePem) + ");",
    "c.createPrivateKey(" + JSON.stringify(privatePem) + ");",
    "c.createPublicKey(" + JSON.stringify(pem.replace('PUBLIC KEY', 'RSA PUBLIC KEY')) + ");",
    "c.createPublicKey(" + JSON.stringify(pem + pem) + ");",
    "c.createPublicKey(" + JSON.stringify(pem + 'trailing') + ");",
    "c.createPublicKey('-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----');".replaceAll('\n', '\\n'),
    derCall(privateDer.toString('hex')),
    derCall(hex + '00'),
    derCall(hex.slice(0, -2)),
    derCall(hex + 'z'),
    derCall(hex, 'hex', 'pkcs8'),
    derCall(der.toString('base64') + '!', 'base64'),
    derCall(der.toString('base64').replace(/=+$/, ''), 'base64'),
    derCall('00'.repeat(8193)),
    "function f(Buffer) { " + derCall(hex) + " }",
    "c.createPublicKey({ key: Buffer.from(dynamic, 'hex'), format: 'der', type: 'spki' });",
    "c.createPublicKey({ key: " + JSON.stringify(pem) + ", format: 'pem', ...options });"
  ]) {
    const result = operations(source);
    assert.equal(result.length, 1);
    assert.equal(result[0].algorithm, null, source.slice(0, 60));
  }
});

test('SPKI parsing has a bounded per-source attempt budget', () => {
  const { publicKey } = generateKeyPairSync('ed25519');
  const pem = JSON.stringify(publicKey.export({ format: 'pem', type: 'spki' }));
  const result = operations(Array.from({ length: 65 }, () => "c.createPublicKey(" + pem + ");").join('\n'));
  assert.equal(result.length, 65);
  assert.ok(result.slice(0, 64).every(item => item.algorithm === 'Ed25519'));
  assert.equal(result[64].algorithm, null);
});


test('native public SPKI parsing preserves post-quantum parameter sets and consumer evidence', {
  skip: Number(process.versions.node.split('.')[0]) < 24 ? 'Native PQ SPKI generation is required on the Node 24 validation lane' : false
}, () => {
  const known = [];
  for (const type of ['ml-kem-512', 'ml-kem-768', 'ml-kem-1024', 'ml-dsa-44', 'ml-dsa-65', 'ml-dsa-87']) {
    const { publicKey } = generateKeyPairSync(type);
    assert.equal(publicKey.asymmetricKeyType, type);
    const pem = publicKey.export({ format: 'pem', type: 'spki' });
    const der = publicKey.export({ format: 'der', type: 'spki' });
    const family = type.startsWith('ml-kem') ? 'ML-KEM' : 'ML-DSA';
    const size = type.split('-').at(-1);
    const method = family === 'ML-KEM' ? 'encapsulate' : 'verify';
    const constructors = [
      "c.createPublicKey(" + JSON.stringify(pem) + ")",
      "c.createPublicKey({ key: " + JSON.stringify(pem) + ", format: 'pem' })",
      "c.createPublicKey({ key: Buffer.from('" + der.toString('hex') + "', 'hex'), format: 'der', type: 'spki' })",
      "c.createPublicKey({ key: Buffer.from('" + der.toString('base64') + "', 'base64'), format: 'der', type: 'spki' })"
    ];
    for (const constructor of constructors) {
      const source = "const key = " + constructor + "; " +
        (method === 'verify' ? "c.verify(null, message, key, signature);" : "c.encapsulate(key);");
      const result = operations(source);
      assert.equal(result.length, 2);
      assert.ok(result.every(item => item.algorithm === family && item.parameters?.parameterSetIdentifier === size), type);
      assert.equal(result[0].purpose, 'key-import');
      assert.equal(result[1].method, method);
      assert.ok(!JSON.stringify(result).includes(der.toString('hex')));
      assert.ok(!JSON.stringify(result).includes(der.toString('base64')));
      known.push(...result);
    }
    const invalid = operations("c.createPublicKey({ key: Buffer.from('" + der.toString('hex') +
      "00', 'hex'), format: 'der', type: 'spki' });");
    assert.equal(invalid[0].algorithm, null);
    assert.equal(invalid[0].parameters, undefined);
  }
  const report = { schemaVersion: '1.1', findings: [], operations: evaluate(known) };
  const bom = toCbom(report);
  assert.deepEqual([...new Set(bom.components.map(item =>
    item.name + ':' + item.cryptoProperties.algorithmProperties.parameterSetIdentifier))].sort(),
  ['ML-DSA:44', 'ML-DSA:65', 'ML-DSA:87', 'ML-KEM:1024', 'ML-KEM:512', 'ML-KEM:768']);
  const xml = toCbomXml(report);
  for (const size of ['44', '65', '87', '512', '768', '1024']) {
    assert.ok(xml.includes('<parameterSetIdentifier>' + size + '</parameterSetIdentifier>'));
  }
  const work = migrationWorklist(report).operations;
  assert.equal(work.length, 12);
  assert.ok(work.every(item => item.parameters?.parameterSetIdentifier && item.approvalRequired));
});

test('public SPKI type evidence does not infer PQ type from unrelated bytes on any runtime', () => {
  const { publicKey } = generateKeyPairSync('ed25519');
  const der = publicKey.export({ format: 'der', type: 'spki' });
  const source = "c.createPublicKey({ key: Buffer.from('" + der.toString('hex') +
    "', 'hex'), format: 'der', type: 'spki', asymmetricKeyType: 'ml-kem-768' });";
  const [operation] = operations(source);
  assert.equal(operation.algorithm, null);
  assert.equal(operation.parameters, undefined);
});


test('public SPKI scan budget survives source context eviction without dropping operations', () => {
  const { publicKey } = generateKeyPairSync('ed25519');
  const pem = JSON.stringify(publicKey.export({ format: 'pem', type: 'spki' }));
  const source = "import { createPublicKey } from 'node:crypto';\n" +
    ("createPublicKey(" + pem + ");\n").repeat(65);
  const files = new Map(Array.from({ length: 65 }, (_, index) => ['key' + index + '.mjs', source]));
  const lookup = createSourceResolver(files);
  let resolved = 0;
  for (const [file, content] of files) {
    const result = analyzeSource(file, content, lookup);
    assert.equal(result.status, 'parsed');
    assert.equal(result.operations.length, 65);
    resolved += result.operations.filter(item => item.algorithm === 'Ed25519').length;
  }
  assert.equal(resolved, 4096);
  assert.equal(lookup.statistics().publicSpkiAttempts, 4096);
  assert.equal(lookup.statistics().publicSpkiParserCalls, 1);
  assert.equal(lookup.statistics().publicSpkiMemoHits, 4095);
  assert.equal(lookup.statistics().publicSpkiContextLimitHits, 64);
  assert.equal(lookup.statistics().publicSpkiScanLimitHits, 65);
  assert.ok(lookup.statistics().peakCachedContexts <= 16);
  const revisited = analyzeSource('key0.mjs', source, lookup);
  assert.equal(revisited.operations.length, 65);
  assert.ok(revisited.operations.every(item => item.algorithm === null));
  assert.equal(lookup.statistics().publicSpkiAttempts, 4096);
  assert.equal(lookup.statistics().publicSpkiScanLimitHits, 130);
  const fresh = createSourceResolver(new Map([['key0.mjs', source]]));
  assert.equal(analyzeSource('key0.mjs', source, fresh).operations.filter(item => item.algorithm === 'Ed25519').length, 64);
  assert.equal(fresh.statistics().publicSpkiAttempts, 64);
});


test('SPKI memoization isolates encoding and input, caches unknown results and bounds retained entries', () => {
  const lookup = createSourceResolver(new Map());
  const { publicKey } = generateKeyPairSync('ed25519');
  const der = publicKey.export({ format: 'der', type: 'spki' }).toString('hex');
  assert.equal(lookup.memoPublicSpki(der, 'hex'), 'ed25519');
  assert.equal(lookup.memoPublicSpki(der, 'base64'), undefined);
  assert.equal(lookup.memoPublicSpki(der, 'hex'), 'ed25519');
  assert.equal(lookup.memoPublicSpki(der, 'base64'), undefined);
  for (let index = 0; index < 256; index++) {
    assert.equal(lookup.memoPublicSpki('invalid-' + index, 'pem'), undefined);
  }
  assert.equal(lookup.statistics().publicSpkiMemoEntries, 256);
  assert.equal(lookup.statistics().publicSpkiMemoHits, 2);
  assert.equal(lookup.statistics().publicSpkiParserCalls, 258);
  assert.equal(lookup.memoPublicSpki(der, 'hex'), 'ed25519');
  assert.equal(lookup.statistics().publicSpkiParserCalls, 259);
  assert.ok(!JSON.stringify(lookup.statistics()).includes(der));
  const fresh = createSourceResolver(new Map());
  assert.equal(fresh.statistics().publicSpkiMemoEntries, 0);
  assert.equal(fresh.statistics().publicSpkiMemoHits, 0);
});


test('N-10 native signature aliases identify weak digests without claiming a key or scheme', () => {
  const result = operations([
    "c.createSign('RSA-MD5');",
    "c.createVerify('sha1WithRSAEncryption');",
    "c.sign('md5WithRSAEncryption', msg, key);",
    "c.verify('SHA1WITHRSAENCRYPTION', msg, key, signature);"
  ].join('\n'));
  assert.deepEqual(result.map(item => item.algorithm), ['MD5', 'SHA-1', 'MD5', 'SHA-1']);
  assert.deepEqual(result.map(item => item.purpose), ['signature-digest', 'verification-digest', 'signature', 'verification']);
  assert.ok(result.every(item => item.parameters === undefined));
  const checked = evaluate(result);
  assert.ok(checked.every(item => item.status === 'blocked'));
  const bom = toCbom({ schemaVersion: '1.1', operations: checked });
  assert.deepEqual([...new Set(bom.components.map(item => item.name))].sort(), ['MD5', 'SHA-1']);
  assert.ok(bom.components.every(item => item.cryptoProperties.algorithmProperties.primitive === 'hash'));
  assert.ok(!toCbomXml({ schemaVersion: '1.1', operations: checked }).includes('<name>RSA</name>'));
  const worklist = migrationWorklist({ schemaVersion: '1.1', operations: checked, findings: [] });
  assert.ok(worklist);
});

test('N-10 new aliases remain unresolved in other contexts and preserve alternatives', () => {
  const result = operations([
    "c.createHash('RSA-MD5');",
    "c.createHmac('sha1WithRSAEncryption', key);",
    "c.createCipheriv('RSA-MD5', key, iv);",
    "c.createSign('sha1WithRSAEncryption-extra');",
    "let signingDigest; if (flag) signingDigest = 'RSA-MD5'; else signingDigest = 'sha256';",
    "c.createSign(signingDigest);",
    "let verificationDigest; if (flag) verificationDigest = 'sha1WithRSAEncryption'; else verificationDigest = dynamic;",
    "c.createVerify(verificationDigest);",
    "crypto.subtle.digest('RSA-MD5', bytes);",
    "c.createSign(flag ? 'RSA-MD5' : 'sha256');",
    "c.createVerify(flag ? 'sha1WithRSAEncryption' : dynamic);"
  ].join('\n'));
  assert.equal(result[0].algorithm, 'MD5');
  assert.equal(result[0].purpose, 'hash');
  assert.equal(evaluate([result[0]])[0].status, 'review');
  assert.ok(result.slice(1, 4).every(item => item.algorithm === null));
  assert.equal(result[4].algorithm, null);
  assert.deepEqual(result[4].possibleAlgorithms, ['MD5', 'SHA-256']);
  assert.equal(result[4].possibleAlgorithmsIncomplete, false);
  assert.deepEqual(result[5].possibleAlgorithms, ['SHA-1']);
  assert.equal(result[5].possibleAlgorithmsIncomplete, true);
  assert.equal(result[6].algorithm, null);
  for (const item of result.slice(7)) {
    assert.equal(item.algorithm, null);
    assert.equal(item.possibleAlgorithms, undefined);
  }
  const checked = evaluate(result);
  assert.equal(checked[4].status, 'unknown');
  assert.deepEqual(checked[4].possibleAlgorithmStatuses.map(({ algorithm, status }) => [algorithm, status]),
    [['MD5', 'blocked'], ['SHA-256', 'verify-context']]);
  assert.equal(checked[5].possibleAlgorithmStatuses[0].status, 'blocked');
});
