import { test } from 'node:test';
import assert from 'node:assert/strict';
import { analyzeSource, createSourceResolver } from '../packages/scanner/semantic.js';

const prefix = "import { generateKeyPairSync as generate, createPublicKey, createPrivateKey, sign, verify, encapsulate, decapsulate } from 'node:crypto';\n";

function calls(source, method) {
  const result = analyzeSource('fixture.mjs', prefix + source);
  assert.equal(result.status, 'parsed');
  return result.operations.filter(item => item.method === method);
}

test('direct generated Ed25519 keys resolve explicit null-digest signing and verification', () => {
  assert.equal(calls("sign(null, message, generate('ed25519').privateKey);", 'sign')[0].algorithm, 'Ed25519');
  assert.equal(calls("verify(null, message, generate('ed25519')['publicKey'], signature);", 'verify')[0].algorithm, 'Ed25519');
  const local = calls("const pair = generate('ed25519'); sign(null, message, pair.privateKey);", 'sign');
  assert.equal(local[0].algorithm, 'Ed25519');
  assert.equal(local[0].purpose, 'signature');
});

test('direct generated ML-KEM keys retain parameter set in matching KEM operations', () => {
  for (const size of ['512', '768', '1024']) {
    const type = 'ml-kem-' + size;
    for (const [method, source] of [
      ['encapsulate', "encapsulate(generate('" + type + "').publicKey);"],
      ['decapsulate', "const pair = generate('" + type + "'); decapsulate(pair.privateKey, ciphertext);"]
    ]) {
      const operation = calls(source, method)[0];
      assert.equal(operation.algorithm, 'ML-KEM');
      assert.equal(operation.parameters.parameterSetIdentifier, size);
    }
  }
});

test('generated key inference rejects unsupported roles, escapes, options and unknown sources', () => {
  for (const source of [
    "sign(null, message, generate('ed25519').publicKey);",
    "sign(null, message, generate('rsa').privateKey);",
    "sign(null, message, generate(kind).privateKey);",
    "sign(null, message, generate('ed25519', opts).privateKey);",
    "sign(null, message, externalKey);",
    "sign(null, message, ...keys);",
    "const pair = generate('ed25519'); escape(pair); sign(null, message, pair.privateKey);",
    "const pair = generate('ed25519'); pair.privateKey = other; sign(null, message, pair.privateKey);",
    "let pair = generate('ed25519'); sign(null, message, pair.privateKey);",
    "export const pair = generate('ed25519'); sign(null, message, pair.privateKey);",
    "function local(generate) { sign(null, message, generate('ed25519').privateKey); }"
  ]) assert.equal(calls(source, 'sign')[0].algorithm, null, source);
  assert.equal(calls("sign('sha256', message, generate('ed25519').privateKey);", 'sign')[0].algorithm, 'SHA-256');
  assert.equal(calls("encapsulate(generate('ml-kem-768').privateKey);", 'encapsulate')[0].algorithm, null);
  assert.equal(calls("decapsulate(generate('ml-kem-768').publicKey, ciphertext);", 'decapsulate')[0].algorithm, null);
  assert.equal(calls("encapsulate(generate('ed25519').publicKey);", 'encapsulate')[0].algorithm, null);
});


test('single-use local key aliases preserve generated key roles', () => {
  assert.equal(calls("const key = generate('ed25519').privateKey; sign(null, message, key);", 'sign')[0].algorithm, 'Ed25519');
  assert.equal(calls("const pair = generate('ed25519'); const key = pair.publicKey; verify(null, message, key, signature);", 'verify')[0].algorithm, 'Ed25519');
  const operation = calls("const key = generate('ml-kem-768').publicKey; encapsulate(key);", 'encapsulate')[0];
  assert.equal(operation.algorithm, 'ML-KEM');
  assert.equal(operation.parameters.parameterSetIdentifier, '768');
});

test('key aliases with ambiguous ownership or roles remain unresolved', () => {
  for (const source of [
    "let key = generate('ed25519').privateKey; sign(null, message, key);",
    "const key = generate('ed25519').publicKey; sign(null, message, key);",
    "const key = generate('ed25519').privateKey; escape(key); sign(null, message, key);",
    "export const key = generate('ed25519').privateKey; sign(null, message, key);",
    "const key = generate('ed25519').privateKey; function f() { sign(null, message, key); }",
    "const first = generate('ed25519').privateKey; const key = first; sign(null, message, key);",
    "const pair = generate('ed25519'); const key = pair.privateKey; escape(pair); sign(null, message, key);"
  ]) assert.equal(calls(source, 'sign')[0].algorithm, null, source);
});


test('single-member const destructuring preserves generated key roles', () => {
  assert.equal(calls("const { privateKey } = generate('ed25519'); sign(null, message, privateKey);", 'sign')[0].algorithm, 'Ed25519');
  assert.equal(calls("const { publicKey: key } = generate('ed25519'); verify(null, message, key, signature);", 'verify')[0].algorithm, 'Ed25519');
  const operation = calls("const { publicKey: key } = generate('ml-kem-1024'); encapsulate(key);", 'encapsulate')[0];
  assert.equal(operation.algorithm, 'ML-KEM');
  assert.equal(operation.parameters.parameterSetIdentifier, '1024');
  assert.equal(calls("const { privateKey: key } = generate('ml-kem-512'); decapsulate(key, ciphertext);", 'decapsulate')[0].algorithm, 'ML-KEM');
});

test('destructured keys with unsupported binding patterns remain unresolved', () => {
  for (const source of [
    "let { privateKey } = generate('ed25519'); sign(null, message, privateKey);",
    "const { publicKey: key } = generate('ed25519'); sign(null, message, key);",
    "const { privateKey = fallback } = generate('ed25519'); sign(null, message, privateKey);",
    "const { privateKey, ...rest } = generate('ed25519'); sign(null, message, privateKey);",
    "const { [name]: key } = generate('ed25519'); sign(null, message, key);",
    "const { privateKey } = generate('ed25519'); escape(privateKey); sign(null, message, privateKey);",
    "export const { privateKey } = generate('ed25519'); sign(null, message, privateKey);",
    "const { privateKey } = generate('ed25519'); function f() { sign(null, message, privateKey); }",
    "const { privateKey } = externalPair; sign(null, message, privateKey);"
  ]) assert.equal(calls(source, 'sign')[0].algorithm, null, source);
});


test('generated ML-DSA signing and verification retain parameter sets', () => {
  for (const size of ['44', '65', '87']) {
    const type = 'ml-dsa-' + size;
    for (const [method, source] of [
      ['sign', "sign(null, message, generate('" + type + "').privateKey);"],
      ['verify', "const { publicKey: key } = generate('" + type + "'); verify(null, message, key, signature);"],
      ['sign', "const key = generate('" + type + "').privateKey; sign(null, message, key);"]
    ]) {
      const operation = calls(source, method)[0];
      assert.equal(operation.algorithm, 'ML-DSA');
      assert.equal(operation.parameters.parameterSetIdentifier, size);
    }
  }
});

test('ML-DSA attribution does not cross key roles or operation families', () => {
  for (const source of [
    "sign(null, message, generate('ml-dsa-44').publicKey);",
    "sign(null, message, generate('ml-kem-768').privateKey);",
    "sign(null, message, generate('ml-dsa-65', options).privateKey);",
    "const key = generate('ml-dsa-87').privateKey; escape(key); sign(null, message, key);"
  ]) assert.equal(calls(source, 'sign')[0].algorithm, null, source);
  assert.equal(calls("encapsulate(generate('ml-dsa-65').publicKey);", 'encapsulate')[0].algorithm, null);
  assert.equal(calls("sign('sha256', message, generate('ml-dsa-44').privateKey);", 'sign')[0].algorithm, 'SHA-256');
});


test('paired destructuring attributes each independently bounded key role', () => {
  for (const type of ['ed25519', 'ml-dsa-44', 'ml-dsa-65', 'ml-dsa-87']) {
    const source = "const { privateKey: sk, publicKey: pk } = generate('" + type + "'); sign(null, message, sk); verify(null, message, pk, signature);";
    const expected = type === 'ed25519' ? 'Ed25519' : 'ML-DSA';
    assert.equal(calls(source, 'sign')[0].algorithm, expected);
    assert.equal(calls(source, 'verify')[0].algorithm, expected);
  }
  for (const size of ['512', '768', '1024']) {
    const source = "const { privateKey, publicKey } = generate('ml-kem-" + size + "'); encapsulate(publicKey); decapsulate(privateKey, ciphertext);";
    for (const method of ['encapsulate', 'decapsulate']) {
      const operation = calls(source, method)[0];
      assert.equal(operation.algorithm, 'ML-KEM');
      assert.equal(operation.parameters.parameterSetIdentifier, size);
    }
  }
});

test('paired destructuring rejects ambiguous patterns and shared target keys', () => {
  for (const source of [
    "const { privateKey, publicKey = fallback } = generate('ed25519'); sign(null, message, privateKey);",
    "const { privateKey, privateKey: other } = generate('ed25519'); sign(null, message, privateKey);",
    "const { privateKey, extra } = generate('ed25519'); sign(null, message, privateKey);",
    "const { privateKey, publicKey } = generate('ed25519'); escape(privateKey); sign(null, message, privateKey);",
    "const { privateKey, publicKey } = generate('ed25519'); sign(null, message, publicKey);"
  ]) assert.equal(calls(source, 'sign')[0].algorithm, null, source);
});


test('destructuring a bounded local generated pair retains key evidence', () => {
  assert.equal(calls("const pair = generate('ed25519'); const { privateKey, publicKey } = pair; sign(null, message, privateKey); verify(null, message, publicKey, signature);", 'sign')[0].algorithm, 'Ed25519');
  const operation = calls("const pair = generate('ml-dsa-65'); const { publicKey: key } = pair; verify(null, message, key, signature);", 'verify')[0];
  assert.equal(operation.algorithm, 'ML-DSA');
  assert.equal(operation.parameters.parameterSetIdentifier, '65');
  assert.equal(calls("const pair = generate('ml-kem-768'); const { publicKey } = pair; encapsulate(publicKey);", 'encapsulate')[0].algorithm, 'ML-KEM');
});

test('destructuring does not resolve escaped or mutable generated pairs', () => {
  for (const source of [
    "let pair = generate('ed25519'); const { privateKey } = pair; sign(null, message, privateKey);",
    "const pair = generate('ed25519'); escape(pair); const { privateKey } = pair; sign(null, message, privateKey);",
    "const pair = generate('ed25519'); pair.privateKey = other; const { privateKey } = pair; sign(null, message, privateKey);",
    "export const pair = generate('ed25519'); const { privateKey } = pair; sign(null, message, privateKey);",
    "const pair = generate('ed25519'); const alias = pair; const { privateKey } = alias; sign(null, message, privateKey);"
  ]) assert.equal(calls(source, 'sign')[0].algorithm, null, source);
});


test('public key derivation retains bounded generated private key evidence', () => {
  for (const type of ['ed25519', 'ml-dsa-44', 'ml-dsa-65', 'ml-dsa-87']) {
    const source = "verify(null, message, createPublicKey(generate('" + type + "').privateKey), signature);";
    const operation = calls(source, 'verify')[0];
    assert.equal(operation.algorithm, type === 'ed25519' ? 'Ed25519' : 'ML-DSA');
    if (type !== 'ed25519') assert.equal(operation.parameters.parameterSetIdentifier, type.slice(-2));
  }
  for (const size of ['512', '768', '1024']) {
    const source = "const { privateKey } = generate('ml-kem-" + size + "'); const key = createPublicKey(privateKey); encapsulate(key);";
    const operation = calls(source, 'encapsulate')[0];
    assert.equal(operation.algorithm, 'ML-KEM');
    assert.equal(operation.parameters.parameterSetIdentifier, size);
  }
});

test('public key derivation rejects unknown sources and incompatible roles', () => {
  for (const source of [
    "verify(null, message, createPublicKey(externalKey), signature);",
    "verify(null, message, createPublicKey(generate('ed25519').publicKey), signature);",
    "verify(null, message, createPublicKey(createPublicKey(generate('ed25519').privateKey)), signature);",
    "verify(null, message, createPublicKey(...keys), signature);",
    "verify(null, message, createPrivateKey(externalKey), signature);",
    "function f(createPublicKey) { verify(null, message, createPublicKey(generate('ed25519').privateKey), signature); }"
  ]) assert.equal(calls(source, 'verify')[0].algorithm, null, source);
  assert.equal(calls("sign(null, message, createPublicKey(generate('ed25519').privateKey));", 'sign')[0].algorithm, null);
});


test('single-property signature options retain generated key evidence', () => {
  for (const type of ['ed25519', 'ml-dsa-44', 'ml-dsa-65', 'ml-dsa-87']) {
    const expected = type === 'ed25519' ? 'Ed25519' : 'ML-DSA';
    const signing = calls("sign(null, message, { key: generate('" + type + "').privateKey });", 'sign')[0];
    const verifying = calls("const options = { key: generate('" + type + "').publicKey }; verify(null, message, options, signature);", 'verify')[0];
    for (const operation of [signing, verifying]) {
      assert.equal(operation.algorithm, expected);
      if (type !== 'ed25519') assert.equal(operation.parameters.parameterSetIdentifier, type.slice(-2));
    }
  }
});

test('signature options with ambiguous properties or ownership remain unresolved', () => {
  for (const source of [
    "sign(null, message, { key: generate('ed25519').publicKey });",
    "sign(null, message, { key: generate('ed25519').privateKey, ...options });",
    "sign(null, message, { key: generate('ed25519').privateKey, padding: 1 });",
    "sign(null, message, { ['key']: generate('ed25519').privateKey });",
    "sign(null, message, { get key() { return generate('ed25519').privateKey; } });",
    "const options = { key: generate('ed25519').privateKey }; escape(options); sign(null, message, options);",
    "const options = { key: generate('ed25519').privateKey }; options.key = other; sign(null, message, options);"
  ]) assert.equal(calls(source, 'sign')[0].algorithm, null, source);
});


test('shorthand signature key options preserve bounded local evidence', () => {
  for (const type of ['ed25519', 'ml-dsa-44', 'ml-dsa-65', 'ml-dsa-87']) {
    const expected = type === 'ed25519' ? 'Ed25519' : 'ML-DSA';
    for (const [method, source] of [
      ['sign', "const key = generate('" + type + "').privateKey; sign(null, message, { key });"],
      ['verify', "const { publicKey: key } = generate('" + type + "'); const options = { key }; verify(null, message, options, signature);"]
    ]) {
      const operation = calls(source, method)[0];
      assert.equal(operation.algorithm, expected);
      if (type !== 'ed25519') assert.equal(operation.parameters.parameterSetIdentifier, type.slice(-2));
    }
  }
});

test('shorthand signature options reject ambiguous local evidence', () => {
  for (const source of [
    "let key = generate('ed25519').privateKey; sign(null, message, { key });",
    "const key = generate('ed25519').privateKey; escape(key); sign(null, message, { key });",
    "const key = generate('ed25519').publicKey; sign(null, message, { key });",
    "const key = generate('ed25519').privateKey; const options = { key }; escape(options); sign(null, message, options);",
    "sign(null, message, { key });"
  ]) assert.equal(calls(source, 'sign')[0].algorithm, null, source);
});


test('parenthesized generated key arguments retain bounded evidence', () => {
  for (const type of ['ed25519', 'ml-dsa-44', 'ml-dsa-65', 'ml-dsa-87']) {
    const operation = calls("sign(null, message, ((generate('" + type + "').privateKey)));", 'sign')[0];
    assert.equal(operation.algorithm, type === 'ed25519' ? 'Ed25519' : 'ML-DSA');
    if (type !== 'ed25519') assert.equal(operation.parameters.parameterSetIdentifier, type.slice(-2));
  }
  for (const size of ['512', '768', '1024']) {
    const operation = calls("encapsulate((generate('ml-kem-" + size + "').publicKey));", 'encapsulate')[0];
    assert.equal(operation.algorithm, 'ML-KEM');
    assert.equal(operation.parameters.parameterSetIdentifier, size);
  }
  assert.equal(calls("const key = generate('ed25519').privateKey; sign(null, message, (key));", 'sign')[0].algorithm, 'Ed25519');
});

test('parentheses do not bypass generated key ownership or depth limits', () => {
  for (const source of [
    "sign(null, message, (generate('ed25519').publicKey));",
    "sign(null, message, (externalKey));",
    "const key = generate('ed25519').privateKey; escape(key); sign(null, message, (key));",
    "sign(null, message, " + '('.repeat(9) + "generate('ed25519').privateKey" + ')'.repeat(9) + ");"
  ]) assert.equal(calls(source, 'sign')[0].algorithm, null, source);
});


test('TypeScript erased key wrappers retain source evidence without trusting annotations', () => {
  const operations = (source, method) => {
    const result = analyzeSource('fixture.ts', prefix + source);
    assert.equal(result.status, 'parsed');
    return result.operations.filter(item => item.method === method);
  };
  for (const expression of [
    "generate('ed25519').privateKey as unknown",
    "<unknown>generate('ed25519').privateKey",
    "generate('ed25519').privateKey!",
    "generate('ed25519').privateKey satisfies unknown"
  ]) assert.equal(operations("sign(null, message, " + expression + ");", 'sign')[0].algorithm, 'Ed25519');
  const operation = operations("encapsulate((generate('ml-kem-768').publicKey as unknown)!);", 'encapsulate')[0];
  assert.equal(operation.algorithm, 'ML-KEM');
  assert.equal(operation.parameters.parameterSetIdentifier, '768');
  assert.equal(operations("verify(null, message, generate('ml-dsa-65').publicKey as unknown, signature);", 'verify')[0].algorithm, 'ML-DSA');
  for (const expression of [
    "externalKey as unknown",
    "generate('ed25519').publicKey as unknown",
    "generate('ed25519').privateKey" + '!'.repeat(9)
  ]) assert.equal(operations("sign(null, message, " + expression + ");", 'sign')[0].algorithm, null);
});


test('wrapped signature options preserve bounded key evidence', () => {
  for (const source of [
    "sign(null, message, ({ key: generate('ed25519').privateKey }));",
    "const options = ({ key: generate('ed25519').privateKey }); sign(null, message, options);",
    "const key = generate('ed25519').privateKey; sign(null, message, ({ key }));"
  ]) assert.equal(calls(source, 'sign')[0].algorithm, 'Ed25519');
  const result = analyzeSource('fixture.ts', prefix + "verify(null, message, ({ key: generate('ml-dsa-65').publicKey } as unknown), signature);");
  assert.equal(result.status, 'parsed');
  const operation = result.operations.find(item => item.method === 'verify');
  assert.equal(operation.algorithm, 'ML-DSA');
  assert.equal(operation.parameters.parameterSetIdentifier, '65');
});

test('wrapped signature options retain ambiguity and depth restrictions', () => {
  for (const source of [
    "sign(null, message, ({ key: generate('ed25519').privateKey, ...options }));",
    "const options = ({ key: generate('ed25519').privateKey }); escape(options); sign(null, message, options);",
    "sign(null, message, ({ key: generate('ed25519').publicKey }));",
    "sign(null, message, " + '('.repeat(9) + "{ key: generate('ed25519').privateKey }" + ')'.repeat(9) + ");"
  ]) assert.equal(calls(source, 'sign')[0].algorithm, null, source);
});


test('conditional generated keys retain evidence only when both branches agree', () => {
  for (const type of ['ed25519', 'ml-dsa-44', 'ml-dsa-65', 'ml-dsa-87']) {
    const source = "const key = flag ? generate('" + type + "').privateKey : generate('" + type + "').privateKey; sign(null, message, key);";
    const operation = calls(source, 'sign')[0];
    assert.equal(operation.algorithm, type === 'ed25519' ? 'Ed25519' : 'ML-DSA');
    if (type !== 'ed25519') assert.equal(operation.parameters.parameterSetIdentifier, type.slice(-2));
  }
  for (const size of ['512', '768', '1024']) {
    const source = "encapsulate(flag ? generate('ml-kem-" + size + "').publicKey : generate('ml-kem-" + size + "').publicKey);";
    const operation = calls(source, 'encapsulate')[0];
    assert.equal(operation.algorithm, 'ML-KEM');
    assert.equal(operation.parameters.parameterSetIdentifier, size);
  }
});

test('conditional key attribution rejects disagreement, unknown branches and unbounded composition', () => {
  for (const source of [
    "sign(null, message, flag ? generate('ed25519').privateKey : generate('ml-dsa-65').privateKey);",
    "sign(null, message, flag ? generate('ml-dsa-44').privateKey : generate('ml-dsa-65').privateKey);",
    "sign(null, message, flag ? generate('ed25519').privateKey : externalKey);",
    "sign(null, message, flag ? generate('ed25519').privateKey : generate('ed25519').publicKey);",
    "const key = flag ? generate('ed25519').privateKey : generate('ed25519').privateKey; escape(key); sign(null, message, key);"
  ]) assert.equal(calls(source, 'sign')[0].algorithm, null, source);
  assert.equal(calls("encapsulate(flag ? generate('ml-kem-512').publicKey : generate('ml-kem-768').publicKey);", 'encapsulate')[0].algorithm, null);
});


test('nested conditional generated keys require unanimous bounded leaf evidence', () => {
  const tree = (leaf, depth) => depth === 0 ? leaf : "(flag ? " + tree(leaf, depth - 1) + " : " + tree(leaf, depth - 1) + ")";
  for (const type of ['ed25519', 'ml-dsa-44', 'ml-dsa-65', 'ml-dsa-87']) {
    const leaf = "generate('" + type + "').privateKey";
    const operation = calls("sign(null, message, " + tree(leaf, 3) + ");", 'sign')[0];
    assert.equal(operation.algorithm, type === 'ed25519' ? 'Ed25519' : 'ML-DSA');
    if (type !== 'ed25519') assert.equal(operation.parameters.parameterSetIdentifier, type.slice(-2));
  }
  for (const size of ['512', '768', '1024']) {
    const leaf = "generate('ml-kem-" + size + "').publicKey";
    const operation = calls("const key = " + tree(leaf, 2) + "; encapsulate(key);", 'encapsulate')[0];
    assert.equal(operation.algorithm, 'ML-KEM');
    assert.equal(operation.parameters.parameterSetIdentifier, size);
  }
  const leaf = "generate('ed25519').privateKey";
  for (const expression of [
    tree(leaf, 4),
    "(flag ? " + leaf + " : (other ? " + leaf + " : externalKey))",
    "(flag ? " + leaf + " : (other ? " + leaf + " : generate('ed25519').publicKey))",
    "(flag ? " + leaf + " : (other ? " + leaf + " : generate('ml-dsa-65').privateKey))"
  ]) assert.equal(calls("sign(null, message, " + expression + ");", 'sign')[0].algorithm, null);
  assert.equal(calls("encapsulate(flag ? generate('ml-kem-768').publicKey : (other ? generate('ml-kem-768').publicKey : generate('ml-kem-1024').publicKey));", 'encapsulate')[0].algorithm, null);
});


test('adjacent exhaustive if else assignments preserve unanimous key evidence', () => {
  for (const type of ['ed25519', 'ml-dsa-44', 'ml-dsa-65', 'ml-dsa-87']) {
    const source = "let key; if (flag) { key = generate('" + type + "').privateKey; } else { key = generate('" + type + "').privateKey; } sign(null, message, key);";
    const operation = calls(source, 'sign')[0];
    assert.equal(operation.algorithm, type === 'ed25519' ? 'Ed25519' : 'ML-DSA');
    if (type !== 'ed25519') assert.equal(operation.parameters.parameterSetIdentifier, type.slice(-2));
  }
  for (const size of ['512', '768', '1024']) {
    const source = "let key; if (flag) key = generate('ml-kem-" + size + "').publicKey; else key = generate('ml-kem-" + size + "').publicKey; encapsulate(key);";
    const operation = calls(source, 'encapsulate')[0];
    assert.equal(operation.algorithm, 'ML-KEM');
    assert.equal(operation.parameters.parameterSetIdentifier, size);
  }
  assert.equal(calls("function f() { let key; if (flag) key = generate('ed25519').publicKey; else key = generate('ed25519').publicKey; return verify(null, message, key, signature); }", 'verify')[0].algorithm, 'Ed25519');
});

test('if else key attribution rejects incomplete or ambiguous assignment flow', () => {
  const leaf = "generate('ed25519').privateKey";
  const branch = "if (flag) key = " + leaf + "; else key = " + leaf + ";";
  for (const source of [
    "let key; if (flag) key = " + leaf + "; sign(null, message, key);",
    "let key; if (flag) key = " + leaf + "; else key = externalKey; sign(null, message, key);",
    "let key; if (flag) key = " + leaf + "; else key = generate('ml-dsa-65').privateKey; sign(null, message, key);",
    "let key; if (flag) key = " + leaf + "; else key = generate('ed25519').publicKey; sign(null, message, key);",
    "let key; " + branch + " escape(key); sign(null, message, key);",
    "let key; " + branch + " unrelated(); sign(null, message, key);",
    "let key = externalKey; " + branch + " sign(null, message, key);",
    "var key; " + branch + " sign(null, message, key);",
    "let key; if (flag) { key = " + leaf + "; unrelated(); } else key = " + leaf + "; sign(null, message, key);",
    "let key; " + branch + " function f() { sign(null, message, key); }",
    "let key; if (key) key = " + leaf + "; else key = " + leaf + "; sign(null, message, key);"
  ]) assert.equal(calls(source, 'sign')[0].algorithm, null, source);
});


test('exhaustive nested statement branches retain unanimous generated key evidence', () => {
  const assign = (type, role) => "key = generate('" + type + "')." + role + ";";
  const tree = (leaf, depth) => depth === 0 ? leaf : "if (flag) { " + tree(leaf, depth - 1) + " } else { " + tree(leaf, depth - 1) + " }";
  for (const type of ['ed25519', 'ml-dsa-44', 'ml-dsa-65', 'ml-dsa-87']) {
    const leaf = assign(type, 'privateKey');
    const operation = calls("let key; " + tree(leaf, 3) + " sign(null, message, key);", 'sign')[0];
    assert.equal(operation.algorithm, type === 'ed25519' ? 'Ed25519' : 'ML-DSA');
    if (type !== 'ed25519') assert.equal(operation.parameters.parameterSetIdentifier, type.slice(-2));
  }
  for (const size of ['512', '768', '1024']) {
    const leaf = assign('ml-kem-' + size, 'publicKey');
    const operation = calls("let key; if (a) " + leaf + " else if (b) " + leaf + " else " + leaf + " encapsulate(key);", 'encapsulate')[0];
    assert.equal(operation.algorithm, 'ML-KEM');
    assert.equal(operation.parameters.parameterSetIdentifier, size);
  }
});

test('nested statement branches reject incomplete or conflicting leaf assignments', () => {
  const leaf = "key = generate('ed25519').privateKey;";
  const tree = (depth) => depth === 0 ? leaf : "if (flag) { " + tree(depth - 1) + " } else { " + tree(depth - 1) + " }";
  for (const branch of [
    tree(4),
    "if (a) " + leaf + " else if (b) " + leaf,
    "if (a) " + leaf + " else if (b) " + leaf + " else key = externalKey;",
    "if (a) " + leaf + " else if (b) " + leaf + " else key = generate('ml-dsa-65').privateKey;",
    "if (a) " + leaf + " else if (b) " + leaf + " else key = generate('ed25519').publicKey;",
    "if (a) " + leaf + " else if (b) { " + leaf + " escape(key); } else " + leaf,
    "if (a) " + leaf + " else if (key) " + leaf + " else " + leaf
  ]) assert.equal(calls("let key; " + branch + " sign(null, message, key);", 'sign')[0].algorithm, null, branch);
  const source = "let key; if (a) key = generate('ml-kem-768').publicKey; else if (b) key = generate('ml-kem-768').publicKey; else key = generate('ml-kem-1024').publicKey; encapsulate(key);";
  assert.equal(calls(source, 'encapsulate')[0].algorithm, null);
});


test('conditional public key alternatives compose direct and derived evidence', () => {
  for (const type of ['ed25519', 'ml-dsa-44', 'ml-dsa-65', 'ml-dsa-87']) {
    const direct = "generate('" + type + "').publicKey";
    const derived = "createPublicKey(generate('" + type + "').privateKey)";
    for (const source of [
      "verify(null, message, flag ? " + direct + " : " + derived + ", signature);",
      "let key; if (flag) key = " + direct + "; else key = " + derived + "; verify(null, message, key, signature);",
      "const key = (flag ? " + derived + " : (other ? " + direct + " : " + derived + ")); verify(null, message, { key }, signature);"
    ]) {
      const operation = calls(source, 'verify')[0];
      assert.equal(operation.algorithm, type === 'ed25519' ? 'Ed25519' : 'ML-DSA');
      if (type !== 'ed25519') assert.equal(operation.parameters.parameterSetIdentifier, type.slice(-2));
    }
  }
  for (const size of ['512', '768', '1024']) {
    const source = "encapsulate(flag ? generate('ml-kem-" + size + "').publicKey : createPublicKey(generate('ml-kem-" + size + "').privateKey));";
    const operation = calls(source, 'encapsulate')[0];
    assert.equal(operation.algorithm, 'ML-KEM');
    assert.equal(operation.parameters.parameterSetIdentifier, size);
  }
  assert.equal(calls("const key = (createPublicKey(generate('ed25519').privateKey)); verify(null, message, key, signature);", 'verify')[0].algorithm, 'Ed25519');
});

test('conditional public key composition rejects unknown or incompatible derivations', () => {
  const direct = "generate('ed25519').publicKey";
  for (const alternative of [
    "createPublicKey(externalKey)",
    "createPublicKey(generate('ml-dsa-65').privateKey)",
    "createPublicKey(generate('ed25519').publicKey)",
    "createPublicKey(createPublicKey(generate('ed25519').privateKey))",
    "createPublicKey(...keys)",
    "createPublicKey(flag ? generate('ed25519').privateKey : generate('ed25519').privateKey)"
  ]) assert.equal(calls("verify(null, message, flag ? " + direct + " : " + alternative + ", signature);", 'verify')[0].algorithm, null, alternative);
  assert.equal(calls("sign(null, message, flag ? generate('ed25519').privateKey : createPublicKey(generate('ed25519').privateKey));", 'sign')[0].algorithm, null);
  assert.equal(calls("encapsulate(flag ? generate('ml-kem-512').publicKey : createPublicKey(generate('ml-kem-768').privateKey));", 'encapsulate')[0].algorithm, null);
});


test('single-use local synchronous arrow factories preserve generated key return evidence', () => {
  for (const type of ['ed25519', 'ml-dsa-44', 'ml-dsa-65', 'ml-dsa-87']) {
    const leaf = "generate('" + type + "').privateKey";
    for (const body of [leaf, "{ return " + leaf + "; }"]) {
      const source = "const make = () => " + body + "; sign(null, message, make());";
      const operation = calls(source, 'sign')[0];
      assert.equal(operation.algorithm, type === 'ed25519' ? 'Ed25519' : 'ML-DSA');
      if (type !== 'ed25519') assert.equal(operation.parameters.parameterSetIdentifier, type.slice(-2));
    }
  }
  for (const size of ['512', '768', '1024']) {
    const source = "const make = () => generate('ml-kem-" + size + "').publicKey; const key = make(); encapsulate(key);";
    const operation = calls(source, 'encapsulate')[0];
    assert.equal(operation.algorithm, 'ML-KEM');
    assert.equal(operation.parameters.parameterSetIdentifier, size);
  }
  const result = analyzeSource('fixture.ts', prefix + "const make = (): unknown => generate('ed25519').publicKey; verify(null, message, { key: make() }, signature);");
  assert.equal(result.status, 'parsed');
  assert.equal(result.operations.find(item => item.method === 'verify').algorithm, 'Ed25519');
});

test('local key factories reject mutable, shared, effectful and recursive helpers', () => {
  const leaf = "generate('ed25519').privateKey";
  for (const source of [
    "let make = () => " + leaf + "; sign(null, message, make());",
    "const make = async () => " + leaf + "; sign(null, message, make());",
    "const make = () => { effect(); return " + leaf + "; }; sign(null, message, make());",
    "const make = () => externalKey; sign(null, message, make());",
    "const make = () => generate('ed25519').publicKey; sign(null, message, make());",
    "const make = () => " + leaf + "; escape(make); sign(null, message, make());",
    "const make = () => " + leaf + "; sign(null, message, make()); sign(null, message, make());",
    "const make = () => " + leaf + "; sign(null, message, make?.());",
    "const make = (x) => " + leaf + "; sign(null, message, make(1));",
    "const make = () => " + leaf + "; sign(null, message, make(1));",
    "const make = () => make(); sign(null, message, make());",
    "const inner = () => " + leaf + "; const make = () => inner(); sign(null, message, make());",
    "const make = () => flag ? " + leaf + " : " + leaf + "; sign(null, message, make());",
    "const make = () => " + leaf + "; function f(make) { sign(null, message, make()); }"
  ]) assert.ok(calls(source, 'sign').every(item => item.algorithm === null), source);
});


test('local key factories resolve one literal algorithm argument through its exact parameter', () => {
  for (const type of ['ed25519', 'ml-dsa-44', 'ml-dsa-65', 'ml-dsa-87']) {
    for (const body of ["generate(name).privateKey", "{ return generate(name).privateKey; }"]) {
      const source = "const make = name => " + body + "; sign(null, message, make('" + type + "'));";
      const operation = calls(source, 'sign')[0];
      assert.equal(operation.algorithm, type === 'ed25519' ? 'Ed25519' : 'ML-DSA');
      if (type !== 'ed25519') assert.equal(operation.parameters.parameterSetIdentifier, type.slice(-2));
    }
  }
  for (const size of ['512', '768', '1024']) {
    const source = "const make = name => generate(name).publicKey; const key = make('ml-kem-" + size + "'); encapsulate(key);";
    const operation = calls(source, 'encapsulate')[0];
    assert.equal(operation.algorithm, 'ML-KEM');
    assert.equal(operation.parameters.parameterSetIdentifier, size);
  }
  const result = analyzeSource('fixture.ts', prefix + "const make = (name: string) => generate(name).publicKey; verify(null, message, { key: make('ed25519' as string) }, signature);");
  assert.equal(result.status, 'parsed');
  assert.equal(result.operations.find(item => item.method === 'verify').algorithm, 'Ed25519');
});

test('parameterized key factories reject dynamic and ambiguous argument propagation', () => {
  for (const source of [
    "const make = name => generate(name).privateKey; sign(null, message, make(externalType));",
    "const make = name => generate(name).privateKey; sign(null, message, make('rsa'));",
    "const make = (name = 'ed25519') => generate(name).privateKey; sign(null, message, make('ed25519'));",
    "const make = (...name) => generate(name).privateKey; sign(null, message, make('ed25519'));",
    "const make = ({ name }) => generate(name).privateKey; sign(null, message, make('ed25519'));",
    "const make = name => generate(name + '').privateKey; sign(null, message, make('ed25519'));",
    "const make = name => generate(name, name).privateKey; sign(null, message, make('ed25519'));",
    "const make = name => { name = 'ed25519'; return generate(name).privateKey; }; sign(null, message, make('ml-dsa-65'));",
    "const make = name => generate(name).publicKey; sign(null, message, make('ed25519'));",
    "const make = name => generate(name).privateKey; sign(null, message, make(...types));",
    "const make = (name, extra) => generate(name).privateKey; sign(null, message, make('ed25519', 1));",
    "const make = name => generate(name).privateKey; escape(make); sign(null, message, make('ed25519'));",
    "const make = name => generate(name).privateKey; sign(null, message, make('ed25519')); sign(null, message, make('ml-dsa-65'));",
    "const make = name => generate(name).privateKey; sign(null, message, make(flag ? 'ed25519' : 'ed25519'));"
  ]) {
    const operations = calls(source, 'sign');
    assert.ok(operations.length > 0 && operations.every(item => item.algorithm === null), source);
  }
});


function importedFactoryOperations(source, files, file = 'fixture.mjs') {
  const lookup = createSourceResolver(new Map(Object.entries({ ...files, [file]: source })));
  const result = analyzeSource(file, source, lookup);
  assert.equal(result.status, 'parsed');
  return result.operations;
}

test('named relative imported key factories retain exact type and source provenance', () => {
  for (const type of ['ed25519', 'ml-dsa-44', 'ml-dsa-65', 'ml-dsa-87']) {
    const source = prefix + "import { make as factory } from './keys.mjs'; const key = factory('" + type + "'); sign(null, message, key);";
    const files = { 'keys.mjs': "import { generateKeyPairSync as generate } from 'node:crypto'; export const make = name => generate(name).privateKey;" };
    const operation = importedFactoryOperations(source, files).find(item => item.method === 'sign');
    assert.equal(operation.algorithm, type === 'ed25519' ? 'Ed25519' : 'ML-DSA');
    if (type !== 'ed25519') assert.equal(operation.parameters.parameterSetIdentifier, type.slice(-2));
    assert.deepEqual(operation.valueSources, ['keys.mjs']);
  }
  for (const size of ['512', '768', '1024']) {
    const source = prefix + "import { make } from './keys.mjs'; encapsulate(make());";
    const files = { 'keys.mjs': "import { generateKeyPairSync } from 'node:crypto'; export const make = () => generateKeyPairSync('ml-kem-" + size + "').publicKey;" };
    const operation = importedFactoryOperations(source, files).find(item => item.method === 'encapsulate');
    assert.equal(operation.algorithm, 'ML-KEM');
    assert.equal(operation.parameters.parameterSetIdentifier, size);
    assert.deepEqual(operation.valueSources, ['keys.mjs']);
  }
  const source = prefix + "import { make } from './keys.js'; verify(null, message, make('ed25519'), signature);";
  const files = { 'keys.ts': "import { generateKeyPairSync } from 'node:crypto'; export const make = (name: string) => generateKeyPairSync(name).publicKey;" };
  const operation = importedFactoryOperations(source, files, 'fixture.ts').find(item => item.method === 'verify');
  assert.equal(operation.algorithm, 'Ed25519');
  assert.deepEqual(operation.valueSources, ['keys.ts']);
});

test('imported key factories follow unique extensionless paths but reject unsupported exports and ambiguous returns', () => {
  const header = "import { generateKeyPairSync as generate } from 'node:crypto'; ";
  const valid = header + "export const make = () => generate('ed25519').privateKey;";
  for (const [specifier, files, use] of [
    ['./keys.mjs', {}, 'make()'],
    ['./keys', { 'keys.mjs': valid }, 'make()'],
    ['./keys', { 'keys.mjs': valid, 'keys.ts': valid }, 'make()'],
    ['keys', { 'keys.mjs': valid }, 'make()'],
    ['./keys.mjs', { 'keys.mjs': header + "export let make = () => generate('ed25519').privateKey;" }, 'make()'],
    ['./keys.mjs', { 'keys.mjs': header + "export const make = async () => generate('ed25519').privateKey;" }, 'make()'],
    ['./keys.mjs', { 'keys.mjs': header + "export const make = () => generate('ed25519').publicKey;" }, 'make()'],
    ['./keys.mjs', { 'keys.mjs': header + "export const make = () => externalKey;" }, 'make()'],
    ['./keys.mjs', { 'keys.mjs': header + "export const make = () => { effect(); return generate('ed25519').privateKey; };" }, 'make()'],
    ['./keys.mjs', { 'keys.mjs': "export { make } from './inner.mjs';" }, 'make()'],
    ['./keys.mjs', { 'keys.mjs': valid }, 'make(externalType)'],
    ['./keys.mjs', { 'keys.mjs': valid }, 'make?.()']
  ]) {
    const source = prefix + "import { make } from '" + specifier + "'; sign(null, message, " + use + ");";
    const operation = importedFactoryOperations(source, files).find(item => item.method === 'sign');
    const unique = specifier === './keys' && Object.keys(files).length === 1;
    assert.equal(operation.algorithm, unique ? 'Ed25519' : null, source);
    assert.deepEqual(operation.valueSources, unique ? ['keys.mjs'] : undefined);
  }
  const source = prefix + "import { make } from './keys.mjs'; escape(make); sign(null, message, make());";
  assert.equal(importedFactoryOperations(source, { 'keys.mjs': valid }).find(item => item.method === 'sign').algorithm, null);
});


test('named reexports preserve bounded key factory provenance and renamed bindings', () => {
  const header = "import { generateKeyPairSync as generate } from 'node:crypto'; ";
  for (const type of ['ed25519', 'ml-dsa-44', 'ml-dsa-65', 'ml-dsa-87']) {
    const source = prefix + "import { createKey as make } from './index.mjs'; sign(null, message, make('" + type + "'));";
    const files = {
      'index.mjs': "export { factory as createKey } from './services.mjs';",
      'services.mjs': "export { generateKey as factory } from './keys.mjs';",
      'keys.mjs': header + "export const generateKey = name => generate(name).privateKey;"
    };
    const operation = importedFactoryOperations(source, files).find(item => item.method === 'sign');
    assert.equal(operation.algorithm, type === 'ed25519' ? 'Ed25519' : 'ML-DSA');
    if (type !== 'ed25519') assert.equal(operation.parameters.parameterSetIdentifier, type.slice(-2));
    assert.deepEqual(operation.valueSources, ['index.mjs', 'keys.mjs', 'services.mjs']);
  }
  for (const size of ['512', '768', '1024']) {
    const source = prefix + "import { make } from './index.mjs'; encapsulate(make());";
    const files = {
      'index.mjs': "export { make } from './keys.mjs';",
      'keys.mjs': header + "export const make = () => generate('ml-kem-" + size + "').publicKey;"
    };
    const operation = importedFactoryOperations(source, files).find(item => item.method === 'encapsulate');
    assert.equal(operation.algorithm, 'ML-KEM');
    assert.equal(operation.parameters.parameterSetIdentifier, size);
    assert.deepEqual(operation.valueSources, ['index.mjs', 'keys.mjs']);
  }
  const source = prefix + "import { make } from './index.js'; verify(null, message, make('ed25519'), signature);";
  const files = {
    'index.ts': "export { make } from './keys.js';",
    'keys.ts': header + "export const make = (name: string) => generate(name).publicKey;"
  };
  const operation = importedFactoryOperations(source, files, 'fixture.ts').find(item => item.method === 'verify');
  assert.equal(operation.algorithm, 'Ed25519');
  assert.deepEqual(operation.valueSources, ['index.ts', 'keys.ts']);
});

test('key factory reexports stop at ambiguous, unsupported and cyclic module edges while following unique extensionless edges', () => {
  const valid = "import { generateKeyPairSync as generate } from 'node:crypto'; export const make = () => generate('ed25519').privateKey;";
  const source = prefix + "import { make } from './index.mjs'; sign(null, message, make());";
  const chain = length => Object.fromEntries(Array.from({ length }, (_, index) => [
    index === 0 ? 'index.mjs' : 'edge' + index + '.mjs',
    index === length - 1 ? valid : "export { make } from './edge" + (index + 1) + ".mjs';"
  ]));
  const boundary = importedFactoryOperations(source, chain(8)).find(item => item.method === 'sign');
  assert.equal(boundary.algorithm, 'Ed25519');
  assert.equal(boundary.valueSources.length, 8);
  for (const files of [
    chain(9),
    { 'index.mjs': "export { make } from './index.mjs';" },
    { 'index.mjs': "export { make } from './other.mjs';", 'other.mjs': "export { make } from './index.mjs';" },
    { 'index.mjs': "export { make } from './missing.mjs';" },
    { 'index.mjs': "export * from './keys.mjs';", 'keys.mjs': valid },
    { 'index.mjs': "export { make } from './keys';", 'keys.mjs': valid },
    { 'index.mjs': "export { make } from './keys';", 'keys.mjs': valid, 'keys/index.mjs': valid },
    { 'index.mjs': "export { make } from './a.mjs'; export { make } from './b.mjs';", 'a.mjs': valid, 'b.mjs': valid },
    { 'index.mjs': "export { make } from '../outside.mjs';", '../outside.mjs': valid },
    { 'index.mjs': "export { make } from './keys.mjs';", 'keys.mjs': "export let make = () => externalKey;" }
  ]) {
    const operation = importedFactoryOperations(source, files).find(item => item.method === 'sign');
    const unique = files['index.mjs'] === "export { make } from './keys';" && Object.keys(files).length === 2;
    assert.equal(operation.algorithm, unique ? 'Ed25519' : null, JSON.stringify(files));
    assert.deepEqual(operation.valueSources, unique ? ['index.mjs', 'keys.mjs'] : undefined);
  }
});


test('direct named key exports retain generated key origin and exact parameter set', () => {
  const header = "import { generateKeyPairSync as generate } from 'node:crypto'; ";
  for (const type of ['ed25519', 'ml-dsa-44', 'ml-dsa-65', 'ml-dsa-87']) {
    const files = { 'keys.mjs': header + "export const key = generate('" + type + "').privateKey;" };
    for (const use of ["sign(null, message, imported);", "const key = imported; sign(null, message, { key });"]) {
      const source = prefix + "import { key as imported } from './keys.mjs'; " + use;
      const operation = importedFactoryOperations(source, files).find(item => item.method === 'sign');
      assert.equal(operation.algorithm, type === 'ed25519' ? 'Ed25519' : 'ML-DSA');
      if (type !== 'ed25519') assert.equal(operation.parameters.parameterSetIdentifier, type.slice(-2));
      assert.deepEqual(operation.valueSources, ['keys.mjs']);
    }
  }
  for (const size of ['512', '768', '1024']) {
    const files = { 'keys.mjs': header + "export const key = generate('ml-kem-" + size + "').publicKey;" };
    const source = prefix + "import { key } from './keys.mjs'; encapsulate(key);";
    const operation = importedFactoryOperations(source, files).find(item => item.method === 'encapsulate');
    assert.equal(operation.algorithm, 'ML-KEM');
    assert.equal(operation.parameters.parameterSetIdentifier, size);
    assert.deepEqual(operation.valueSources, ['keys.mjs']);
  }
  const files = { 'keys.ts': header + "export const key = generate('ed25519').publicKey;" };
  const source = prefix + "import { key } from './keys.js'; verify(null, message, { key }, signature);";
  const operation = importedFactoryOperations(source, files, 'fixture.ts').find(item => item.method === 'verify');
  assert.equal(operation.algorithm, 'Ed25519');
  assert.deepEqual(operation.valueSources, ['keys.ts']);
});

test('direct key imports reject mutable exports, pair objects, extra references and uncertain origins', () => {
  const header = "import { generateKeyPairSync as generate } from 'node:crypto'; ";
  const valid = header + "export const key = generate('ed25519').privateKey;";
  const source = prefix + "import { key } from './keys.mjs'; sign(null, message, key);";
  for (const module of [
    header + "export let key = generate('ed25519').privateKey;",
    header + "export const key = generate('ed25519').publicKey;",
    header + "export const key = generate('ed25519');",
    header + "export const key = generate(externalType).privateKey;",
    valid + " escape(key);",
    valid + " const alias = key;",
    valid + " export { key as other };",
    header + "export const key = generate('ed25519').privateKey, other = 1;",
    "const generate = externalFactory; export const key = generate('ed25519').privateKey;",
    "import * as crypto from 'node:crypto'; export const key = crypto.generateKeyPairSync('ed25519').privateKey;",
    header + "escape(generate); export const key = generate('ed25519').privateKey;"
  ]) {
    const operation = importedFactoryOperations(source, { 'keys.mjs': module }).find(item => item.method === 'sign');
    assert.equal(operation.algorithm, null, module);
    assert.equal(operation.valueSources, undefined);
  }
  for (const use of ["escape(key); sign(null, message, key);", "sign(null, message, key); sign(null, message, key);"]) {
    const operations = importedFactoryOperations(prefix + "import { key } from './keys.mjs'; " + use, { 'keys.mjs': valid }).filter(item => item.method === 'sign');
    assert.ok(operations.length && operations.every(item => item.algorithm === null), use);
  }
  assert.equal(importedFactoryOperations(source, { 'keys.mjs': "export { key } from './inner.mjs';" }).find(item => item.method === 'sign').algorithm, null);
});


test('named key reexports preserve exact generated key evidence across renamed module edges', () => {
  const header = "import { generateKeyPairSync as generate } from 'node:crypto'; ";
  for (const type of ['ed25519', 'ml-dsa-44', 'ml-dsa-65', 'ml-dsa-87']) {
    const source = prefix + "import { signingKey as key } from './index.mjs'; sign(null, message, { key });";
    const files = {
      'index.mjs': "export { intermediate as signingKey } from './service.mjs';",
      'service.mjs': "export { original as intermediate } from './keys.mjs';",
      'keys.mjs': header + "export const original = generate('" + type + "').privateKey;"
    };
    const operation = importedFactoryOperations(source, files).find(item => item.method === 'sign');
    assert.equal(operation.algorithm, type === 'ed25519' ? 'Ed25519' : 'ML-DSA');
    if (type !== 'ed25519') assert.equal(operation.parameters.parameterSetIdentifier, type.slice(-2));
    assert.deepEqual(operation.valueSources, ['index.mjs', 'keys.mjs', 'service.mjs']);
  }
  for (const size of ['512', '768', '1024']) {
    const source = prefix + "import { key as imported } from './index.mjs'; const key = imported; encapsulate(key);";
    const files = {
      'index.mjs': "export { key } from './keys.mjs';",
      'keys.mjs': header + "export const key = generate('ml-kem-" + size + "').publicKey;"
    };
    const operation = importedFactoryOperations(source, files).find(item => item.method === 'encapsulate');
    assert.equal(operation.algorithm, 'ML-KEM');
    assert.equal(operation.parameters.parameterSetIdentifier, size);
    assert.deepEqual(operation.valueSources, ['index.mjs', 'keys.mjs']);
  }
  const source = prefix + "import { key } from './index.js'; verify(null, message, key, signature);";
  const files = {
    'index.ts': "export { key } from './keys.js';",
    'keys.ts': header + "export const key = generate('ed25519').publicKey;"
  };
  const operation = importedFactoryOperations(source, files, 'fixture.ts').find(item => item.method === 'verify');
  assert.equal(operation.algorithm, 'Ed25519');
  assert.deepEqual(operation.valueSources, ['index.ts', 'keys.ts']);
});

test('key reexports preserve traversal limits and reject uncertain origin evidence while following unique extensionless edges', () => {
  const valid = "import { generateKeyPairSync as generate } from 'node:crypto'; export const key = generate('ed25519').privateKey;";
  const source = prefix + "import { key } from './index.mjs'; sign(null, message, key);";
  const chain = length => Object.fromEntries(Array.from({ length }, (_, index) => [
    index === 0 ? 'index.mjs' : 'edge' + index + '.mjs',
    index === length - 1 ? valid : "export { key } from './edge" + (index + 1) + ".mjs';"
  ]));
  const boundary = importedFactoryOperations(source, chain(8)).find(item => item.method === 'sign');
  assert.equal(boundary.algorithm, 'Ed25519');
  assert.equal(boundary.valueSources.length, 8);
  for (const files of [
    chain(9),
    { 'index.mjs': "export { key } from './index.mjs';" },
    { 'index.mjs': "export { key } from './other.mjs';", 'other.mjs': "export { key } from './index.mjs';" },
    { 'index.mjs': "export { key } from './missing.mjs';" },
    { 'index.mjs': "export * from './keys.mjs';", 'keys.mjs': valid },
    { 'index.mjs': "export { key } from './keys';", 'keys.mjs': valid },
    { 'index.mjs': "export { key } from './keys';", 'keys.mjs': valid, 'keys/index.mjs': valid },
    { 'index.mjs': "export { key } from './a.mjs'; export { key } from './b.mjs';", 'a.mjs': valid, 'b.mjs': valid },
    { 'index.mjs': "export { key } from '../outside.mjs';", '../outside.mjs': valid },
    { 'index.mjs': "export { key } from './keys.mjs';", 'keys.mjs': valid + " escape(key);" },
    { 'index.mjs': "export { key } from './keys.mjs';", 'keys.mjs': valid.replace('privateKey', 'publicKey') },
    { 'index.mjs': "export { key } from './keys.mjs';", 'keys.mjs': "export const key = () => externalKey;" },
    { 'index.mjs': "eval(code); export { key } from './keys.mjs';", 'keys.mjs': valid }
  ]) {
    const operation = importedFactoryOperations(source, files).find(item => item.method === 'sign');
    const unique = files['index.mjs'] === "export { key } from './keys';" && Object.keys(files).length === 2;
    assert.equal(operation.algorithm, unique ? 'Ed25519' : null, JSON.stringify(files));
    assert.deepEqual(operation.valueSources, unique ? ['index.mjs', 'keys.mjs'] : undefined);
  }
});


test('direct and single-use imported key constructors propagate supported declarations to crypto consumers', () => {
  for (const type of ['ed25519', 'ml-dsa-44', 'ml-dsa-65', 'ml-dsa-87']) {
    const privateFormat = type === 'ed25519' ? 'raw-private' : 'raw-seed';
    const privateKey = "createPrivateKey({ key: bytes, format: '" + privateFormat + "', asymmetricKeyType: '" + type + "' })";
    const publicKey = "createPublicKey({ key: bytes, format: 'raw-public', asymmetricKeyType: '" + type + "' })";
    for (const [source, method] of [
      ["sign(null, message, " + privateKey + ");", 'sign'],
      ["const key = " + privateKey + "; sign(null, message, { key });", 'sign'],
      ["verify(null, message, " + publicKey + ", signature);", 'verify'],
      ["const key = " + publicKey + "; verify(null, message, { key }, signature);", 'verify']
    ]) {
      const operation = calls(source, method)[0];
      assert.equal(operation.algorithm, type === 'ed25519' ? 'Ed25519' : 'ML-DSA', source);
      if (type !== 'ed25519') assert.equal(operation.parameters.parameterSetIdentifier, type.slice(-2));
    }
  }
  for (const size of ['512', '768', '1024']) {
    const publicKey = "createPublicKey({ key: bytes, format: 'raw-public', asymmetricKeyType: 'ml-kem-" + size + "' })";
    const privateKey = "createPrivateKey({ key: seed, format: 'raw-seed', asymmetricKeyType: 'ml-kem-" + size + "' })";
    for (const [source, method] of [
      ["encapsulate(" + publicKey + ");", 'encapsulate'],
      ["const key = " + privateKey + "; decapsulate(key, ciphertext);", 'decapsulate']
    ]) {
      const operation = calls(source, method)[0];
      assert.equal(operation.algorithm, 'ML-KEM');
      assert.equal(operation.parameters.parameterSetIdentifier, size);
    }
  }
  assert.equal(calls("sign(null, message, createPrivateKey({ format: 'jwk', key: { kty: 'OKP', crv: 'Ed25519', x, d } }));", 'sign')[0].algorithm, 'Ed25519');
  assert.equal(calls("verify(null, message, createPublicKey({ format: 'jwk', key: { kty: 'OKP', crv: 'Ed25519', x } }), signature);", 'verify')[0].algorithm, 'Ed25519');
});

test('imported key declarations do not propagate through unsupported roles or mutable references', () => {
  const privateKey = "createPrivateKey({ key: bytes, format: 'raw-seed', asymmetricKeyType: 'ml-dsa-65' })";
  const publicKey = "createPublicKey({ key: bytes, format: 'raw-public', asymmetricKeyType: 'ml-dsa-65' })";
  for (const [source, method] of [
    ["sign(null, message, " + publicKey + ");", 'sign'],
    ["verify(null, message, " + privateKey + ", signature);", 'verify'],
    ["encapsulate(" + publicKey + ");", 'encapsulate'],
    ["decapsulate(" + privateKey + ", ciphertext);", 'decapsulate'],
    ["let key = " + privateKey + "; sign(null, message, key);", 'sign'],
    ["const key = " + privateKey + "; escape(key); sign(null, message, key);", 'sign'],
    ["const key = " + privateKey + "; sign(null, message, key); sign(null, message, key);", 'sign'],
    ["const options = { key: bytes, format: 'raw-seed', asymmetricKeyType: 'ml-dsa-65' }; sign(null, message, createPrivateKey(options));", 'sign'],
    ["sign(null, message, createPrivateKey({ key: bytes, format: 'der', asymmetricKeyType: 'ml-dsa-65' }));", 'sign'],
    ["sign(null, message, createPrivateKey({ key: bytes, format: 'raw-seed', asymmetricKeyType: dynamic }));", 'sign'],
    ["sign(null, message, createPrivateKey?.({ key: bytes, format: 'raw-seed', asymmetricKeyType: 'ml-dsa-65' }));", 'sign'],
    ["sign(null, message, createPrivateKey(...options));", 'sign'],
    ["sign(null, message, flag ? " + privateKey + " : externalKey);", 'sign'],
    ["function f(createPrivateKey) { sign(null, message, " + privateKey + "); }", 'sign'],
    ["escape(createPrivateKey); sign(null, message, " + privateKey + ");", 'sign'],
    ["verify(null, message, createPublicKey({ format: 'jwk', key: { kty: 'OKP', crv: 'X25519', x } }), signature);", 'verify'],
    ["sign(null, message, createPrivateKey({ format: 'jwk', key: { kty: 'OKP', crv: 'Ed25519', x } }));", 'sign']
  ]) {
    const operations = calls(source, method);
    assert.ok(operations.length && operations.every(item => item.algorithm === null), source);
  }
});


test('conditional key attribution combines matching generated and declared imported keys', () => {
  for (const type of ['ed25519', 'ml-dsa-44', 'ml-dsa-65', 'ml-dsa-87']) {
    const format = type === 'ed25519' ? 'raw-private' : 'raw-seed';
    const generated = "generate('" + type + "').privateKey";
    const imported = "createPrivateKey({ key: bytes, format: '" + format + "', asymmetricKeyType: '" + type + "' })";
    for (const source of [
      "sign(null, message, flag ? " + imported + " : " + imported + ");",
      "const key = flag ? " + generated + " : " + imported + "; sign(null, message, { key });",
      "let key; if (flag) key = " + imported + "; else key = " + generated + "; sign(null, message, key);",
      "sign(null, message, a ? " + imported + " : b ? " + generated + " : " + imported + ");"
    ]) {
      const operation = calls(source, 'sign')[0];
      assert.equal(operation.algorithm, type === 'ed25519' ? 'Ed25519' : 'ML-DSA', source);
      if (type !== 'ed25519') assert.equal(operation.parameters.parameterSetIdentifier, type.slice(-2));
    }
  }
  for (const size of ['512', '768', '1024']) {
    const type = 'ml-kem-' + size;
    const imported = "createPublicKey({ key: bytes, format: 'raw-public', asymmetricKeyType: '" + type + "' })";
    const generated = "generate('" + type + "').publicKey";
    const operation = calls("encapsulate(flag ? " + imported + " : " + generated + ");", 'encapsulate')[0];
    assert.equal(operation.algorithm, 'ML-KEM');
    assert.equal(operation.parameters.parameterSetIdentifier, size);
  }
  const source = "verify(null, message, flag ? createPublicKey({ format: 'jwk', key: { kty: 'OKP', crv: 'Ed25519', x } }) : generate('ed25519').publicKey, signature);";
  assert.equal(calls(source, 'verify')[0].algorithm, 'Ed25519');
  const kem = "createPrivateKey({ key: seed, format: 'raw-seed', asymmetricKeyType: 'ml-kem-768' })";
  assert.equal(calls("let key; if (flag) key = " + kem + "; else key = generate('ml-kem-768').privateKey; decapsulate(key, ciphertext);", 'decapsulate')[0].parameters.parameterSetIdentifier, '768');
});

test('conditional imported key attribution rejects conflicts and retains existing boundaries', () => {
  const imported = "createPrivateKey({ key: bytes, format: 'raw-seed', asymmetricKeyType: 'ml-dsa-65' })";
  for (const alternative of [
    "generate('ml-dsa-44').privateKey",
    "generate('ed25519').privateKey",
    "generate('ml-dsa-65').publicKey",
    "createPrivateKey({ key: bytes, format: 'raw-seed', asymmetricKeyType: 'ml-dsa-87' })",
    "createPrivateKey({ key: bytes, format: 'der', asymmetricKeyType: 'ml-dsa-65' })",
    "createPublicKey({ key: bytes, format: 'raw-public', asymmetricKeyType: 'ml-dsa-65' })",
    "externalKey"
  ]) assert.equal(calls("sign(null, message, flag ? " + imported + " : " + alternative + ");", 'sign')[0].algorithm, null, alternative);
  const tree = depth => depth ? "(flag ? " + tree(depth - 1) + " : " + tree(depth - 1) + ")" : imported;
  for (const source of [
    "sign(null, message, " + tree(4) + ");",
    "let key; if (flag) key = " + imported + "; sign(null, message, key);",
    "let key; if (flag) key = " + imported + "; else key = " + imported + "; escape(key); sign(null, message, key);",
    "escape(createPrivateKey); sign(null, message, flag ? " + imported + " : " + imported + ");",
    "const make = () => " + imported + "; sign(null, message, make());"
  ]) assert.equal(calls(source, 'sign')[0].algorithm, null, source);
  assert.equal(calls("sign(null, message, " + tree(3) + ");", 'sign')[0].parameters.parameterSetIdentifier, '65');
});

test('mixed conditional key evidence retains module provenance only for resolved operations', () => {
  const files = { 'keys.mjs': "import { generateKeyPairSync } from 'node:crypto'; export const key = generateKeyPairSync('ml-dsa-65').privateKey;" };
  const imported = "createPrivateKey({ key: bytes, format: 'raw-seed', asymmetricKeyType: 'ml-dsa-65' })";
  const source = prefix + "import { key } from './keys.mjs'; sign(null, message, flag ? key : " + imported + ");";
  const known = importedFactoryOperations(source, files).find(item => item.method === 'sign');
  assert.equal(known.algorithm, 'ML-DSA');
  assert.deepEqual(known.valueSources, ['keys.mjs']);
  const unknown = importedFactoryOperations(source.replace("asymmetricKeyType: 'ml-dsa-65'", "asymmetricKeyType: 'ml-dsa-87'"), files).find(item => item.method === 'sign');
  assert.equal(unknown.algorithm, null);
  assert.equal(unknown.valueSources, undefined);
});
