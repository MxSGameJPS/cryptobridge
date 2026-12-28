import test from 'node:test';
import assert from 'node:assert/strict';
import { analyzeSource } from '../packages/scanner/semantic.js';

const read = (source, file = 'a.mjs') => analyzeSource(file, source);
const methods = result => result.operations.map(operation => operation.method);
const warned = result => result.unsupportedLibraries ?? [];

const hashing = ['hash', 'hashSync'];
const verifying = ['compare', 'compareSync'];
const salting = ['genSalt', 'genSaltSync'];
const forms = library => [
  ['default import', 'a.mjs', m => `import b from '${library}'; b.${m}(1, 2);`],
  ['named import', 'a.mjs', m => `import { ${m} } from '${library}'; ${m}(1, 2);`],
  ['aliased import', 'a.mjs', m => `import { ${m} as run } from '${library}'; run(1, 2);`],
  ['default specifier', 'a.mjs', m => `import { default as b } from '${library}'; b.${m}(1, 2);`],
  ['namespace import', 'a.mjs', m => `import * as b from '${library}'; b.${m}(1, 2);`],
  ['literal element access', 'a.mjs', m => `import b from '${library}'; b['${m}'](1, 2);`],
  ['import equals', 'a.ts', m => `import b = require('${library}'); b.${m}(1, 2);`],
  ['const require', 'a.cjs', m => `const b = require('${library}'); b.${m}(1, 2);`],
  ['unchanged var require', 'a.cjs', m => `var b = require('${library}'); b.${m}(1, 2);`],
  ['destructured require', 'a.cjs', m => `const { ${m}: run } = require('${library}'); run(1, 2);`],
  ['direct require', 'a.cjs', m => `require('${library}').${m}(1, 2);`],
  ['direct await import', 'a.mjs', m => `(await import('${library}')).${m}(1, 2);`],
  ['await import binding', 'a.mjs', m => `const b = await import('${library}'); b.${m}(1, 2);`],
  ['destructured await import', 'a.mjs', m => `const { ${m} } = await import('${library}'); ${m}(1, 2);`]
];

for (const library of ['bcrypt', 'bcryptjs']) {
  test(library + ' operations are read in every supported form', () => {
    for (const [group, purpose] of [[hashing, 'password-hashing'], [verifying, 'password-verification'], [salting, 'salt-generation']]) {
      for (const method of group) for (const [name, file, source] of forms(library)) {
        const result = read(source(method), file);
        const label = library + ' ' + method + ' ' + name;
        assert.deepEqual(methods(result), [method], label);
        assert.deepEqual(warned(result), [], label);
        assert.equal(result.operations[0].purpose, purpose, label);
        assert.equal(result.operations[0].library, library, label);
      }
    }
  });
}

test('cookie-signature sign and unsign are one HMAC operation each in every supported form', () => {
  for (const method of ['sign', 'unsign']) for (const [name, file, source] of forms('cookie-signature')) {
    const result = read(source(method), file);
    assert.deepEqual(methods(result), [method], name);
    assert.deepEqual(warned(result), [], name);
    assert.equal(result.operations[0].purpose, 'mac');
  }
});

test('analyzeSource never confirms an adapter operation by itself', () => {
  const [operation] = read("require('cookie-signature').sign(a, b)", 'a.cjs').operations;
  assert.equal(operation.algorithm, null);
  assert.deepEqual(operation.possibleAlgorithms, ['HMAC']);
  assert.equal(operation.possibleAlgorithmsIncomplete, true);
  assert.equal(operation.parameters, undefined);
  assert.deepEqual(operation.libraryVersion, { status: 'unverified' });
});

test('auxiliary functions are neither operations nor warnings', () => {
  for (const [library, names] of [['bcrypt', ['getRounds']],
    ['bcryptjs', ['getRounds', 'getSalt', 'encodeBase64', 'decodeBase64', 'truncates']]]) {
    for (const name of names) {
      const result = read(`import b from '${library}'; b.${name}(1);`);
      assert.deepEqual([methods(result), warned(result)], [[], []], library + ' ' + name);
    }
  }
  for (const name of ['getSalt', 'truncates']) assert.deepEqual(warned(read(`import b from 'bcrypt'; b.${name}(1);`)), ['bcrypt']);
});

test('any use that is not a listed call keeps the warning and keeps recognized calls', () => {
  const head = "const b = require('bcryptjs'); b.hash(1, 2); ";
  for (const rest of ['use(b);', 'use(b.hash);', 'const h = b.hash;', 'const m = b;', 'module.exports = b;',
    'module.exports = b.hash;', 'b[name](1);', 'b?.hash(1);', 'b.hash?.(1);', 'b.setRandomFallback(f);',
    'b.anything(1);', 'require("util").promisify(b.hash)(1, 2);', 'b.hash.call(b, 1);',
    'b();', 'new b();', 'eval("b");']) {
    const result = read(head + rest, 'a.cjs');
    assert.deepEqual(warned(result), ['bcryptjs'], rest);
    assert.equal(methods(result).filter(name => name === 'hash').length >= 1, true, rest);
  }
  for (const source of [
    "let b = require('bcryptjs'); b.hash(1, 2);",
    "var b = require('bcryptjs'); b = other; b.hash(1, 2);",
    "const { hash, ...rest } = require('bcryptjs'); hash(1, 2);",
    "const { hash = f } = require('bcryptjs'); hash(1, 2);",
    "var { hash } = require('bcryptjs'); hash(1, 2);",
    "const h = require('bcryptjs').hash; h(1, 2);",
    "const h = require('bcryptjs').default.hash(1, 2);",
    "export const b = require('bcryptjs'); b.hash(1, 2);",
    "import b from 'bcryptjs'; b.default.hash(1, 2);",
    "import b from 'bcryptjs'; export { b }; b.hash(1, 2);",
    "import b from 'bcryptjs'; export default b;",
    "import b from 'bcryptjs'; use({ b }); b.hash(1, 2);",
    "export { hash } from 'bcryptjs';",
    "export * from 'bcryptjs';",
    "import('bcryptjs').then(b => b.hash(1, 2));",
    "import { setRandomFallback, hash } from 'bcryptjs'; hash(1, 2);",
    "require('bcryptjs/dist/bcrypt').hash(1, 2);",
    "import b from 'bcryptjs/index.js'; b.hash(1, 2);"
  ]) assert.deepEqual(warned(read(source, source.includes('import') || source.includes('export') ? 'a.mjs' : 'a.cjs')), ['bcryptjs'], source);
});

test('an unused or side-effect load still warns and a type-only import does nothing', () => {
  for (const source of ["import b from 'bcryptjs';", "import 'bcryptjs';", "import { hash } from 'bcryptjs';",
    "import * as b from 'bcryptjs';", "const b = require('bcryptjs');", "require('bcryptjs');",
    "const { hash } = require('bcryptjs');", "await import('bcryptjs');"]) {
    assert.deepEqual(warned(read(source)), ['bcryptjs'], source);
  }
  for (const source of ["import type b from 'bcryptjs';", "import { type hash } from 'bcryptjs';"]) {
    const result = read(source, 'a.ts');
    assert.deepEqual([methods(result), warned(result)], [[], []], source);
  }
});

test('one unused specifier beside a used one stays silent', () => {
  const result = read("import { hash, compare } from 'bcryptjs'; hash(1, 2);");
  assert.deepEqual([methods(result), warned(result)], [['hash'], []]);
});

test('a shadowed name produces no operation', () => {
  for (const source of [
    "import b from 'bcryptjs'; function f(b) { b.hash(1, 2); }",
    "const b = require('bcryptjs'); { const b = local; b.hash(1, 2); }",
    "const require = load; require('bcryptjs').hash(1, 2);"
  ]) assert.deepEqual(methods(read(source, 'a.cjs')), [], source);
});

test('a local wrapper is counted once, at the library call', () => {
  const result = read("const b = require('bcryptjs'); function protect(v) { return b.hash(v, 10); } protect(1); protect(2);", 'a.cjs');
  assert.deepEqual(result.operations.map(item => [item.method, item.line, item.wrapperTrace]), [['hash', 1, undefined]]);
});

test('adapter operations respect the operation limit', () => {
  const result = analyzeSource('a.cjs', "const b = require('bcryptjs'); b.hash(1); b.hash(2);", undefined, 1);
  assert.equal(result.status, 'operation-limit');
  assert.equal(result.operations.length, 1);
});

test('a write to the library object or to a binding of it drops every operation of that library', () => {
  const head = "const b = require('bcryptjs'); b.hash('a', 10); ";
  for (const write of ['b.hash = () => 1;', 'b.compare += 1;', 'b.count++;', '--b.count;', 'delete b.hash;',
    '[b.hash] = list;', '({ x: b.hash } = value);', '({ ...b.hash } = value);', 'for (b.hash of list);',
    'for (b.hash in list);', '(b).hash = f;', 'b.a.c = 1;', 'b[name] = f;', 'b = other;',
    "Object['assign'](b, patch);", 'Object[`assign`](b, patch);', 'Object[name](b, patch);', "Reflect['set'](b, 'hash', f);",
    'Object?.assign(b, patch);', '(Object.assign)(b, patch);', 'globalThis.Object.assign(b, patch);',
    'b[name] = f;', 'b[`hash`] = f;', "b['ha' + 'sh'] = f;", 'delete b[name];',
    'Object.assign(b, patch);', "Object.defineProperty(b, 'hash', d);", 'Object.defineProperties(b, d);',
    'Object.setPrototypeOf(b, p);', "Reflect.set(b, 'hash', f);", "require('bcryptjs').hash = f;",
    "const c = require('bcryptjs'); c.hash = f;", "let d = require('bcryptjs'); d.hash = f;",
    "var { genSalt } = require('bcryptjs'); ({ genSalt } = value);",
    "let e; e = require('bcryptjs'); e.hash = f;"]) {
    const result = read(head + write, 'a.cjs');
    assert.deepEqual(methods(result), [], write);
    assert.deepEqual(warned(result), ['bcryptjs'], write);
  }
  for (const source of ["import b from 'bcryptjs'; b.hash = f; b.hash('a');",
    "import { hash } from 'bcryptjs'; import b from 'bcryptjs'; hash('a'); b.hash = f;",
    "require('bcryptjs').hash('a'); Object.assign(require('bcryptjs'), patch);",
    "const b = await import('bcryptjs'); b.hash('a'); b.hash = f;"]) {
    assert.deepEqual(methods(read(source)), [], source);
  }
});

test('writing elsewhere or only passing the binding keeps the recognized calls', () => {
  for (const rest of ['const x = {}; x.hash = b.hash;', 'other.value = b.getRounds(h);', 'use(b);',
    'Object.assign(target, b);', "const c = require('cookie-signature'); c.sign = f;"]) {
    const result = read("const b = require('bcryptjs'); b.hash('a', 10); " + rest, 'a.cjs');
    assert.equal(methods(result).includes('hash'), true, rest);
  }
});

test('writing through a second variable stops confirming the library', () => {
  for (const write of ['const c = b; c.hash = f;', 'const c = b, d = c; Object.assign(d, patch);',
    'let c; c = b; c.hash = f;', 'const c = (b); delete c.hash;', 'const { ...rest } = b; rest.hash = f;']) {
    const result = read("const b = require('bcryptjs'); b.hash('a', 10); " + write, 'a.cjs');
    assert.deepEqual(methods(result), [], write);
    assert.deepEqual(warned(result), ['bcryptjs'], write);
  }
  for (const source of ["const n = require('notp'); const h = n.hotp; h.gen = f; n.hotp.gen('k');",
    "import n from 'notp'; const { hotp } = n; hotp.gen = f; n.hotp.gen('k');"]) {
    assert.deepEqual(methods(read(source)), [], source);
  }
  for (const alias of ["const t = (require('notp').totp);", "const t = ((require('notp')).totp);", "let t; t = require('notp').totp;",
    "let t; t = (require('notp').totp);", "const { gen, ...t } = (require('notp').totp);", "const { totp: t } = (require('notp'));"]) {
    const result = read(alias + " t.gen = f; require('notp').totp.gen('k');", 'a.cjs');
    assert.deepEqual(methods(result), [], alias);
    assert.deepEqual(warned(result), ['notp'], alias);
  }
  for (const value of ['ok ? n.totp : other', 'other || n.totp', 'n.totp ?? other', 'other && n.totp', '(0, n.totp)', 'u = n.totp',
    '(n.totp satisfies object)', '<any>n.totp', "n['totp']", 'n?.totp']) {
    for (const bind of ['const t = ' + value, 'let t; t = ' + value]) {
      const source = "const n = require('notp'); let u; " + bind + "; t.gen = f; n.totp.gen('k');";
      assert.deepEqual(methods(read(source, 'a.cts')), [], source);
    }
  }
  assert.deepEqual(methods(read("const n = require('notp'); n.totp.gen('k'); Object.assign(n[key], patch);", 'a.cjs')), []);
  assert.deepEqual(methods(read("const n = require('notp'); const t = n.totp ? {} : other; t.gen = f; n.totp.gen('k');", 'a.cjs')), ['totp.gen']);
  for (const alias of ["const t = (await import('notp')).totp;", "const t = ((await import('notp')).totp as any);"]) {
    assert.deepEqual(methods(read(alias + " t.gen = f; (await import('notp')).totp.gen('k');", 'a.mts')), [], alias);
  }
  assert.deepEqual(methods(read("const b = require('bcryptjs'); const x = b.hash('a', 10); x.y = 1;", 'a.cjs')), ['hash']);
});
