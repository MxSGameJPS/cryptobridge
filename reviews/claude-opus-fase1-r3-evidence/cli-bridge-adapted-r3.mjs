// Adversarial CLI/policy-gate and Bridge probes for reviews/claude-opus.md.
// Does not modify the implementation. Run: node reviews/claude-opus-evidence/cli-bridge-probes.mjs
import { mkdtemp, mkdir, writeFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, dirname, resolve } from 'node:path';
import { spawnSync } from 'node:child_process';
import * as crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { createBridge } from '../r3/index.js';

const repo = resolve(dirname(fileURLToPath(import.meta.url)), '..', 'r3');
const cli = join(repo, 'packages', 'cli', 'index.js');
const examplePolicy = join(repo, 'policies', 'example.json');
const out = [];
const log = (id, title, observed, expectation) => out.push({ id, title, observed, expectation });

// ---------------- CLI `check` gate ----------------
// Every fixture except G-00 gets a minimal root package.json so inventory warnings do not mask the gate.
const gate = [
  { id: 'G-00', title: 'static createHash("md5"), NO root package.json', noManifest: true, files: { 'a.mjs': "import { createHash } from 'node:crypto';\ncreateHash('md5');" }, want: 'exit 1' },
  { id: 'G-01', title: 'static createHash("md5"), MD5 blocked', files: { 'a.mjs': "import { createHash } from 'node:crypto';\ncreateHash('md5');" }, want: 'exit 1' },
  { id: 'G-02', title: 'same + one unparsable .js file', files: { 'a.mjs': "import { createHash } from 'node:crypto';\ncreateHash('md5');", 'broken.js': 'const = ;' }, want: 'exit 1 (blocked evidence must dominate)' },
  { id: 'G-03', title: 'inline require("crypto").createHash("md5")', files: { 'a.js': "require('crypto').createHash('md5');" }, want: 'exit 1' },
  { id: 'G-04', title: 'crypto-js MD5 (lexical only)', files: { 'a.mjs': "import CryptoJS from 'crypto-js';\nCryptoJS.MD5(x);" }, want: 'exit 1 or 2' },
  { id: 'G-05', title: 'algorithm from env (unknown)', files: { 'a.mjs': "import { createHash } from 'node:crypto';\ncreateHash(process.env.H);" }, want: 'non-zero (unknown should not pass a blocking gate)' },
  { id: 'G-06', title: 'possible md5|sha256 via if/else', files: { 'a.mjs': "import { createHash } from 'node:crypto';\nlet a;\nif (x) { a = 'md5'; } else { a = 'sha256'; }\ncreateHash(a);" }, want: 'exit 2' },
  { id: 'G-07', title: 'md5 in src/dist/', files: { 'src/dist/a.mjs': "import { createHash } from 'node:crypto';\ncreateHash('md5');" }, want: 'non-zero' },
  { id: 'G-08', title: 'md5 in .mts file', files: { 'a.mts': "import { createHash } from 'node:crypto';\ncreateHash('md5');" }, want: 'non-zero' },
  { id: 'G-09', title: 'pbkdf2Sync(..., "md5")', files: { 'a.mjs': "import { pbkdf2Sync } from 'node:crypto';\npbkdf2Sync(p, s, 1, 16, 'md5');" }, want: 'exit 1' }
];
const root = await mkdtemp(join(tmpdir(), 'cb-gate-'));
try {
  for (const g of gate) {
    const dir = join(root, g.id);
    const files = g.noManifest ? g.files : { 'package.json': '{"name":"fixture","version":"0.0.0"}', ...g.files };
    for (const [name, content] of Object.entries(files)) {
      await mkdir(dirname(join(dir, name)), { recursive: true });
      await writeFile(join(dir, name), content);
    }
    const r = spawnSync(process.execPath, [cli, 'check', dir, '--policy', examplePolicy], { encoding: 'utf8' });
    let blocked = '?', possible = '?';
    try { const j = JSON.parse(r.stdout); blocked = j.blockedOperations.length; possible = j.possibleBlockedOperations.length; } catch {}
    log(g.id, g.title, `exit ${r.status}; blocked=${blocked}; possibleBlocked=${possible}`, g.want);
  }
  const usage = spawnSync(process.execPath, [cli, 'check', root], { encoding: 'utf8' });
  log('G-10', 'usage error (missing --policy)', `exit ${usage.status}; stderr="${usage.stderr.trim()}"`, 'distinct from coverage-incomplete exit code');
  const missing = spawnSync(process.execPath, [cli, 'scan', join(root, 'does-not-exist')], { encoding: 'utf8' });
  log('G-11', 'scan of missing directory', `exit ${missing.status}; stderr="${missing.stderr.trim().slice(0, 80)}"`, 'distinct error code');
  const bad = join(root, 'des.json');
  await writeFile(bad, JSON.stringify({ version: 'x', statuses: { DES: 'blocked' } }));
  const p1 = spawnSync(process.execPath, [cli, 'check', join(root, 'G-01'), '--policy', bad], { encoding: 'utf8' });
  log('G-12', 'custom policy blocking DES', `exit ${p1.status}; stderr="${p1.stderr.trim()}"`, 'expressible');
  const weak = join(root, 'weak.json');
  await writeFile(weak, JSON.stringify({ version: 'x', statuses: { MD5: 'verify-context' } }));
  const p2 = spawnSync(process.execPath, [cli, 'check', join(root, 'G-01'), '--policy', weak], { encoding: 'utf8' });
  log('G-13', 'custom policy downgrading MD5 to verify-context', `exit ${p2.status}`, 'trusted config; accepted (documented)');
} finally {
  await rm(root, { recursive: true, force: true });
}

// ---------------- Bridge ----------------
const bridge = createBridge({ allowedSuites: ['ecdsa-p256-sha256', 'ed25519', 'ml-kem-768', 'ml-dsa-65'] });
const msg = Buffer.from('probe');

// B-01 ECDSA signature malleability (high-S): replace s by n - s and re-encode as DER.
{
  const n = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n;
  const { privateKey, publicKey } = bridge.generate('ecdsa-p256-sha256');
  const der = bridge.sign('ecdsa-p256-sha256', privateKey, msg);
  const p1363 = crypto.sign('sha256', msg, { key: privateKey, dsaEncoding: 'ieee-p1363' });
  const r = p1363.subarray(0, 32), s = BigInt('0x' + p1363.subarray(32).toString('hex'));
  const s2 = Buffer.from((n - s).toString(16).padStart(64, '0'), 'hex');
  const mall = Buffer.concat([r, s2]);
  const toDer = buf => { const int = b => { let i = 0; while (i < b.length - 1 && b[i] === 0) i++; b = b.subarray(i); if (b[0] & 0x80) b = Buffer.concat([Buffer.from([0]), b]); return Buffer.concat([Buffer.from([2, b.length]), b]); }; const body = Buffer.concat([int(buf.subarray(0, 32)), int(buf.subarray(32))]); return Buffer.concat([Buffer.from([0x30, body.length]), body]); };
  const original = bridge.verify('ecdsa-p256-sha256', publicKey, msg, der);
  const malleated = bridge.verify('ecdsa-p256-sha256', publicKey, msg, toDer(mall));
  log('B-01', 'ECDSA P-256: (r, n-s) accepted by verify', `original=${original}; malleated=${malleated}; distinctBytes=${!toDer(mall).equals(der)}`, 'documented if accepted (signature malleability)');
  let p1363ok;
  try { p1363ok = bridge.verify('ecdsa-p256-sha256', publicKey, msg, p1363); } catch (e) { p1363ok = 'throws:' + e.message; }
  log('B-02', 'ECDSA IEEE-P1363 (JOSE/WebCrypto) encoding accepted?', String(p1363ok), 'documented encoding contract');
}
// B-03 Ed25519 malformed signatures
{
  const { privateKey, publicKey } = bridge.generate('ed25519');
  const sig = bridge.sign('ed25519', privateKey, msg);
  const res = {};
  for (const [name, s] of [['truncated', sig.subarray(0, 63)], ['empty', Buffer.alloc(0)], ['flipped', Buffer.from(sig.map((b, i) => i === 0 ? b ^ 1 : b))]]) {
    try { res[name] = bridge.verify('ed25519', publicKey, msg, s); } catch (e) { res[name] = 'throws'; }
  }
  // S + L (non-canonical scalar) must be rejected per RFC 8032 5.1.7
  const L = (1n << 252n) + 27742317777372353535851937790883648493n;
  const sLE = BigInt('0x' + Buffer.from(sig.subarray(32)).reverse().toString('hex'));
  const sPlusL = Buffer.from((sLE + L).toString(16).padStart(64, '0'), 'hex').reverse();
  try { res.nonCanonicalS = bridge.verify('ed25519', publicKey, msg, Buffer.concat([sig.subarray(0, 32), sPlusL])); } catch { res.nonCanonicalS = 'throws'; }
  log('B-03', 'Ed25519 malformed / non-canonical signatures', JSON.stringify(res), 'all false; no throw');
}
// B-04 ML-KEM implicit rejection and wrong length
{
  const { privateKey, publicKey } = bridge.generate('ml-kem-768');
  const { sharedKey, ciphertext } = bridge.encapsulate('ml-kem-768', publicKey);
  const tampered = Buffer.from(ciphertext); tampered[0] ^= 1;
  let t, w;
  try { const k = bridge.decapsulate('ml-kem-768', privateKey, tampered); t = `no-throw; equal=${k.equals(sharedKey)}; len=${k.length}`; } catch (e) { t = 'throws'; }
  try { bridge.decapsulate('ml-kem-768', privateKey, ciphertext.subarray(1)); w = 'no-throw'; } catch (e) { w = 'throws:' + (e.code ?? e.message); }
  log('B-04', 'ML-KEM-768 tampered ciphertext (implicit rejection)', t, 'no throw, different key (FIPS 203); caller must not treat as authenticated');
  log('B-05', 'ML-KEM-768 wrong-length ciphertext', w, 'throws');
}
// B-06 Custom provider not validated
{
  const evil = { id: 'evil', suites: [{ id: 'ed25519', purpose: 'signature' }], verify: () => true, sign: () => Buffer.alloc(0), generate: () => ({}) };
  let b; try { b = createBridge({ allowedSuites: ['ed25519'], provider: evil }); } catch (e) { log('B-06', 'createBridge with incomplete always-true provider', 'rejected: ' + e.message, 'documented'); b = null; }
  if (b)
  log('B-06', 'createBridge accepts arbitrary provider object (verify always true)', `verify(null,null,null)=${b.verify('ed25519', null, null, null)}; provider=${b.provider}`, 'documented: custom providers must be trusted code');
}
// B-07 Exportability of generated private keys
{
  const { privateKey } = bridge.generate('ed25519');
  let exported;
  try { exported = privateKey.export({ format: 'der', type: 'pkcs8' }).length + ' bytes'; } catch (e) { exported = 'not exportable'; }
  log('B-07', 'private KeyObject export (no non-extractable mode)', exported, 'informational');
}
// B-08 suite of wrong purpose for operation
{
  const b = createBridge({ allowedSuites: ['ml-kem-768'] });
  let r; try { b.sign('ml-kem-768', null, msg); r = 'allowed'; } catch (e) { r = 'rejected: ' + e.message; }
  log('B-08', 'sign() with a KEM suite', r, 'rejected');
}
// B-09 ML-DSA context: length 0, 255, 256
{
  const { privateKey, publicKey } = bridge.generate('ml-dsa-65');
  const r = {};
  for (const n of [0, 255, 256]) {
    try { const s = bridge.sign('ml-dsa-65', privateKey, msg, Buffer.alloc(n, 1)); r[n] = bridge.verify('ml-dsa-65', publicKey, msg, s, Buffer.alloc(n, 1)) && (n === 0 || !bridge.verify('ml-dsa-65', publicKey, msg, s)); } catch (e) { r[n] = 'throws:' + e.constructor.name; }
  }
  log('B-09', 'ML-DSA-65 context lengths 0/255/256 (sig bound to ctx)', JSON.stringify(r), '0,255 true; 256 RangeError');
}

console.log('| ID | Probe | Observed | Expected / note |');
console.log('|---|---|---|---|');
for (const r of out) console.log(`| ${r.id} | ${r.title} | ${r.observed.replace(/\|/g, '\\|')} | ${r.expectation} |`);
