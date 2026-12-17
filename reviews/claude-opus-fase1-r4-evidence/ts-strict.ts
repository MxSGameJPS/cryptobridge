import { createBridge, scan, evaluate, assessMigrationDecision } from '../r4/index.js';
const b = createBridge({ allowedSuites: ['ed25519'] });
const k = b.generate('ed25519');
const sig: Uint8Array = b.sign('ed25519', k.privateKey, new Uint8Array([1]));
const ok: boolean = b.verify('ed25519', k.publicKey, new Uint8Array([1]), sig);
// @ts-expect-error suite not allowlisted type-level check (may or may not error)
b.sign('unknown-suite', k.privateKey, new Uint8Array([1]));
async function f() { const r = await scan('.'); return evaluate(r.operations); }
type A = ReturnType<typeof assessMigrationDecision>;
const v: A['artifactsVerified'] = false;
export { ok, f, v };
