import { createBridge, nodeProvider, capabilities } from 'cryptobridge-runtime-research';
import { createBridge as focused } from 'cryptobridge-runtime-research/bridge';
import { createBridge as fullBridge } from 'cryptobridge-research/bridge';
import type { NativeSuite, Provider } from 'cryptobridge-runtime-research';
import type { Buffer } from 'node:buffer';

const message = new Uint8Array([1, 2, 3]);
const bridge = createBridge({ allowedSuites: ['ed25519', 'ml-kem-768'] });
const pair = bridge.generate('ed25519');
const signature: Buffer = bridge.sign('ed25519', pair.privateKey, message);
const verified: boolean = bridge.verify('ed25519', pair.publicKey, message, signature);
const kem = bridge.generate('ml-kem-768');
const { ciphertext } = bridge.encapsulate('ml-kem-768', kem.publicKey);
const shared: Buffer = bridge.decapsulate('ml-kem-768', kem.privateKey, ciphertext);
const runtime: string = capabilities().runtime;
const suite: NativeSuite = 'ml-dsa-65';
const pq = focused({ allowedSuites: [suite], provider: nodeProvider });
const pqPair = pq.generate(suite);
pq.sign(suite, pqPair.privateKey, message, message);
fullBridge({ allowedSuites: ['ed25519'] }).generate('ed25519');

declare const custom: Provider<'custom-sign', 'custom-kem', string, Uint8Array>;
const customBridge = createBridge({ allowedSuites: ['custom-sign'], provider: custom });
const customPair = customBridge.generate('custom-sign');
const customSignature: Uint8Array = customBridge.sign('custom-sign', customPair.privateKey, message);

// @ts-expect-error
bridge.generate('rsa');
// @ts-expect-error
bridge.generate('ml-dsa-65');
// @ts-expect-error
bridge.sign('ml-kem-768', kem.privateKey, message);
// @ts-expect-error
bridge.encapsulate('ed25519', pair.publicKey);
// @ts-expect-error
bridge.sign('ed25519', pair.privateKey, 'text');
// @ts-expect-error
bridge.sign('ed25519', pair.privateKey, message, message);
// @ts-expect-error
createBridge({ allowedSuites: [] });
// @ts-expect-error
pq.generate('ed25519');
// @ts-expect-error
customBridge.sign('custom-sign', 123, message);
// @ts-expect-error
fullBridge({ allowedSuites: ['unknown'] });
