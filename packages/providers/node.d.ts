import type { NativeBridge, NativeSignatureSuite, NativeKemSuite } from '../bridge/index.js';

export const nodeProvider: Readonly<Omit<NativeBridge, 'provider'> & {
  id: 'node-crypto';
  suites: readonly ({ readonly id: NativeSignatureSuite; readonly purpose: 'signature' } |
    { readonly id: NativeKemSuite; readonly purpose: 'kem' })[];
}>;
