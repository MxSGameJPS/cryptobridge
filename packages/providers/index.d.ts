import type { NativeSignatureSuite, NativeKemSuite } from '../bridge/index.js';

export type Availability = 'available' | 'unavailable' | 'unknown';
export type SuiteCapability = {
  id: NativeSignatureSuite; purpose: 'signature'; status: Availability;
  operations: { generate: Availability; sign: Availability; verify: Availability };
} | {
  id: NativeKemSuite; purpose: 'kem'; status: Availability;
  operations: { generate: Availability; encapsulate: Availability; decapsulate: Availability };
};
export interface Capabilities {
  runtime: string;
  openssl: string;
  curves: string[];
  hashes: string[];
  ciphers: string[];
  suites: SuiteCapability[];
  note: string;
}

export function capabilities(options?: { probeSuites?: boolean }): Capabilities;
