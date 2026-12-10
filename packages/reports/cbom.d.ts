import type { Report } from './types.js';
export interface BomProperty { name: string; value: string }
export interface CbomOptions { includeLocations?: boolean; includeCandidateComponents?: boolean; timestamp?: string; serialNumber?: string }
export interface CryptoAsset {
  type: 'cryptographic-asset';
  'bom-ref': string;
  name: string;
  cryptoProperties: { assetType: 'algorithm'; algorithmProperties?: { primitive?: 'hash' | 'signature' | 'key-agree' | 'kem' | 'mac' | 'ae' | 'block-cipher' | 'stream-cipher' | 'kdf' | 'pke'; parameterSetIdentifier?: string; curve?: string; mode?: 'cbc' | 'ecb' | 'ccm' | 'gcm' | 'cfb' | 'ofb' | 'ctr' } };
  properties: BomProperty[];
  evidence?: { occurrences: { location: string; line?: number }[] };
}
export interface Cbom {
  bomFormat: 'CycloneDX'; specVersion: '1.6'; version: 1;
  serialNumber?: string;
  metadata: { timestamp?: string; tools: { components: { type: 'application'; name: string; version: string }[] } };
  components: CryptoAsset[]; properties: BomProperty[];
}
export function toCbom(report: Pick<Report, 'schemaVersion' | 'operations'> & Partial<Report>, options?: CbomOptions): Cbom;
