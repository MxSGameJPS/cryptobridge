import type { Report } from './types.js';
export interface BomProperty { name: string; value: string }
export interface CryptoAsset {
  type: 'cryptographic-asset';
  'bom-ref': string;
  name: string;
  cryptoProperties: { assetType: 'algorithm'; algorithmProperties?: { primitive: 'hash' | 'signature' | 'key-agree' | 'kem' | 'mac' | 'ae' | 'block-cipher' } };
  properties: BomProperty[];
}
export interface Cbom {
  bomFormat: 'CycloneDX'; specVersion: '1.6'; version: 1;
  components: CryptoAsset[]; properties: BomProperty[];
}
export function toCbom(report: Pick<Report, 'schemaVersion' | 'operations'> & Partial<Report>): Cbom;
