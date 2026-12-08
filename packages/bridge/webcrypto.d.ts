export type WebCryptoSuite = 'ed25519' | 'ecdsa-p256-sha256';

export interface WebCryptoBridge<Allowed extends WebCryptoSuite = WebCryptoSuite> {
  readonly provider: 'web-crypto';
  generate(id: Allowed): Promise<CryptoKeyPair>;
  importPublicKey(id: Allowed, spki: Uint8Array): Promise<CryptoKey>;
  exportPublicKey(id: Allowed, publicKey: CryptoKey): Promise<Uint8Array>;
  sign(id: Allowed, privateKey: CryptoKey, message: Uint8Array): Promise<Uint8Array>;
  verify(id: Allowed, publicKey: CryptoKey, message: Uint8Array, signature: Uint8Array): Promise<boolean>;
}

export function createWebCryptoBridge<const Allowed extends WebCryptoSuite>(options: {
  allowedSuites: readonly [Allowed, ...Allowed[]];
}): Readonly<WebCryptoBridge<Allowed>>;

export type WebCryptoOperationStatus = 'available' | 'unavailable' | 'unknown';

export interface WebCryptoCapabilities {
  provider: 'web-crypto';
  webCrypto: boolean;
  secureContext: boolean | null;
  probed: boolean;
  suites: {
    id: WebCryptoSuite;
    purpose: 'signature';
    operations: Record<'generate' | 'sign' | 'verify', WebCryptoOperationStatus>;
  }[];
}

export function webCryptoCapabilities(options?: { probeSuites?: boolean }): Promise<WebCryptoCapabilities>;
