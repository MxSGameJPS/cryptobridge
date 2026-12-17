import type { KeyObject } from 'node:crypto';
import type { Buffer } from 'node:buffer';

export type NativeSignatureSuite = 'ed25519' | 'ecdsa-p256-sha256' | 'ml-dsa-65';
export type NativeKemSuite = 'ml-kem-768';
export type NativeSuite = NativeSignatureSuite | NativeKemSuite;

export interface KeyPair<Key> {
  privateKey: Key;
  publicKey: Key;
}

export interface Encapsulation<Bytes extends Uint8Array> {
  sharedKey: Bytes;
  ciphertext: Bytes;
}

export interface Provider<S extends string, K extends string, Key, Bytes extends Uint8Array> {
  readonly id: string;
  readonly suites: readonly ({ readonly id: S; readonly purpose: 'signature' } | { readonly id: K; readonly purpose: 'kem' })[];
  generate(id: S | K): KeyPair<Key>;
  sign(id: S, privateKey: Key, message: Uint8Array, context?: Uint8Array): Bytes;
  verify(id: S, publicKey: Key, message: Uint8Array, signature: Uint8Array, context?: Uint8Array): boolean;
  encapsulate(id: K, publicKey: Key): Encapsulation<Bytes>;
  decapsulate(id: K, privateKey: Key, ciphertext: Uint8Array): Bytes;
}

export type Bridge<S extends string, K extends string, Key, Bytes extends Uint8Array> =
  Readonly<Omit<Provider<S, K, Key, Bytes>, 'id' | 'suites'> & { provider: string }>;

export type EcdsaOptions =
  | { dsaEncoding: 'der'; lowS?: false }
  | { dsaEncoding: 'ieee-p1363'; lowS?: boolean };

type NativeSignatureArgument<S> = S extends 'ml-dsa-65' ? [context?: Uint8Array]
  : S extends 'ecdsa-p256-sha256' ? [options?: EcdsaOptions] : [unsupportedArgument?: undefined];

type SignArguments<S extends NativeSignatureSuite> = {
  [I in S]: [id: I, privateKey: KeyObject, message: Uint8Array, ...signatureArgument: NativeSignatureArgument<I>]
}[S];

type VerifyArguments<S extends NativeSignatureSuite> = {
  [I in S]: [id: I, publicKey: KeyObject, message: Uint8Array, signature: Uint8Array, ...signatureArgument: NativeSignatureArgument<I>]
}[S];

export interface NativeBridge<Allowed extends NativeSuite = NativeSuite> {
  readonly provider: string;
  generate(id: Allowed): KeyPair<KeyObject>;
  sign(...args: SignArguments<Extract<Allowed, NativeSignatureSuite>>): Buffer;
  verify(...args: VerifyArguments<Extract<Allowed, NativeSignatureSuite>>): boolean;
  encapsulate(id: Extract<Allowed, NativeKemSuite>, publicKey: KeyObject): Encapsulation<Buffer>;
  decapsulate(id: Extract<Allowed, NativeKemSuite>, privateKey: KeyObject, ciphertext: Uint8Array): Buffer;
}

export function createBridge<const Allowed extends NativeSuite>(options: {
  allowedSuites: readonly [Allowed, ...Allowed[]];
  provider?: undefined | typeof import('../providers/node.js').nodeProvider;
}): Readonly<NativeBridge<Allowed>>;

export function createBridge<S extends string, K extends string, Key, Bytes extends Uint8Array>(options: {
  allowedSuites: readonly [S | K, ...(S | K)[]];
  provider: Provider<S, K, Key, Bytes>;
}): Bridge<S, K, Key, Bytes>;
