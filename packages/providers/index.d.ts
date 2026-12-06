export interface Capabilities {
  runtime: string;
  openssl: string;
  curves: string[];
  hashes: string[];
  ciphers: string[];
  note: string;
}

export function capabilities(): Capabilities;
