import { generateKeyPair } from 'node:crypto';
const opts = { modulusLength: 1024 };
generateKeyPair('rsa', opts, () => {});
