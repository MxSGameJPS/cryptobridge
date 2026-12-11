import { generateKeyPairSync } from 'node:crypto';
generateKeyPairSync('rsa', { modulusLength: 1024 });
