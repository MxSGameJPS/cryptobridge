import { generateKeyPairSync } from 'node:crypto';
generateKeyPairSync('dsa', { modulusLength: 1024 });
