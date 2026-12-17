import { publicEncrypt } from 'node:crypto';
publicEncrypt(process.env.K, Buffer.from('x'));
