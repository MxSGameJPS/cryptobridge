import { crypto } from './lib';
export const h = (d: string) => crypto.createHash('sha' + '1').update(d).digest('hex');
