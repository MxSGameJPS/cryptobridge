import * as crypto from 'crypto';
import hash = crypto.createHash;
export const h = (d: string) => hash(process.env.H!).update(d).digest('hex');
