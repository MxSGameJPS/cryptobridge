namespace crypto { export const createHash = (x: string) => x; }
import mk = crypto.createHash;
export const r = mk('a');
