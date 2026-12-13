export const h = d => global['crypto'].subtle.digest(process.env.HASH_ALGORITHM, d);
