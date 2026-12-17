export const h = d => (globalThis as any).crypto.subtle.digest(process.env.H, d);
