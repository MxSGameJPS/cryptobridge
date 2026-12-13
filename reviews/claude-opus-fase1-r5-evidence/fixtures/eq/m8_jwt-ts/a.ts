import jwt = require('jsonwebtoken');
export const s = (p: object, k: string) => jwt.sign(p, k, { algorithm: process.env.A as any });
