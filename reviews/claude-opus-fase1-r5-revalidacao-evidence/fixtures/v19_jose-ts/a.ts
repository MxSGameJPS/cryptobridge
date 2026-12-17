import jose = require('jose');
exports.s = k => new jose.SignJWT({}).setProtectedHeader({ alg: process.env.ALG }).sign(k);
