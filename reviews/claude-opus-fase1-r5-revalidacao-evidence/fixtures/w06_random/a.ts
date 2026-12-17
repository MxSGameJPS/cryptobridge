import crypto = require('crypto');
export const id = () => crypto.randomUUID();
