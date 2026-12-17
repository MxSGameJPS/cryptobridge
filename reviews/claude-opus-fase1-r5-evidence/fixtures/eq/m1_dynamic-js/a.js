"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.h = void 0;
const crypto = require("crypto");
const h = (d) => crypto.createHash(process.env.HASH_ALGORITHM).update(d).digest('hex');
exports.h = h;
