"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.c = void 0;
const crypto = require("crypto");
const mode = 'ecb';
const c = (k) => crypto.createCipheriv('aes-128-' + mode, k, null);
exports.c = c;
