"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.k = void 0;
const crypto = require("crypto");
const k = () => crypto.generateKeyPairSync('rsa', { modulusLength: 1024 });
exports.k = k;
