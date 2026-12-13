"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.h = void 0;
const crypto = require("crypto");
const bits = '1';
const h = (d) => crypto.createHash('sha' + bits).update(d).digest('hex');
exports.h = h;
