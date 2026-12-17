"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.h = void 0;
const crypto = require("crypto");
var hash = crypto.createHash;
const h = (d) => hash(process.env.H).update(d).digest('hex');
exports.h = h;
