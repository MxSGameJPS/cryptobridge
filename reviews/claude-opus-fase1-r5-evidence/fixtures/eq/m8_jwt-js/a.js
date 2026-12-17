"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.s = void 0;
const jwt = require("jsonwebtoken");
const s = (p, k) => jwt.sign(p, k, { algorithm: process.env.A });
exports.s = s;
