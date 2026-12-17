import path = require('path');
import http = require('node:http');
import express = require('express');
export const app = express();
export const j = path.join('a', 'b');
export const s = http.createServer(app);
