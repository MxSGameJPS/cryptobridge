import { bcryptOperations } from './bcrypt.js';

export const bcryptjs = Object.freeze({
  name: 'bcryptjs',
  ranges: [['2.0.0', '2.4.3'], ['3.0.0', '3.0.3']],
  operations: bcryptOperations,
  auxiliaries: Object.freeze(['getRounds', 'getSalt', 'encodeBase64', 'decodeBase64', 'truncates'])
});
