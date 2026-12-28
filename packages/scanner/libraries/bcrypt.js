const operation = purpose => Object.freeze([Object.freeze({ purpose, algorithm: 'bcrypt' })]);

export const bcryptOperations = Object.freeze({
  hash: operation('password-hashing'),
  hashSync: operation('password-hashing'),
  compare: operation('password-verification'),
  compareSync: operation('password-verification'),
  genSalt: operation('salt-generation'),
  genSaltSync: operation('salt-generation')
});

export const bcrypt = Object.freeze({
  name: 'bcrypt',
  ranges: [['5.0.0', '5.1.1'], ['6.0.0', '6.0.0']],
  operations: bcryptOperations,
  auxiliaries: Object.freeze(['getRounds'])
});
