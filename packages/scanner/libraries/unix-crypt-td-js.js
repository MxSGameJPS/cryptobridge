// EN: The package exports one function, the DES-based crypt(3).
// ES: El paquete exporta una función, el crypt(3) basado en DES.
// PT: O pacote exporta uma função, o crypt(3) baseado em DES.
export const unixCryptTd = Object.freeze({
  name: 'unix-crypt-td-js',
  ranges: [['1.1.4', '1.1.4']],
  operations: Object.freeze({ default: Object.freeze([Object.freeze({ purpose: 'password-hashing', algorithm: 'DES' })]) }),
  auxiliaries: Object.freeze([])
});
