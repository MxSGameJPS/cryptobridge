// EN: The package exports one function; its result is the MD5-crypt hash of the password.
// ES: El paquete exporta una función; su resultado es el hash MD5-crypt de la contraseña.
// PT: O pacote exporta uma função; o resultado é o hash MD5-crypt da senha.
export const apacheMd5 = Object.freeze({
  name: 'apache-md5',
  ranges: [['1.1.8', '1.1.8']],
  operations: Object.freeze({ default: Object.freeze([Object.freeze({ purpose: 'password-hashing', algorithm: 'MD5' })]) }),
  auxiliaries: Object.freeze([])
});
