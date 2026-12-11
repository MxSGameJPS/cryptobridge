const crypto = 'not the module';
function f(crypto) { return crypto.createHash; }
export default f({ createHash: () => 1 });
