const md5 = Object.freeze({ purpose: 'hash', algorithm: 'MD5' });
const mac = Object.freeze({ purpose: 'mac', algorithm: 'HMAC', conditional: true });
const reply = Object.freeze([md5, mac]);
const packet = Object.freeze([Object.freeze({ ...md5, conditional: true }), mac]);

export const radius = Object.freeze({
  name: 'radius',
  ranges: [['1.0.0', '1.1.4']],
  operations: Object.freeze({ encode_response: reply, verify_response: reply, encode: packet, decode: packet }),
  auxiliaries: Object.freeze(['decode_without_secret', 'add_dictionary', 'load_dictionaries', 'load_dictionary',
    'unload_dictionaries', 'attr_name_to_id', 'attr_id_to_name', 'vendor_name_to_id']),
  values: Object.freeze(['InvalidSecretError'])
});
