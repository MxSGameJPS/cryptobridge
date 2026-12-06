import {getCurves,getHashes,getCiphers} from 'node:crypto';
export function capabilities(){return {runtime:process.version,openssl:process.versions.openssl,curves:getCurves().sort(),hashes:getHashes().sort(),ciphers:getCiphers().sort(),note:'Runtime enumeration only; does not establish security or post-quantum support.'};}
