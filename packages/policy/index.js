export const policy=Object.freeze({version:'0.1.0',statuses:Object.freeze({'P-256':'review','RSA':'review','Ed25519':'review','ML-KEM':'verify-context','ML-DSA':'verify-context'})});
export function evaluate(findings){return findings.map(f=>({...f,status:policy.statuses[f.algorithm]??'unknown'}));}
