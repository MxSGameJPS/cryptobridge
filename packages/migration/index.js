const guidance={
 'P-256': 'Determine whether usage is signing or key agreement. Evaluate ML-DSA for signatures or ML-KEM for key establishment only within a supported protocol.',
 RSA:'Identify signing, encryption or key transport usage; evaluate protocol-specific alternatives.',
 Ed25519:'Review signature interoperability and post-quantum requirements.',
 'ML-KEM':'Verify parameter set, protocol integration and implementation provenance.',
 'ML-DSA':'Verify parameter set, signature format and implementation provenance.'
};
export function plan(findings){
 return [...new Set(findings.map(f=>f.algorithm))].sort().map(algorithm=>({algorithm,action:guidance[algorithm]??'Manual investigation required.',approvalRequired:true,steps:['Confirm actual usage and data lifetime','Inventory keys, consumers and protocol constraints','Select standardized compatible implementation','Test interoperability and rollback in isolation','Obtain independent review before deployment']}));
}
