import {readFile} from 'node:fs/promises';
import {join} from 'node:path';
const known = new Set(['jose','jsonwebtoken','node-forge','crypto-js','elliptic','@noble/curves','@noble/post-quantum','libsodium-wrappers','bcrypt','argon2']);
export async function inventory(root){
 const result={dependencies:[],warnings:[]};
 try{const manifest=JSON.parse(await readFile(join(root,'package.json'),'utf8'));
 for(const section of ['dependencies','devDependencies','optionalDependencies','peerDependencies']){
 for(const [name,range] of Object.entries(manifest[section]??{})){
 if(known.has(name))result.dependencies.push({name,range,section,status:'review-usage'});
 }}
 }catch(e){result.warnings.push(e.code==='ENOENT'?'No root package.json':'Root package.json could not be parsed or read');}
 return result;
}
