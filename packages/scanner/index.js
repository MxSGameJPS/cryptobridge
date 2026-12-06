import {readdir,readFile} from 'node:fs/promises';
import {join,relative} from 'node:path';
const rules=[['P-256',/\b(?:P-256|prime256v1|secp256r1|ES256)\b/g],['RSA',/\b(?:RSA|RS256|PS256)\b/gi],['Ed25519',/\bEd25519\b/gi],['ML-KEM',/\bML-KEM(?:-\d+)?\b/gi],['ML-DSA',/\bML-DSA(?:-\d+)?\b/gi]];
export async function scan(root){
 const findings=[],skipped=[];
 async function walk(dir){
 for(const e of await readdir(dir,{withFileTypes:true})){
 const p=join(dir,e.name);
 if(e.isSymbolicLink())continue;
 if(e.isDirectory()){if(!['node_modules','.git','.next','dist','coverage'].includes(e.name))await walk(p);continue;}
 if(!e.isFile()||! /\.(?:js|jsx|mjs|cjs|ts|tsx)$/.test(e.name))continue;
 try{const s=await readFile(p,'utf8'); for(const [i,line] of s.split(/\r?\n/).entries())for(const [algorithm,re] of rules){re.lastIndex=0;if(re.test(line))findings.push({file:relative(root,p),line:i+1,algorithm,confidence:'lexical'});}}catch{skipped.push(relative(root,p));}
 }}
 await walk(root);return {findings,skipped};
}
