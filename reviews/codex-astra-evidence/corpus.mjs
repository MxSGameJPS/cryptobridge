import { mkdtemp, writeFile, rm, mkdir } from 'node:fs/promises';
import { join, resolve } from 'node:path';
import { tmpdir } from 'node:os';
import { pathToFileURL } from 'node:url';
import { spawnSync } from 'node:child_process';
import { generateKeyPairSync } from 'node:crypto';

const root = resolve(process.argv[2]);
const { scan, compareReports, toCbom, migrationWorklist } = await import(pathToFileURL(join(root, 'index.js')));
const sandbox = await mkdtemp(join(tmpdir(), 'cb-corpus-'));
const hash = "import {createHash as H} from 'node:crypto';\n";
const web = "const data = new Uint8Array(8);\n";
const fixtureKey = generateKeyPairSync('ed25519').publicKey;
const pem = fixtureKey.export({type:'spki', format:'pem'});
const fixtures = [
  ['esm-alias','a.mjs',hash+"H('sha256');", ['SHA-256']],
  ['cjs','a.cjs',"const {createHash:h}=require('crypto'); h('sha384');", ['SHA-384']],
  ['dinamico','a.mjs',"const c=await import('node:crypto'); c.createHash('sha512');", ['SHA-512']],
  ['constante-importada','a.mts',hash+"import {v} from './b.mjs'; H(v);", ['SHA-384'],
    {'b.mts':"export {algo as v} from './c.mjs';",'c.mts':"export const algo='sha384';"}],
  ['web-objeto','a.ts',web+"const opt={name:'SHA-256'}; crypto.subtle.digest(opt,data);", ['SHA-256']],
  ['fechamento','a.js',hash+"const name='sha384'; export const digest=()=>H(name);", ['SHA-384']],
  ['atribuicao','a.js',hash+"let alg='sha256'; alg='sha512'; H(alg);", ['SHA-512']],
  ['funcao-local','a.js',hash+"function digest(s){return H(s)} digest('sha384');", ['SHA-384']],
  ['classe','a.js',hash+"class Base { name(){return 'sha256'} } class Item extends Base { name(){return 'sha512'} run(){return H(this.name())} } new Item().run();", ['SHA-512']],
  ['condicional','a.js',hash+"export function hash(flag){return H(flag?'sha256':'sha384')}", [null]],
  ['parametro-externo','a.js',hash+"export const digest=(alg)=>H(alg);", [null]],
  ['escopo-negativo','a.js',"function f(crypto){return crypto.subtle.digest('SHA-512',[])} f({subtle:{digest(){return 1}}});", []],
  ['texto-negativo','a.js',"// SHA-256\nexport const label='Ed25519';", []],
  ['vue','a.vue',"<script>import {createHash} from 'crypto'; createHash('sha512');</script><template><p>painel</p></template>", ['SHA-512']],
  ['jsx-backend','a.tsx',hash+"export const value=H('sha256'); export const Panel=()=> <div/>;", ['SHA-256']],
  ['jwt','a.js',"import jwt from 'jsonwebtoken'; jwt.sign({a:1},key,{algorithm:'HS384'});", ['HMAC']],
  ['jws','a.js',"import {CompactSign} from 'jose'; new CompactSign(data).setProtectedHeader({alg:'ES256'}).sign(key);", ['P-256']],
  ['jwe','a.js',"import {CompactEncrypt} from 'jose'; new CompactEncrypt(data).setProtectedHeader({alg:'A256KW',enc:'A128CBC-HS256'}).encrypt(key);", ['AES-KW','AES-CBC','HMAC','SHA-256']],
  ['allowlist','a.js',"import {jwtVerify} from 'jose'; jwtVerify(token,key,{algorithms:['PS256','ES256']});", ['RSA','P-256']],
  ['jwk','a.js',"import {importJWK} from 'jose'; importJWK(publicJwk,'ES384');", ['P-384']],
  ['spki-pem','a.js',"import {createPublicKey} from 'node:crypto'; createPublicKey("+JSON.stringify(pem)+");", ['Ed25519']],
  ['der','a.js',"import {createPublicKey} from 'node:crypto'; export const read=(der)=>createPublicKey({key:der,format:'der',type:'spki'});", [null]],
  ['chave-gerada','a.js',"import {generateKeyPairSync,sign} from 'node:crypto'; const {privateKey}=generateKeyPairSync('ed25519'); sign(null,data,privateKey);", ['Ed25519','Ed25519']],
  ['arquivo-incompleto','a.ts',"export function f( {", []],
  ['web-wrap','a.ts',"export function wrap(k,w){return crypto.subtle.wrapKey('raw',k,w,'AES-KW')}", ['AES-KW']],
  ['web-unwrap','a.ts',"export function unwrap(d,k){return crypto.subtle.unwrapKey('raw',d,k,'AES-KW',{name:'AES-GCM'},false,['encrypt'])}", ['AES-KW']],
];
async function fixture(id, files) {
  const dir=join(sandbox,id);
  await mkdir(dir);
  for (const [name, source] of Object.entries(files)) await writeFile(join(dir,name),source);
  return dir;
}
function operation({algorithm, purpose, method, parameters, algorithmRole, possibleAlgorithms, valueSources, line}) {
  return {algorithm, purpose, method, parameters, algorithmRole, possibleAlgorithms, valueSources, line};
}
async function snapshot(id,source) {
  const dir=await fixture(id,{'index.mjs':source});
  const report={...await scan(dir),schemaVersion:'1.1',scannerVersion:'0.1.0',inventory:{warnings:[]}};
  return {report, components:toCbom(report).components, worklist:migrationWorklist(report).operations};
}
function cli(dir, args) {
  const child=spawnSync(process.execPath,[join(root,'packages/cli/index.js'),'check',dir,...args],{encoding:'utf8'});
  if (child.error) throw child.error;
  const report=child.stdout ? JSON.parse(child.stdout) : {};
  return {codigo:child.status, check:report.check, erro:child.stderr.trim()};
}
try {
  const cases=[];
  for (const [id,name,source,expected,others={}] of fixtures) {
    const dir=await fixture(id,{[name]:source,...others});
    const r=await scan(dir);
    const ops=r.operations.map(operation);
    const observed=ops.map(op=>op.algorithm);
    cases.push({id,expected,observed,iguais:JSON.stringify(expected.toSorted())===JSON.stringify(observed.toSorted()),
      operations:ops, lexical:r.findings.map(x=>({family:x.algorithm,context:x.context})), semanticSkipped:r.semanticSkipped});
  }
  const jose=alg=>"import {CompactSign} from 'jose'; new CompactSign(data).setProtectedHeader({alg:'"+alg+"'}).sign(key);";
  const before=await snapshot('rs',jose('RS256')), after=await snapshot('ps',jose('PS512'));
  const provider=await scan(join(root,'packages/providers'));
  const policy=join(root,'policies/example.json');
  const good=await fixture('normal',{'a.js':hash+"H('sha256');",'b.js':"export const n=3;"});
  const textOnly=await fixture('aviso',{'a.js':"// SHA-256"});
  const invalid=join(sandbox,'invalid.json');
  await writeFile(invalid,'{}');
  const blocked=await fixture('politica-de-teste',{'a.js':hash+"H('sha256');"});
  const synthetic=join(sandbox,'policy.json');
  await writeFile(synthetic,JSON.stringify({version:'sintetica',statuses:{'SHA-256':'blocked'}}));
  const gate={
    normal:cli(good,['--policy',policy]), lexicalEstrito:cli(textOnly,['--policy',policy]),
    lexicalInvestigativo:cli(textOnly,['--investigative','--policy',policy]),
    politicaSintetica:cli(blocked,['--policy',synthetic]), orcamento:cli(good,['--policy',policy,'--max-entries','1','--max-enumerated-entries','1']),
    politicaInvalida:cli(good,['--policy',invalid])
  };
  console.log(JSON.stringify({cases, transicaoJOSE:{
    operacoes:[before,after].map(x=>x.report.operations.map(operation)),diff:compareReports(before.report,after.report),
    cbomIgual:JSON.stringify(before.components)===JSON.stringify(after.components),
    worklistIgual:JSON.stringify(before.worklist)===JSON.stringify(after.worklist)},
    provedor:{coverage:provider.coverage,operations:provider.operations.map(operation)},gate},null,2));
} finally {
  await rm(sandbox,{recursive:true,force:true});
}

