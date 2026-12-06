import {resolve} from 'node:path';
import {scan} from '../scanner/index.js';
import {evaluate,policy} from '../policy/index.js';
const [command,root='.',...extra]=process.argv.slice(2);
if(command!=='scan'||extra.length){console.error('Usage: node packages/cli/index.js scan [directory]');process.exitCode=2;}else{try{const result=await scan(resolve(root));console.log(JSON.stringify({policyVersion:policy.version,findings:evaluate(result.findings),skipped:result.skipped,limitations:'Lexical inventory only; not a security verdict.'},null,2));if(result.skipped.length)process.exitCode=2;}catch(e){console.error(e.message);process.exitCode=2;}}
