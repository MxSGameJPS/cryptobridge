import {resolve} from 'node:path';
import {scan} from '../scanner/index.js';
import {evaluate,policy} from '../policy/index.js';
import {inventory} from '../inventory/index.js';
import {plan} from '../migration/index.js';
import {capabilities} from '../providers/index.js';
const [command,root='.',...extra]=process.argv.slice(2);
try{
 if(extra.length)throw new Error('Unexpected arguments');
 if(command==='capabilities')console.log(JSON.stringify(capabilities(),null,2));
 else if(command==='scan'||command==='plan'){
 const target=resolve(root),result=await scan(target),dependencies=await inventory(target);
 console.log(JSON.stringify({policyVersion:policy.version,findings:evaluate(result.findings),skipped:result.skipped,inventory:dependencies,...(command==='plan'?{migration:plan(result.findings)}:{}),limitations:'Lexical inventory and declared root dependencies only; not a security verdict.'},null,2));
 if(result.skipped.length||dependencies.warnings.length)process.exitCode=2;
 }else throw new Error('Usage: node packages/cli/index.js scan|plan [directory] or capabilities');
}catch(e){console.error(e.message);process.exitCode=2;}
