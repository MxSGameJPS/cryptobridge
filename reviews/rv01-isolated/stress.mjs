import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { createHash } from 'node:crypto';
import { mkdir, writeFile, appendFile, readFile } from 'node:fs/promises';
import { join, resolve } from 'node:path';
import { platform, release, arch, cpus } from 'node:os';
import { pathToFileURL } from 'node:url';
import { performance } from 'node:perf_hooks';

const [rootArg, outputArg, countArg = '20'] = process.argv.slice(2);
assert.ok(rootArg && outputArg);
const root = resolve(rootArg), output = resolve(outputArg), repetitions = Number(countArg);
assert.ok(Number.isSafeInteger(repetitions) && repetitions >= 1 && repetitions <= 20);
const cli = join(root, 'packages/cli/index.js');
const api = pathToFileURL(join(root, 'packages/inventory/index.js')).href;
const hash = value => createHash('sha256').update(value).digest('hex');
const deadline = Array.from({length: 12}, (_, index) => 60 + index * 20);
const apiDeadline = [1,20,60,100,140,150,180,200,220,240,280,400];
const env = {...process.env};
delete env.NODE_OPTIONS;
delete env.NODE_PATH;
const watchdogMs = 45000;
await mkdir(output, {recursive: false});
const fixture = join(output, 'fixtures');
await mkdir(fixture);
for (const [name, algorithm] of [['clean','sha256'], ['blocked','md5']]) {
  const directory = join(fixture,name);
  await mkdir(directory);
  await writeFile(join(directory,'package.json'),'{}');
  await writeFile(join(directory,'app.js'), "import { createHash } from 'node:crypto'; createHash('" + algorithm + "');\n");
}
await mkdir(join(fixture,'api'));
await writeFile(join(fixture,'api','package.json'), JSON.stringify({dependencies:{jose:'1'}}));
const policy = join(fixture,'policy.json');
await writeFile(policy,JSON.stringify({version:'fixture',statuses:{MD5:'blocked'}}));
const manifest = JSON.parse(await readFile(join(root,'package.json'),'utf8'));
assert.equal(manifest.version,'0.1.1');
const metadata = {node:process.version,platform:platform(),release:release(),arch:arch(),cpu:cpus()[0]?.model,repetitions,concurrency:1,deadline,apiDeadline,watchdogMs,packageVersion:manifest.version,cliSha256:hash(await readFile(cli)),start:new Date().toISOString()};
await writeFile(join(output,'environment.json'),JSON.stringify(metadata,null,2));

function execute(args) {
  return new Promise(done => {
    const start = performance.now();
    let timedOut = false, stdout = '', stderr = '', spawnError = null;
    const child = spawn(process.execPath,args,{env,windowsHide:true,stdio:['ignore','pipe','pipe']});
    child.stdout.setEncoding('utf8').on('data',value => stdout += value);
    child.stderr.setEncoding('utf8').on('data',value => stderr += value);
    child.on('error',error => spawnError = String(error));
    const timer = setTimeout(() => {timedOut = true; child.kill('SIGKILL');},watchdogMs);
    child.on('close',(code,signal) => {
      clearTimeout(timer);
      done({code,signal,timedOut,spawnError,stdout,stderr,elapsedMs:Math.round(performance.now()-start)});
    });
  });
}
const summary = {};
async function run(task) {
  const args = task.kind === 'api'
    ? ['--input-type=module','-e','import { inventory } from '+JSON.stringify(api)+'; const result=await inventory(process.argv[1],{maxDurationMs:Number(process.argv[2])}); console.log(JSON.stringify(result));',join(fixture,'api'),String(task.ms)]
    : [cli,'check',join(fixture,task.fixture),'--policy',policy,'--'+task.mode,'--max-duration-ms',String(task.ms)];
  const result = await execute(args);
  let parsed = null;
  try { parsed = JSON.parse(result.stdout); } catch {}
  const incomplete = parsed?.check?.incomplete ?? parsed?.incomplete ?? false;
  const outcome = parsed?.check?.outcome ?? null;
  const blocked = parsed?.blockedOperations?.length ?? null;
  let valid = false;
  if (!result.timedOut && !result.spawnError && !result.signal && parsed) {
    if (task.kind === 'api') {
      valid = result.code === 0 && Array.isArray(parsed.dependencies) &&
        (parsed.incomplete === true
          ? parsed.warnings?.includes('Inventory processing time limit reached') && parsed.dependencies.length === 0
          : parsed.dependencies.some(item => item.name === 'jose') && parsed.warnings?.length === 0) &&
        (!task.control || parsed.incomplete !== true);
    } else if (typeof parsed.check?.incomplete === 'boolean' && Array.isArray(parsed.blockedOperations) && parsed.check.mode === task.mode) {
      valid = blocked > 0
        ? task.fixture === 'blocked' && result.code === 1 && outcome === 'blocked'
        : (result.code === 2 && incomplete === true && outcome === 'inconclusive') ||
          (task.fixture === 'clean' && result.code === 0 && incomplete === false && outcome === 'no-violation-detected');
      if (parsed.inventory?.incomplete === true && !incomplete) valid = false;
      if (task.control) valid = valid && !incomplete && (task.fixture === 'blocked' ? blocked > 0 && result.code === 1 : result.code === 0);
    }
  }
  const {stdout,...rest} = result;
  const entry = {...task,...rest,jsonValid:parsed !== null,incomplete,blockedOperations:blocked,outcome,valid:!!valid,stdoutSha256:hash(stdout),...(valid?{}:{stdout})};
  await appendFile(join(output,'results.ndjson'),JSON.stringify(entry)+'\n');
  const key = task.kind === 'api' ? (task.control?'api-control':'api') : task.mode+(task.control?'-control':'');
  const stats = summary[key] ??= {total:0,valid:0,invalid:0,timeout:0,signals:0,exits:{},outcomes:{},maxElapsedMs:0};
  stats.total++;
  stats[valid?'valid':'invalid']++;
  stats.timeout += Number(result.timedOut);
  stats.signals += Number(!!result.signal);
  stats.exits[String(result.code)] = (stats.exits[String(result.code)]??0)+1;
  const label = String(outcome??(incomplete?'incomplete':'complete'));
  stats.outcomes[label] = (stats.outcomes[label]??0)+1;
  stats.maxElapsedMs = Math.max(stats.maxElapsedMs,result.elapsedMs);
}
for (const mode of ['strict','investigative']) {
  for (const name of ['clean','blocked']) await run({kind:'cli',mode,fixture:name,ms:30000,control:true,repeat:0});
  for (let repeat=1;repeat<=repetitions;repeat++) {
    for (const ms of deadline) for (const name of ['clean','blocked']) await run({kind:'cli',mode,fixture:name,ms,repeat});
    console.log(mode,repeat,JSON.stringify(summary[mode]));
    await writeFile(join(output,'summary.json'),JSON.stringify(summary,null,2));
  }
}
for (let repeat=1;repeat<=repetitions;repeat++) {
  for (const ms of apiDeadline) await run({kind:'api',ms,repeat});
  console.log('api',repeat,JSON.stringify(summary.api));
  await writeFile(join(output,'summary.json'),JSON.stringify(summary,null,2));
}
await run({kind:'api',ms:30000,control:true,repeat:0});
await writeFile(join(output,'summary.json'),JSON.stringify(summary,null,2));
const totals = Object.values(summary).reduce((a,s)=>({total:a.total+s.total,invalid:a.invalid+s.invalid}),{total:0,invalid:0});
assert.equal(totals.total,60*repetitions+5,'Campaign is incomplete');
assert.equal(summary.strict.total,24*repetitions);
assert.equal(summary.investigative.total,24*repetitions);
assert.equal(summary.api.total,12*repetitions);
console.log(JSON.stringify({complete:true,...totals,summary}));
process.exitCode=totals.invalid?1:0;
