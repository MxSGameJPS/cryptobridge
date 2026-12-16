import assert from 'node:assert/strict';
import { createPublicKey, verify } from 'node:crypto';
import { createServer } from 'node:http';
import { readFile, writeFile } from 'node:fs/promises';
import { resolve, extname, sep } from 'node:path';
import { spawn, execFileSync } from 'node:child_process';
import { setTimeout as delay } from 'node:timers/promises';
const mode = process.argv[2];
assert.ok(['baseline','narrow'].includes(mode), 'Unknown reference mode');
const revision = process.env.CRYPTOBRIDGE_REVISION;
assert.match(revision ?? '', /^[a-f0-9]{40}$/);
const widths = mode === 'narrow' ? [360] : [1440,480];
const root = '/candidate/website/out';
const config = JSON.parse(await readFile('/candidate/website/vercel.public.json', 'utf8'));
const headers = source => Object.fromEntries(config.headers.find(r => r.source === source).headers.map(r => [r.key, r.value]));
const common = headers('/(.*)'), workerPolicy = headers('/playground/worker.mjs'), docsPolicy = headers('/docs/(.*)');
assert.match(workerPolicy['Content-Security-Policy'], /connect-src 'none'/);
assert.doesNotMatch(workerPolicy['Content-Security-Policy'], /unsafe-eval|unsafe-inline/);
assert.match(docsPolicy['Content-Security-Policy'], /connect-src 'self'/);
assert.doesNotMatch(docsPolicy['Content-Security-Policy'], /unsafe-eval|unsafe-inline/);
const requests = [];
const types = {'.html':'text/html; charset=utf-8','.js':'text/javascript','.mjs':'text/javascript','.css':'text/css','.json':'application/json','.svg':'image/svg+xml','.png':'image/png','.woff2':'font/woff2'};
const server = createServer(async (req,res) => {
  try {
    const path = decodeURIComponent(new URL(req.url,'http://localhost').pathname);
    requests.push({path, method:req.method});
    if (path === '/docs/__test__/policy.html') {
      res.writeHead(200,{...common,...docsPolicy,'Content-Type':types['.html']}).end('<!doctype html><html lang="en"><head><title>CSP reference</title></head><body><script src="policy.js"></script></body></html>');
      return;
    }
    if (path === '/docs/__test__/policy.js') {
      res.writeHead(200,{...common,...docsPolicy,'Content-Type':types['.js']}).end(`(async () => {
        const violations = [];
        document.addEventListener('securitypolicyviolation', event => violations.push(event.effectiveDirective));
        const inline = document.createElement('script');
        inline.textContent = 'window.__inlineRan = true';
        document.body.append(inline);
        let evalBlocked = false;
        try { new Function('return 1')(); } catch { evalBlocked = true; }
        const local = await fetch('/docs/build-record.json');
        const indexAllowed = local.ok && Array.isArray((await local.json()).pages);
        let externalBlocked = false;
        try { await fetch('http://localhost:' + location.port + '/__test__/docs-blocked'); } catch { externalBlocked = true; }
        window.__docsPolicy = { inlineBlocked: window.__inlineRan !== true, evalBlocked, indexAllowed, externalBlocked, violations };
      })().catch(() => { window.__docsPolicy = { probeFailed: true }; });`);
      return;
    }
    if (path === '/__test__/worker-policy.mjs') {
      res.writeHead(200,{...common,...workerPolicy,'Content-Type':'text/javascript'}).end("self.onmessage=async()=>{let blocked=false,evalBlocked=false;try{await fetch('/__test__/blocked')}catch{blocked=true}try{new Function('return 1')()}catch{evalBlocked=true}self.postMessage({blocked,evalBlocked})}");
      return;
    }
    const file = resolve(root,'.'+(path.endsWith('/')?path+'index.html':path));
    if (!file.startsWith(root+sep)) { res.writeHead(403).end(); return; }
    const data = await readFile(file);
    res.writeHead(200,{...common,...(path==='/playground/worker.mjs'?workerPolicy:{}),...(path.startsWith('/docs/')?docsPolicy:{}),'Content-Type':types[extname(file)]??'application/octet-stream'}).end(data);
  } catch {res.writeHead(404).end();}
});
const report={revision,mode,scope:'exported portal; supplemental WebDriver coverage, not full Playwright parity',requestedWidths:widths,download:'not-tested: legacy gate retains actual download assertion',packageVersion:null,browserVersion:null,cases:[],status:'failed'};
let driver, session;
async function command(method,path,body,timeout=30000) {
  const response=await fetch('http://127.0.0.1:4444'+path,{method,signal:AbortSignal.timeout(timeout),...(body===undefined?{}:{headers:{'Content-Type':'application/json'},body:JSON.stringify(body)})});
  const result=await response.json();
  if(!response.ok||result.value?.error) throw Error(result.value?.message??String(response.status));
  return result.value;
}
const send=(method,path,body)=>command(method,'/session/'+session+path,body);
const evaluate=(script,args=[])=>send('POST','/execute/sync',{script,args});
async function until(script,args=[],ms=20000) {
  const end=Date.now()+ms;
  while(Date.now()<end){const result=await evaluate(script,args);if(result)return result;await delay(100);}
  throw Error('Condition not reached: '+script.slice(0,100));
}
async function policyResult() {
  await until("return Boolean(window.__docsPolicy)");
  await until("return Boolean(window.__docsPolicy?.violations?.includes('connect-src'))");
  const value=await evaluate('return window.__docsPolicy');
  assert.equal(value.inlineBlocked,true);
  assert.equal(value.evalBlocked,true);
  assert.equal(value.indexAllowed,true);
  assert.equal(value.externalBlocked,true);
  assert.ok(value.violations.some(v=>v.startsWith('script-src')));
  assert.ok(!requests.some(r=>r.path==='/__test__/docs-blocked'));
  return value;
}
async function keyboardSkip() {
  assert.equal(await evaluate("return document.querySelector('main')?.getAttribute('tabindex')"),'-1');
  await evaluate("document.querySelector('a[href=\\\"#main\\\"]').focus()");
  await send('POST','/actions',{actions:[{type:'key',id:'keyboard',actions:[{type:'keyDown',value:'\uE007'},{type:'keyUp',value:'\uE007'}]}]});
  await send('DELETE','/actions');
  await until("return document.activeElement?.id==='main' && location.hash==='#main'");
}
async function close(){if(session){const id=session;session=null;await command('DELETE','/session/'+id);}}
try {
  const version=name=>execFileSync('dpkg-query',['-W','-f=${Version}',name],{encoding:'utf8'}).trim();
  report.packageVersion=version('webkitgtk-webdriver');
  assert.equal(report.packageVersion,'2.54.3-1~deb13u1');
  assert.equal(version('libwebkit2gtk-4.1-0'),report.packageVersion);
  await new Promise((done,reject)=>{server.once('error',reject);server.listen(0,'127.0.0.1',done);});
  const origin='http://127.0.0.1:'+server.address().port;
  driver=spawn('WebKitWebDriver',['--host=127.0.0.1','--port=4444'],{stdio:['ignore','ignore','inherit']});
  let ready=false;
  for(let i=0;i<60;i++){try{if((await command('GET','/status',undefined,1000)).ready){ready=true;break;}}catch{}await delay(500);}
  assert.ok(ready,'WebDriver not ready');
  for(const [path,lang] of [['/','en'],['/pt-br/','pt-BR'],['/es/','es']]){
    for(const width of widths){
      const row={path,lang,width,results:[],status:'failed'};
      report.cases.push(row);
      try {
        const opened=await command('POST','/session',{capabilities:{alwaysMatch:{browserName:'MiniBrowser','webkitgtk:browserOptions':{binary:'/usr/lib/x86_64-linux-gnu/webkit2gtk-4.1/MiniBrowser',args:mode==='narrow'?['--automation','--full-screen']:['--automation']}}}});
        session=opened.sessionId;
        report.browserVersion=opened.capabilities.browserVersion;
        assert.equal(report.browserVersion,'2.54.3');
        await send('POST','/timeouts',{script:30000,pageLoad:30000});
        if(mode==='baseline') await send('POST','/window/rect',{width,height:900});
        await send('POST','/url',{url:origin+path});
        await until("return document.readyState==='complete' && Boolean(document.querySelector('#playground-run'))");
        assert.equal(await evaluate('return document.documentElement.lang'),lang);
        assert.equal(await evaluate('return isSecureContext && Boolean(crypto.subtle)'),true);
        if(mode==='narrow'){
          row.beforeFullscreen=await evaluate('return {width:innerWidth,height:innerHeight,screenWidth:screen.width,screenHeight:screen.height,outerWidth,outerHeight,devicePixelRatio}');
          row.fullscreenReply=await send('POST','/window/fullscreen',{});
          await until("return innerWidth===360",[],5000).catch(()=>null);
        }
        const viewport=await evaluate('return {width:innerWidth,height:innerHeight,screenWidth:screen.width,screenHeight:screen.height,outerWidth,outerHeight,devicePixelRatio}');
        row.viewport=viewport;
        assert.equal(viewport.width,width,'Unexpected actual viewport width; instrument did not establish requested coverage');
        assert.equal(await evaluate("return document.documentElement.scrollWidth <= innerWidth + 1"),true);
        const policy=await evaluate("return document.querySelector('meta[data-cb-csp=\"1\"]')?.content");
        assert.match(policy,/script-src 'self' 'sha256-/);
        assert.doesNotMatch(policy,/unsafe-inline|unsafe-eval/);
        assert.equal(await evaluate("return document.documentElement.getAttribute('translate')"),'no');
        assert.equal(await evaluate("return document.querySelector('meta[name=google]')?.content"),'notranslate');
        assert.equal(await evaluate("return document.querySelectorAll('h1').length"),1);
        assert.equal(await evaluate("return document.querySelectorAll('main').length"),1);
        assert.equal(await evaluate("return document.querySelectorAll('label[for=playground-suite]').length"),1);
        await keyboardSkip();
        row.keyboardSkip=true;
        await evaluate("document.querySelector('#demo [role=group] button:nth-of-type(2)').click()");
        await until("return document.querySelector('#demo')?.innerText.includes('verify-context')");
        for(const suite of ['ed25519','ecdsa-p256-sha256']){
          const result={suite,status:'failed'};
          row.results.push(result);
          try {
            await evaluate("const el=document.querySelector('#playground-suite');el.value=arguments[0];el.dispatchEvent(new Event('change',{bubbles:true}));",[suite]);
            await until("return document.querySelector('#playground-suite').value===arguments[0]&&!document.querySelector('#playground-run').disabled",[suite]);
            const start=requests.length;
            await evaluate("document.querySelector('#playground-run').click()");
            const terminal=await until("const s=document.querySelector('#playground-status').dataset.status;return s&&!['idle','running'].includes(s)?s:null");
            result.terminal=terminal;
            result.diagnostic=await evaluate("return document.querySelector('#playground-diagnostic')?.textContent??null");
            assert.equal(terminal,'passed');
            const value=JSON.parse(await evaluate("return document.querySelector('#playground-result').innerText"));
            assert.equal(value.suite,suite);
            assert.equal(value.provider,'web-crypto');
            assert.equal(value.original,true);
            assert.equal(value.tampered,false);
            assert.equal(value.wrongKey,false);
            assert.equal(value.nonExtractable,true);
            const key=createPublicKey({key:Buffer.from(value.publicSpki,'hex'),format:'der',type:'spki'});
            const algorithm=suite==='ed25519'?null:'sha256';
            const options=suite==='ed25519'?key:{key,dsaEncoding:'ieee-p1363'};
            const signature=Buffer.from(value.signature,'hex');
            assert.equal(verify(algorithm,Buffer.from(value.fixture),options,signature),true);
            assert.equal(verify(algorithm,Buffer.from(value.fixture+'!'),options,signature),false);
            const observed=requests.slice(start);
            assert.ok(observed.some(r=>r.path==='/playground/worker.mjs'));
            assert.ok(observed.every(r=>r.path==='/playground/worker.mjs'&&r.method==='GET'),JSON.stringify(observed));
            result.status='passed';
          }catch(error){result.error=String(error.message).slice(0,500);}
        }
        const probe=await send('POST','/execute/async',{script:"const done=arguments[arguments.length-1];const worker=new Worker('/__test__/worker-policy.mjs',{type:'module'});const timer=setTimeout(()=>{worker.terminate();done({timeout:true})},5000);worker.onmessage=e=>{clearTimeout(timer);worker.terminate();done(e.data)};worker.onerror=()=>{clearTimeout(timer);worker.terminate();done({error:true})};worker.postMessage(null);",args:[]});
        assert.deepEqual(probe,{blocked:true,evalBlocked:true});
        assert.ok(!requests.some(r=>r.path==='/__test__/blocked'));
        row.workerPolicy=probe;
        await evaluate("const script=document.createElement('script');script.src='/docs/__test__/policy.js';document.head.append(script)");
        row.landingPolicy=await policyResult();
        if(lang==='pt-BR'){
          await evaluate("document.querySelector('header a[href=\\\"/docs/index.html?lang=pt\\\"]').click()");
          await until("return location.pathname==='/docs/index.html' && document.querySelector('h1')?.textContent==='Documentação'");
          assert.equal(await evaluate("return document.querySelector('.language-control button[data-language=pt]')?.getAttribute('aria-pressed')"),'true');
          await keyboardSkip();
          await evaluate("const input=document.querySelector('#docs-search');input.value='Ed25519';input.dispatchEvent(new Event('input',{bubbles:true}))");
          await until("return Boolean(document.querySelector('#search-results a'))");
          assert.match(await evaluate("return document.querySelector('#search-results a').getAttribute('href')"),/\?lang=pt#/);
          await evaluate("document.querySelector('#search-results a').click()");
          await until("return Boolean(location.hash && document.getElementById(decodeURIComponent(location.hash.slice(1))))");
          await evaluate("document.querySelector('.language-control button[data-language=en]').click()");
          await until("return document.documentElement.lang==='en' && !location.search.includes('lang=')");
          assert.equal(await evaluate("return document.documentElement.scrollWidth<=innerWidth+1"),true);
          await send('POST','/url',{url:origin+'/docs/research.html?lang=es'});
          await until("return document.querySelector('h1')?.textContent==='Investigación'");
          assert.equal(await evaluate("return document.documentElement.scrollWidth<=innerWidth+1"),true);
          await send('POST','/url',{url:origin+'/docs/__test__/policy.html'});
          row.docsPolicy=await policyResult();
          row.docsNavigation=true;
        }
        assert.ok(row.results.every(r=>r.status==='passed'));
        row.status='passed';
      }catch(error){row.error=String(error.message).slice(0,500);}
      finally{await close();}
    }
  }
  assert.equal(report.cases.length,3*widths.length);
  assert.ok(report.cases.every(r=>r.status==='passed'&&r.results.length===2));
  report.status='passed';
}catch(error){report.error=String(error.message).slice(0,500);throw error;}
finally{
  try{await close();}finally{
    driver?.kill('SIGTERM');
    server.closeAllConnections();
    await new Promise(done=>server.close(done));
    await writeFile('/evidence/report-wm-'+mode+'.json',JSON.stringify(report,null,2)+'\n');
    console.log(JSON.stringify(report,null,2));
  }
}
