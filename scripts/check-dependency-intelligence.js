import { createHash } from 'node:crypto';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { spawnSync } from 'node:child_process';
import { pathToFileURL } from 'node:url';
import { resolve } from 'node:path';
import { lockfiles, validateLockfile, checkLockfileCoverage } from './check-dependency-audit.js';

const namePattern = /^(?:@[a-z0-9._-]+\/)?[a-z0-9._-]+$/;
const versionPattern = /^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$/;
const safeLicenses = new Set(['Apache-2.0','MIT','ISC','BSD-2-Clause','BSD-3-Clause','0BSD']);
const bootstrapSha512 = 'a2f98d4517bbe89bdca7513a88e78f43a1fd66be1730eaea81f69e18d86d46f3f75d29762e8fdaf42d4de7f8d194b2ebb2a09e9bfa268067591e96796baca7d5';
const pythonLock = '.github/semgrep-requirements.txt';
const dependencyManifest = /(?:^|\/)(?:[^/]*package(?:-lock)?\.json|npm-shrinkwrap\.json|yarn\.lock|pnpm-lock\.ya?ml|bun\.lockb?|[^/]*(?:requirements|constraints)[^/]*\.txt|pyproject\.toml|setup\.py|setup\.cfg|Pipfile(?:\.lock)?|poetry\.lock|uv\.lock|Cargo\.(?:toml|lock)|go\.(?:mod|sum)|Gemfile(?:\.lock)?|composer\.(?:json|lock)|Dockerfile[^/]*|[^/]*\.csproj|packages\.lock\.json|pom\.xml|build\.gradle(?:\.kts)?|gradle\.lockfile)$/i;
const historicalFixture = /^reviews\/claude-opus-fase1-(?:r3|r4|r5|r5-revalidacao)-evidence\/fixtures\/.+\/package\.json$/;
export function checkDependencyManifestCoverage(paths) {
  checkLockfileCoverage(paths);
  const hasSemgrep = paths.includes('.github/workflows/semgrep.yml');
  const hasPython = paths.includes(pythonLock);
  assert.equal(hasSemgrep, hasPython, 'Semgrep workflow and hashed dependency lock must accompany each other');
  const expected = new Set([...lockfiles, ...lockfiles.map(path => path.replace(/-lock\.json$/, '.json')), ...(hasPython ? [pythonLock] : [])]);
  const actual = new Set(paths.filter(path => dependencyManifest.test(path) && !historicalFixture.test(path)));
  assert.deepEqual([...actual].sort(), [...expected].sort(), 'Dependency manifest scope changed; review required');
}

export function checkManifestLock(manifest, lock) {
  validateLockfile(lock);
  for (const key of ['dependencies','devDependencies','optionalDependencies','peerDependencies']) {
    const map = value => {
      if (value === undefined) return [];
      assert.ok(value && typeof value === 'object' && !Array.isArray(value), 'Invalid dependency map');
      return Object.entries(value).sort(([a],[b]) => a.localeCompare(b));
    };
    assert.deepEqual(map(manifest[key]), map(lock.packages[''][key]), 'Manifest/lock dependency declarations differ: '+key);
  }
}
export function npmEntries(lock, source) {
  validateLockfile(lock);
  return Object.entries(lock.packages).filter(([path]) => path).map(([path, entry]) => {
    const name = entry.name ?? path.split('node_modules/').at(-1);
    assert.match(name, namePattern);
    assert.match(entry.version, versionPattern);
    const url = new URL(entry.resolved);
    assert.equal(decodeURIComponent(url.pathname), '/' + name + '/-/' + name.split('/').at(-1) + '-' + entry.version + '.tgz');
    assert.match(entry.integrity, /^sha512-[A-Za-z0-9+/]{86}==$/);
    return {package:{ecosystem:'npm',name},version:entry.version,source,license:entry.license ?? null,
      licenseReview:!safeLicenses.has(entry.license)};
  });
}
export function pythonEntries(input) {
  const out = [];
  let current, hashes = 0;
  const finish = () => { if (current) { assert.ok(hashes > 0, 'Missing requirement hashes'); out.push(current); } };
  for (const raw of input.split(/\r?\n/)) {
    const line = raw.trim();
    if (!line || line.startsWith('#')) continue;
    const m = line.match(/^([a-zA-Z0-9_.-]+)==([a-zA-Z0-9.!+_-]+)\s*\\?$/);
    if (m) {
      finish(); hashes = 0;
      current = {package:{ecosystem:'PyPI',name:m[1].toLowerCase().replace(/[-_.]+/g,'-')},version:m[2],source:'.github/semgrep-requirements.txt',license:null,licenseReview:true};
    } else {
      assert.ok(current && /^--hash=sha256:[a-f0-9]{64}\s*\\?$/.test(line), 'Unsupported Python requirement');
      hashes++;
    }
  }
  finish();
  assert.ok(out.length > 0);
  assert.equal(new Set(out.map(e=>e.package.name)).size,out.length);
  return out;
}
export function buildArchiveEntries(typedSource, npmSource) {
  const exactLine = (source, expected) => {
    assert.equal(source.split(/\r?\n/).filter(line => line.trim() === expected).length, 1, 'Unreviewed build archive pin or invocation');
  };
  const typedPath = 'scripts/preview-typed-consumer.sh';
  const npmPath = 'scripts/preview-npm12.sh';
  const pins = [
    {name:'@types/node',version:'22.15.3',archive:'node-types-22.15.3.tgz',variable:'node_types',hashVariable:'node_integrity',integrity:'sha512-lX7HFZeHf4QG/J7tBZqrCAXwz9J5RD56Y6MpP0eJkka8p+K0RY/yBTW7CYFJ4VGCclxqOLKmiGP5juQc6MKgcw=='},
    {name:'undici-types',version:'6.21.0',archive:'undici-types-6.21.0.tgz',variable:'undici_types',hashVariable:'undici_integrity',integrity:'sha512-iwDZqg0QAGrg9Rav5H4n0M64c3mkR59cJ6wQp+7C4nI0gsmExaedaYLNO44eT4AtBBwjbTiGPMlt2Md0T9H9JQ=='}
  ];
  assert.equal(typedSource.split(/\r?\n/).filter(line => /^\s*fetch_archive\s+/.test(line)).length, pins.length, 'Unreviewed typed consumer archive download');
  for (const pin of pins) {
    const url = 'https://registry.npmjs.org/' + pin.name + '/-/' + pin.name.split('/').at(-1) + '-' + pin.version + '.tgz';
    exactLine(typedSource, pin.variable + '="$downloads/' + pin.archive + '"');
    exactLine(typedSource, pin.hashVariable + "='" + pin.integrity + "'");
    exactLine(typedSource, "fetch_archive '" + url + "' \"$" + pin.variable + '" "$' + pin.hashVariable + '"');
  }
  const version = '12.2.3';
  exactLine(npmSource, 'npm_archive="$tool/npm-' + version + '.tgz"');
  exactLine(npmSource, "npm_integrity='" + bootstrapSha512 + "'");
  assert.equal(npmSource.split(/\r?\n/).filter(line => /^\s*curl\s+/.test(line)).length, 1, 'Unreviewed npm bootstrap download');
  exactLine(npmSource, "curl --fail --silent --show-error --location --proto '=https' --proto-redir '=https' --retry 2 --max-time 60 --max-filesize 33554432 'https://registry.npmjs.org/npm/-/npm-" + version + ".tgz' -o \"$npm_archive\"");
  return [...pins.map(pin => ({package:{ecosystem:'npm',name:pin.name},version:pin.version,source:typedPath,license:null,licenseReview:true})),
    {package:{ecosystem:'npm',name:'npm'},version,source:npmPath,license:null,licenseReview:true}];
}
export function bundledEntries(inventory) {
  assert.equal(inventory.archiveSha512, bootstrapSha512, 'Bootstrap archive mismatch');
  const digest = createHash('sha256').update(JSON.stringify(inventory)).digest('hex');
  assert.equal(digest, '070d80d846fd3e4a648228f5348c0387925f155e02cfd53b786838466f2d6f90', 'Unreviewed npm bundle inventory');
  return inventory.manifests.map(({name, version, path, manifestSha256}) => ({
    package: {ecosystem:'npm', name}, version, source:'npm-12.2.3.tgz/' + path,
    manifestSha256, license:null, licenseReview:true
  }));
}
export function queries(entries) {
  const map = new Map();
  for (const {package:p,version} of entries) map.set(JSON.stringify([p.ecosystem,p.name,version]),{package:p,version});
  return [...map.values()];
}
export function evaluateBatch(batch, response) {
  assert.ok(response && Array.isArray(response.results) && response.results.length === batch.length, 'Incomplete OSV response');
  return response.results.flatMap((item,index)=>{
    assert.ok(item && typeof item === 'object' && !Array.isArray(item));
    assert.ok(Object.keys(item).every(k=>['vulns','next_page_token'].includes(k)), 'Unknown OSV result');
    assert.ok(!item.next_page_token, 'Incomplete paginated OSV response');
    const findings = Object.hasOwn(item, 'vulns') ? item.vulns : [];
    assert.ok(Array.isArray(findings));
    return findings.map(v=>{
      assert.ok(v && typeof v.id === 'string' && /^[A-Za-z0-9][A-Za-z0-9._:-]{0,199}$/.test(v.id));
      return {...batch[index],id:v.id,kind:v.id.startsWith('MAL-')?'malicious-package':'known-advisory'};
    });
  });
}
export function supplementalFindings(items) {
  const results = [];
  for (const entry of items) {
    if (entry.package.ecosystem !== 'PyPI' || entry.package.name !== 'wcmatch') continue;
    const match = /^(\d{1,6})\.(\d{1,6})(?:\.(\d{1,6}))?$/.exec(entry.version);
    assert.ok(match, 'Unreviewed wcmatch version format');
    const [major, minor, patch] = match.slice(1).map(part => Number(part ?? 0));
    const affected = major < 12 || (major === 12 && minor === 0 && patch <= 4);
    if (affected) {
      results.push({...entry,id:'GHSA-5fhc-4v76-7q52',kind:'known-advisory',source:'https://github.com/facelessuser/wcmatch/security/advisories/GHSA-5fhc-4v76-7q52'});
    } else {
      assert.ok(major >= 13, 'Unreviewed wcmatch version between affected and fixed ranges');
    }
  }
  return results;
}
export function mergeFindings(...groups) {
  const byIdentity = new Map();
  for (const finding of groups.flat()) {
    const key = JSON.stringify([finding.package.ecosystem,finding.package.name,finding.version,finding.id]);
    byIdentity.set(key,{...byIdentity.get(key),...finding});
  }
  return [...byIdentity.values()];
}

async function request(batch) {
  const response = await fetch('https://api.osv.dev/v1/querybatch',{
    method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify({queries:batch}),redirect:'error',signal:AbortSignal.timeout(30000)
  });
  assert.ok(response.ok && response.body, 'OSV request failed');
  const chunks=[];let total=0;
  for await(const chunk of response.body){total+=chunk.length;assert.ok(total<=2*1024*1024,'OSV response budget exceeded');chunks.push(Buffer.from(chunk));}
  return JSON.parse(Buffer.concat(chunks).toString('utf8'));
}
async function main() {
  const git = spawnSync('git',['ls-files','-z'],{encoding:'utf8',timeout:15000,maxBuffer:4*1024*1024});
  assert.equal(git.status,0);
  const paths = git.stdout.split('\0').filter(Boolean);
  checkDependencyManifestCoverage(paths);
  const entries = lockfiles.flatMap(path => {
    const lock = JSON.parse(readFileSync(path,'utf8'));
    checkManifestLock(JSON.parse(readFileSync(path.replace(/-lock\.json$/,'.json'),'utf8')),lock);
    return npmEntries(lock,path);
  });
  if(paths.includes(pythonLock))entries.push(...pythonEntries(readFileSync(pythonLock,'utf8')));
  entries.push(...buildArchiveEntries(readFileSync('scripts/preview-typed-consumer.sh','utf8'),readFileSync('scripts/preview-npm12.sh','utf8')));
  const bundled = bundledEntries(JSON.parse(readFileSync('scripts/npm-bundle.json','utf8')));
  entries.push(...bundled);
  const items = queries(entries);
  assert.ok(items.length>0 && items.length<=2000);
  const osvFindings=[];
  for(let i=0;i<items.length;i+=50){const batch=items.slice(i,i+50);osvFindings.push(...evaluateBatch(batch,await request(batch)));}
  const findings=mergeFindings(osvFindings,supplementalFindings(items));
  const report={npmBundle:{archiveSha512:bootstrapSha512, manifests:bundled.length, identities:queries(bundled).length},scope:paths.includes(pythonLock)?'Nine active npm lockfiles, three reviewed build archive identities including inventory of npm bundled dependencies and pinned Semgrep Python requirements':'Nine active npm lockfiles and three reviewed build archive identities including inventory of npm bundled dependencies; no Semgrep workflow or Python lock present',queried:items.length,findings,licenseReview:entries.filter(e=>e.licenseReview),limitations:['Known intelligence only; supplemental upstream wcmatch advisory does not constitute complete secondary advisory coverage; not malware-free assurance','License metadata is not distribution review','Build archive checks cover direct and inventoried bundled identities in OSV, not arbitrary shell downloads or complete npm advisory cross-check; other ecosystems and build tools require review; manifest discovery is bounded to recognized filenames; historical audit fixtures excluded from installation scope'],outcome:findings.length?'blocked':'clear'};
  console.log(JSON.stringify(report,null,2));
  process.exitCode=findings.length?1:0;
}
if(process.argv[1] && import.meta.url===pathToFileURL(resolve(process.argv[1])).href) main().catch(()=>{console.log(JSON.stringify({outcome:'unverified',reason:'Input, coverage, network or response validation failed'}));process.exitCode=2;});
