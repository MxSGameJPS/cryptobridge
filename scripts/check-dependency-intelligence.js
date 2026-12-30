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
  exactLine(npmSource, "npm_integrity='" + bootstrapSha512 + "'");
  exactLine(npmSource, 'python3 "$root/scripts/toolchain-candidate/build-npm.py" "$work/npm-cache" "$tool" --download');
  exactLine(npmSource, 'node "$root/scripts/toolchain-candidate/check-intelligence.mjs" npm "$tool/inventory.json"');
  exactLine(npmSource, 'node "$root/scripts/toolchain-candidate/check-npm-contracts.mjs" "$tool/package"');
  exactLine(npmSource, "printf '%s  npm-12.2.3.tgz\\n' \"$npm_integrity\" > \"$evidence/npm-bootstrap.sha512\"");
  assert.equal(npmSource.split(/\r?\n/).filter(line => /^\s*curl\s+/.test(line)).length,0,'Unreviewed npm bootstrap download');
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

const historicalAdvisories = [
  {package:{ecosystem:'npm',name:'postcss-selector-parser'},version:'7.1.6',ids:['GHSA-67xj-gfww-g738']},
  {package:{ecosystem:'npm',name:'promzard'},version:'4.0.0',ids:['GHSA-fc4x-77cm-c82f']},
  {
    "package": {
      "ecosystem": "npm",
      "name": "tar"
    },
    "version": "7.5.22",
    "ids": [
      "GHSA-25mm-r35j-6hgm",
      "GHSA-2h56-6pjq-xv8m",
      "GHSA-343g-5v7x-x325",
      "GHSA-3wwj-8j6r-q339",
      "GHSA-4pf9-5fpx-xmr6",
      "GHSA-5mp5-f8vr-fwgg",
      "GHSA-5qxq-cgm8-6j7r",
      "GHSA-5vw7-xqq4-x9hg",
      "GHSA-6wwr-g865-f46r",
      "GHSA-72fp-85cc-g945",
      "GHSA-7c32-79xj-j3jp",
      "GHSA-8282-h5g3-523j",
      "GHSA-844h-fxvq-x544",
      "GHSA-9239-v992-p74f",
      "GHSA-98v3-7xjr-fg83",
      "GHSA-9hmx-4f52-v64x",
      "GHSA-9pfw-68pj-348w",
      "GHSA-ffhw-4r4q-5cwv",
      "GHSA-fv35-hr65-fh5c",
      "GHSA-gvrf-jx37-rjv5",
      "GHSA-hjrx-998g-jwmr",
      "GHSA-hqgx-p3r3-2cfg",
      "GHSA-jmj2-9c5q-vw73",
      "GHSA-mhqm-9wj8-w7r4",
      "GHSA-mpg7-vg3p-wc3m",
      "GHSA-p4w4-63wp-74wq",
      "GHSA-p96f-8xj2-g85p",
      "GHSA-ph3c-p786-j4rp",
      "GHSA-q375-c72j-q2hj",
      "GHSA-qm2x-gh7j-rqqf",
      "GHSA-qv2w-fc3h-pm27",
      "GHSA-rgjp-p5j7-w36x",
      "GHSA-wpwg-r92p-fjjh",
      "GHSA-xm6h-2993-3ch9"
    ]
  },
  {
    "package": {
      "ecosystem": "npm",
      "name": "glob"
    },
    "version": "13.0.6",
    "ids": [
      "GHSA-3g3m-2fjr-6pw4",
      "GHSA-c6wh-w8c3-cv3g",
      "GHSA-qxr8-q827-836c"
    ]
  },
  {
    "package": {
      "ecosystem": "npm",
      "name": "minimatch"
    },
    "version": "10.2.5",
    "ids": [
      "GHSA-c859-jr93-m5j4",
      "GHSA-g3hv-75wg-m249"
    ]
  },
  {
    "package": {
      "ecosystem": "PyPI",
      "name": "mcp"
    },
    "version": "1.29.0",
    "ids": [
      "GHSA-5h93-6whr-6q8j",
      "GHSA-84m7-p3x7-pcfv",
      "GHSA-qx49-fqc8-xw99",
      "GHSA-rwrf-2pqf-9j8j",
      "GHSA-w4fh-qvv9-3v23"
    ]
  },
  {
    "package": {
      "ecosystem": "PyPI",
      "name": "wcmatch"
    },
    "version": "8.5.2",
    "ids": [
      "GHSA-53pm-wgxf-c6qf",
      "GHSA-5fhc-4v76-7q52"
    ]
  }
];
const identity = entry => JSON.stringify([entry.package.ecosystem, entry.package.name, entry.version]);

export function classifyFindings(findings, active, historical) {
  const activeIds = new Set(active.map(identity));
  const historicalIds = new Set(historical.map(identity));
  const reviewed = new Map(historicalAdvisories.map(row => [identity(row), new Set(row.ids)]));
  const blocking = [], historicalInputFindings = [];
  for (const finding of findings) {
    const key = identity(finding);
    if (finding.kind === 'known-advisory' && !activeIds.has(key) && historicalIds.has(key)
        && reviewed.get(key)?.has(finding.id)) {
      historicalInputFindings.push({...finding, disposition:'replaced-identity-not-in-active-inventory'});
    } else {
      blocking.push(finding);
    }
  }
  return {blocking, historicalInputFindings};
}

export function npmCandidateEntries(report, config) {
  assert.equal(report.status, 'experimental-only');
  assert.deepEqual(report.tree, config.expectedTree);
  assert.equal(createHash('sha256').update(JSON.stringify(report.identities)).digest('hex'),
    'a7cd1c6fd3c180d9e324eff514995427b44f330190f971e0f904d0321d49eb3f', 'Unreviewed reconstructed npm inventory');
  assert.equal(config.npm.sha512, bootstrapSha512);
  assert.equal(config.npm.version, '12.2.3');
  const entries = report.identities.map(({name, version, path, manifestSha256}) => ({
    package:{ecosystem:'npm',name},version,source:'reconstructed-npm/'+path,manifestSha256,license:null,licenseReview:true
  }));
  assert.deepEqual(entries.filter(e=>e.package.name==='npm').map(e=>e.version),[config.npm.variantVersion]);
  return [...entries,{package:{ecosystem:'npm',name:'npm'},version:config.npm.version,source:'upstream-npm-alias',license:null,licenseReview:true}];
}
export function pythonCandidateEntries(installed, baseline) {
  const replacements = new Map([['mcp','1.30.0'],['wcmatch','13.0.1'],['semgrep','1.189.0+cryptobridge.1']]);
  assert.equal(createHash('sha256').update(baseline).digest('hex'),'262d109e1f4a94c67eebfa53247df02fb05204816a3e199e5437477bec7952c9','Unreviewed original Python lock');
  const expected = pythonEntries(baseline).map(e=>[e.package.name,replacements.get(e.package.name)??e.version]);
  expected.push(['pip','26.3']);
  const actual = installed.distributions.map(([name,version])=>[name.toLowerCase().replace(/[-_.]+/g,'-'),version]);
  assert.deepEqual(actual.sort(),expected.sort(),'Unexpected installed Python inventory');
  const provenance = installed.semgrepProvenance;
  assert.equal(provenance.status,'experimental-scan-only');
  assert.equal(provenance.upstreamName,'semgrep');
  assert.equal(provenance.upstreamVersion,'1.189.0');
  assert.equal(provenance.upstreamWheelSha256,'9e811f0c93b0ca03a3c7400aa9ba9626ff665ca077172070a0d0f97c45f88739');
  assert.equal(provenance.variantVersion,replacements.get('semgrep'));
  return [...actual.map(([name,version])=>({package:{ecosystem:'PyPI',name},version,source:'installed-semgrep',license:null,licenseReview:true})),
    {package:{ecosystem:'PyPI',name:'semgrep'},version:'1.189.0',source:'upstream-semgrep-alias',license:null,licenseReview:true}];
}
export function readPythonCandidate(interpreter) {
  const result = spawnSync(interpreter,['-I','-c',
    'import importlib.metadata as m,json;print(json.dumps({"distributions":[[d.metadata["Name"],d.version] for d in m.distributions()],"semgrepProvenance":json.loads(m.distribution("semgrep").read_text("cryptobridge-provenance.json"))}))'],
    {encoding:'utf8',timeout:15000,maxBuffer:1024*1024});
  assert.equal(result.status,0);
  return JSON.parse(result.stdout);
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
  assert.equal(process.argv.length,4,'Both actual toolchain inventories are required');
  const baseline = readFileSync(pythonLock,'utf8');
  const npmReport = JSON.parse(readFileSync(process.argv[2],'utf8'));
  const npmConfig = JSON.parse(readFileSync('scripts/toolchain-candidate/npm-inputs.json','utf8'));
  const pythonInstalled = readPythonCandidate(process.argv[3]);
  const candidateEntries = [...npmCandidateEntries(npmReport,npmConfig),...pythonCandidateEntries(pythonInstalled,baseline)];
  entries.push(...buildArchiveEntries(readFileSync('scripts/preview-typed-consumer.sh','utf8'),readFileSync('scripts/preview-npm12.sh','utf8')),...candidateEntries);
  const bundled = bundledEntries(JSON.parse(readFileSync('scripts/npm-bundle.json','utf8')));
  const historical = [...bundled,...pythonEntries(baseline)];
  const items = queries([...entries,...historical]);
  assert.ok(items.length>0 && items.length<=2000);
  const osvFindings=[];
  for(let i=0;i<items.length;i+=50){const batch=items.slice(i,i+50);osvFindings.push(...evaluateBatch(batch,await request(batch)));}
  const allFindings=mergeFindings(osvFindings,supplementalFindings(items));
  const {blocking:findings,historicalInputFindings}=classifyFindings(allFindings,entries,historical);
  const report={
    npmBundle:{archiveSha512:bootstrapSha512,manifests:bundled.length,identities:queries(bundled).length},
    scope:'Nine npm locks, typed archives, reconstructed npm and installed Semgrep identities; original inputs also queried',
    activeToolchain:{npmTree:npmReport.tree,identities:queries(candidateEntries)},
    queried:items.length,activeQueryCount:queries(entries).length,findings,historicalInputFindings,
    licenseReview:[...entries,...historical].filter(e=>e.licenseReview),
    limitations:['Known intelligence only, not malware-free assurance; original source records retained; new historical advisories and all malicious-package reports block','License metadata is not distribution review','Bounded manifest discovery; arbitrary shell downloads, hosted runner tools and complete native binary inventory are outside this check'],
    outcome:findings.length?'blocked':'clear'
  };
  console.log(JSON.stringify(report,null,2));
  process.exitCode=findings.length?1:0;
}
if(process.argv[1] && import.meta.url===pathToFileURL(resolve(process.argv[1])).href) main().catch(()=>{console.log(JSON.stringify({outcome:'unverified',reason:'Input, coverage, network or response validation failed'}));process.exitCode=2;});
