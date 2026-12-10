import { spawnSync } from 'node:child_process';
import { mkdir, mkdtemp, readFile, writeFile, rm } from 'node:fs/promises';
import { join, resolve } from 'node:path';
import { tmpdir } from 'node:os';
import { fileURLToPath } from 'node:url';

const root = fileURLToPath(new URL('../', import.meta.url));
const evidence = join(root, 'reviews/codex-astra-evidence');
const output = resolve(process.argv[2] ?? '');
if (!process.argv[2]) throw new Error('Usage: node scripts/revalidate-codex.js <output-directory>');
await mkdir(output, { recursive: true });
const baseline = JSON.parse(await readFile(join(evidence, 'experimentos.json'), 'utf8'));
const scratch = await mkdtemp(join(tmpdir(), 'cb-codex-replay-'));
const checks = [];
const check = (id, passed, before, after) => checks.push({ id, passed: Boolean(passed), before, after });
const same = (a, b) => JSON.stringify(a) === JSON.stringify(b);
const families = values => values.map(value => JSON.stringify(value)).sort();

async function run(name, executable, args, expectedExit = 0) {
  const result = spawnSync(executable, args, {
    cwd: root, encoding: 'utf8', timeout: 120000, maxBuffer: 32 * 1024 * 1024
  });
  await writeFile(join(output, name), result.stdout ?? '');
  if (result.stderr) await writeFile(join(output, name + '.stderr'), result.stderr);
  if (result.error || result.status !== expectedExit) {
    throw new Error(name + ': ' + (result.error?.message ?? result.status));
  }
  return result.stdout;
}
const node = (name, args, expectedExit = 0) => run(name, process.execPath, args, expectedExit);
const json = async (name, args, expectedExit = 0) => JSON.parse(await node(name, args, expectedExit));
const cli = join(root, 'packages/cli/index.js');

try {
  const corpus = await json('corpus.json', [join(evidence, 'corpus.mjs'), root]);
  const flow = await json('fluxo.json', [join(evidence, 'fluxo.mjs'), root]);
  const suites = await json('suites.json', [join(evidence, 'suites.mjs'), root]);
  const capabilities = await json('capabilities.json', [cli, 'capabilities', '--probe-suites']);
  const oldCorpus = baseline['corpus.json'];
  check('historical-case-count', corpus.cases.length === oldCorpus.cases.length, oldCorpus.cases.length, corpus.cases.length);
  for (const old of oldCorpus.cases) {
    const current = corpus.cases.find(item => item.id === old.id);
    const expected = old.id === 'web-wrap' ? ['AES-KW'] :
      old.id === 'web-unwrap' ? ['AES-KW', 'AES-GCM'] :
      old.id === 'classe' ? ['SHA-512'] : old.observed;
    check('corpus:' + old.id, current && same(families(current.observed), families(expected)) &&
      same(current.expected, old.expected), old.observed, current?.observed);
  }
  const wrap = corpus.cases.find(item => item.id === 'web-wrap');
  const unwrap = corpus.cases.find(item => item.id === 'web-unwrap');
  check('CX-002:roles', wrap?.operations.some(op => op.algorithm === 'AES-KW' && op.purpose === 'key-wrap') &&
    unwrap?.operations.some(op => op.algorithm === 'AES-KW' && op.purpose === 'key-unwrap') &&
    unwrap?.operations.some(op => op.algorithm === 'AES-GCM' && op.purpose === 'key-import'),
    [], [wrap?.operations, unwrap?.operations]);
  const jose = corpus.transicaoJOSE;
  check('CX-001', jose.cbomIgual === false && jose.worklistIgual === false &&
    jose.diff.operationChanges.length > 0 &&
    jose.operacoes[0].some(op => op.parameters?.joseAlgorithm === 'RS256') &&
    jose.operacoes[1].some(op => op.parameters?.joseAlgorithm === 'PS512'),
    oldCorpus.transicaoJOSE, jose);
  for (const [name, old] of Object.entries(oldCorpus.gate)) {
    const current = corpus.gate[name];
    if (name === 'lexicalEstrito') {
      const evidence = current?.check;
      const historical = old.codigo === 2 && old.check?.mode === 'strict' &&
        old.check?.lexicalOnlyFindings === 1 && same(old.check?.lexicalOnlyFamilies, ['SHA-256']) &&
        old.check?.outcome === 'inconclusive';
      const expected = current?.codigo === 0 && evidence?.mode === 'strict' &&
        evidence.incomplete === false && evidence.unresolvedOperations === 0 &&
        evidence.lexicalOnlyFindings === 1 && same(evidence.lexicalOnlyFamilies, ['SHA-256']) &&
        evidence.advisoryCommentFindings === 1 && evidence.gateLexicalFindings === 0 &&
        evidence.unreviewedExclusions === 0 && evidence.outcome === 'no-violation-detected';
      check('guardian:' + name, historical && expected, old.codigo, current?.codigo);
      Object.assign(checks.at(-1), {
        historicalMatch: current?.codigo === old.codigo,
        disposition: 'N-02 intentional comment-only gate contract change',
        expectedCurrentExit: 0,
        historicalEvidence: old.check,
        currentEvidence: evidence
      });
    } else {
      check('guardian:' + name, current?.codigo === old.codigo, old.codigo, current?.codigo);
    }
  }
  const deps = flow.manifesto.worklist.dependencies;
  check('CX-003', flow.manifesto.codigo === 0 && deps.length === 2 &&
    deps.every(dep => dep.source === 'manifest' && !Object.hasOwn(dep, 'version')) &&
    deps.some(dep => dep.name === 'jose' && dep.range === '^6.0.0' && dep.usageDetected === true) &&
    deps.some(dep => dep.name === 'node-forge' && dep.range === '^1.3.1' && dep.section === 'peerDependencies'),
    baseline['fluxo.json'].manifesto.worklist.dependencies, deps);
  const wrapper = flow.wrapper;
  check('CX-004', wrapper.codigo === 0 && wrapper.check.unresolvedOperations === 0 &&
    wrapper.check.explainedWrapperBodies === 1 && wrapper.operacoes.length === 2 &&
    wrapper.operacoes.some(op => op.algorithm === null && op.closedWrapperCaller) &&
    wrapper.operacoes.some(op => op.algorithm === 'SHA-384' && op.wrapperTrace?.length === 1),
    baseline['fluxo.json'].wrapper, wrapper);
  const major = process.versions.node.split('.')[0];
  check('CX-005:catalog', suites.results.length > 0 && capabilities.suites.length === suites.results.length &&
    suites.results.every(result => {
      const entry = capabilities.suites.find(item => item.id === result.id);
      return entry && (result.operacional ? entry.status === 'available' &&
        Object.values(entry.operations).every(status => status === 'available') : entry.status !== 'available');
    }), baseline['suites' + major + '.json'], { independent: suites, capabilities });
  const runtime = join(scratch, 'runtime');
  await node('runtime-build.txt', [join(root, 'scripts/runtime-package.js'), runtime]);
  const links = JSON.parse(await run('links-runtime.json', 'python3', [join(evidence, 'links.py'), runtime]));
  check('CX-006', links.verificados > 0 && links.ausentes.length === 0, baseline['links-runtime.json'], links);
  const toolkitLinks = JSON.parse(await run('links-toolkit.json', 'python3', [join(evidence, 'links.py'), root]));
  check('CX-006:toolkit', toolkitLinks.verificados > 0 && toolkitLinks.ausentes.length === 0,
    baseline['links-toolkit.json'] ?? null, toolkitLinks);
  const fixture = join(scratch, 'fixture');
  await mkdir(fixture);
  await writeFile(join(fixture, 'package.json'), JSON.stringify({ name: 'codex-build-fixture', version: '1.0.0', private: true, type: 'module' }));
  await writeFile(join(fixture, 'index.mjs'), "import {createHash} from 'node:crypto'; createHash('sha384');");
  const report = await json('report.json', [cli, 'scan', fixture]);
  const repeated = await json('report-repeat.json', [cli, 'scan', fixture]);
  const bom = await json('cbom.json', [cli, 'cbom', join(output, 'report.json')]);
  const xml = await node('cbom.xml', [cli, 'cbom', join(output, 'report.json'), '--xml']);
  const legacy = { ...report };
  delete legacy.scannerBuild;
  await writeFile(join(output, 'report-legacy-shape.json'), JSON.stringify(legacy));
  const diff = await json('diff.json', [cli, 'diff', join(output, 'report-legacy-shape.json'), join(output, 'report.json')], 2);
  check('CX-007', typeof report.scannerBuild === 'string' && /^[a-f0-9]{64}$/.test(report.scannerBuild) &&
    repeated.scannerBuild === report.scannerBuild &&
    bom.properties.some(item => item.name === 'cryptobridge:scanner-build' && item.value === report.scannerBuild) &&
    xml.includes(report.scannerBuild) && diff.warnings.includes('Scanner build identity missing or invalid'),
    { scannerBuild: null }, { scannerBuild: report.scannerBuild, warnings: diff.warnings });
} catch (error) {
  check('replay-execution', false, null, error.message);
  throw error;
} finally {
  await rm(scratch, { recursive: true, force: true });
  const summary = { baselineRevision: 'fe7c82c0e05aa9b9eaedea810de2a43d9575ebe2',
    revision: process.env.GITHUB_SHA ?? null, node: process.version, openssl: process.versions.openssl,
    checks, passed: checks.filter(item => item.passed).length, failed: checks.filter(item => !item.passed).length };
  await writeFile(join(output, 'comparison.json'), JSON.stringify(summary, null, 2) + '\n');
  console.log(JSON.stringify({ node: summary.node, passed: summary.passed, failed: summary.failed,
    failures: checks.filter(item => !item.passed).map(item => item.id) }));
}
if (checks.some(item => !item.passed)) process.exitCode = 1;
