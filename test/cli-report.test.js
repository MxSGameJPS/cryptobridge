import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtemp, mkdir, readFile, readdir, realpath, rm, symlink, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import manifest from '../package.json' with { type: 'json' };
import { isSavedReport, writeReport } from '../packages/cli/write-report.js';
import { reportPrefix } from '../packages/reports/html.js';
import { route, suggest } from '../packages/cli/help.js';
import { detectLanguage, locationBlock, summaryLines } from '../packages/cli/summary.js';

const cli = fileURLToPath(new URL('../packages/cli/index.js', import.meta.url));
const md5 = "import { createHash } from 'node:crypto'; createHash('md5');";

function run(cwd, ...args) {
  const result = spawnSync(process.execPath, [cli, ...args], { cwd, encoding: 'utf8', timeout: 30000 });
  if (result.error) throw result.error;
  return { code: result.status, stdout: result.stdout, stderr: result.stderr };
}

async function project(files, body, prefix = 'cryptobridge-simple-') {
  const root = await realpath(await mkdtemp(join(tmpdir(), prefix)));
  try {
    for (const [name, content] of Object.entries({ 'package.json': '{}', ...files })) await writeFile(join(root, name), content);
    await body(root);
  } finally {
    await rm(root, { recursive: true, force: true });
  }
}

const numbers = html => [...html.matchAll(/<dt>([^<]*)<\/dt><dd>(\d+)<\/dd>/g)].map(match => match[1] + '=' + match[2]);
const printedUrl = stdout => stdout.split('\n').map(line => line.trim()).find(line => line.startsWith('file:'));

test('no argument and r run report on the current directory', async () => {
  await project({ 'app.js': md5 }, async root => {
    for (const args of [[], ['r'], ['report', '.']]) {
      const result = run(root, ...args);
      assert.equal(result.code, 0, result.stderr);
      assert.equal(result.stderr, '');
      assert.ok(result.stdout.startsWith('CryptoBridge ' + manifest.version + '\n'), result.stdout);
      assert.ok(result.stdout.includes('npm install -g cryptobridge-research@latest'));
      assert.ok(result.stdout.trimEnd().split('\n').length <= 25);
      assert.doesNotMatch(result.stdout, /\x1b/);
      assert.equal(fileURLToPath(printedUrl(result.stdout)), join(root, 'cryptobridge-report.html'));
    }
  });
});

test('the printed address opens the written file in folders with space, accent, # and %', async () => {
  await project({ 'app.js': md5 }, async root => {
    for (const [args, name] of [[[], 'cryptobridge-report.html'], [['report', '-o', 'relatório 100% #1.html'], 'relatório 100% #1.html']]) {
      const result = run(root, ...args);
      assert.equal(result.code, 0, result.stderr);
      const url = printedUrl(result.stdout);
      assert.equal(fileURLToPath(url), join(root, name));
      assert.match(await readFile(fileURLToPath(url), 'utf8'), /^<!doctype html>/);
      const lines = result.stdout.trimEnd().split('\n');
      const block = lines.slice(lines.lastIndexOf('') + 1);
      assert.equal(block[1], '  ' + url);
      assert.ok(block[2].endsWith(root), block[2]);
      assert.equal(block.length, 4);
    }
  }, 'cryptobridge ção #1 100% ');
});

test('the address is a terminal link only on a terminal, in the three languages', () => {
  const path = join(tmpdir(), 'a b', 'r#%.html');
  const url = pathToFileURL(path).href;
  for (const lang of ['en', 'pt', 'es']) {
    const plain = locationBlock(path, lang, false);
    assert.equal(plain[0], '');
    assert.equal(plain[2], '  ' + url);
    assert.doesNotMatch(plain.join('\n'), /\x1b/);
    assert.equal(locationBlock(path, lang, true)[2], '  \x1b]8;;' + url + '\x1b\\' + url + '\x1b]8;;\x1b\\');
  }
  const hostile = locationBlock(join(tmpdir(), '\x1b[31m\u202e', 'r.html'), 'en', false).join('\n');
  assert.doesNotMatch(hostile, /[\x1b\u202e]/);
  assert.deepEqual(['pt-BR', 'es-ES', 'de-DE'].map(detectLanguage), ['pt', 'es', 'en']);
});

test('s, c and p give the same JSON as scan, check and plan without any header', async () => {
  await project({ 'app.js': md5, 'policy.json': '{"version":"t","statuses":{"MD5":"blocked"}}' }, async root => {
    for (const [short, full, extra] of [['s', 'scan', []], ['c', 'check', ['--policy', 'policy.json']], ['p', 'plan', []]]) {
      const first = run(root, short, '.', ...extra);
      const second = run(root, full, '.', ...extra);
      assert.equal(first.stderr, '', full);
      assert.equal(second.stderr, '', full);
      assert.equal(first.code, second.code, full);
      assert.ok(second.stdout.startsWith('{'), full);
      assert.equal(first.stdout, second.stdout, full);
    }
    assert.equal(run(root, 'c', '.').code, 3);
  });
});

test('report exits 0 for clean, MD5 and unread projects and 2 for errors', async () => {
  for (const files of [{ 'app.js': 'export const value = 1;' }, { 'app.js': md5 }, { 'broken.js': 'const x = ;' }]) {
    await project(files, async root => {
      const result = run(root, 'report', '--lang', 'en');
      assert.equal(result.code, 0, result.stderr);
      if (files['broken.js']) assert.match(result.stdout, /could not be read/);
    });
  }
  await project({}, async root => {
    for (const args of [['report', 'missing'], ['report', '--lang', 'xx'], ['report', '--lang', 'en', '--lang', 'pt'],
      ['report', '-o'], ['report', '-o', 'a.html', '--output', 'b.html'], ['report', '--nope'], ['report', '--strict'],
      ['scan', '.', '-o', 'x.html'], ['scan', '-o'], ['scan', '.', '--lang', 'en']]) {
      const result = run(root, ...args);
      assert.equal(result.code, 2, args.join(' '));
      assert.equal(result.stdout, '', args.join(' '));
      assert.match(result.stderr, /^CryptoBridge: [a-z ]+ failed/, args.join(' '));
    }
    assert.deepEqual(await readdir(root), ['package.json']);
  });
});

test('argument errors are short and name the unknown command safely', async () => {
  await project({}, async root => {
    const result = run(root, 'frob\u001b[31m' + 'x'.repeat(80));
    assert.equal(result.code, 2);
    assert.match(result.stderr, /^CryptoBridge: arguments or operation failed\.\nUnknown command: frob\\u001b/);
    assert.ok(result.stderr.includes('Run "cryptobridge --help" to see the commands.'));
    assert.ok(result.stderr.split('\n')[1].length <= 'Unknown command: '.length + 40);
    assert.doesNotMatch(result.stderr, /\x1b|Usage:/);
    assert.doesNotMatch(run(root, 'cbom').stderr, /Unknown command/);
    const help = run(root, '--help').stdout;
    assert.match(help, /explicit --policy file/);
    for (const option of ['--policy', '--strict', '--investigative', '--exclude', '--include-tests', '--no-include-tests',
      '--max-duration-ms', '--max-entries', '--max-enumerated-entries', '--max-operations', '--xml', '--include-locations',
      '--include-candidate-components', '--document-metadata', '--probe-suites', '--output', '--lang', '--version', '--help',
      'report', 'scan', 'check', 'plan', 'diff', 'cbom', 'lab', 'benchmark', 'capabilities']) assert.ok(help.includes(option), option);
    assert.ok(help.split('\n').every(line => line.length <= 90));
  });
});

test('two report runs in the same project give the same numbers', async () => {
  await project({ 'app.js': md5 }, async root => {
    const read = () => readFile(join(root, 'cryptobridge-report.html'), 'utf8');
    assert.equal(run(root, 'report', '--lang', 'en').code, 0);
    const first = numbers(await read());
    assert.equal(run(root, 'report', '--lang', 'en').code, 0);
    assert.deepEqual(numbers(await read()), first);
    assert.equal(first.length, 4);
    assert.doesNotMatch(await read(), /cryptobridge-report\.html/);
  });
});

test('report writes to --output and supports the three languages', async () => {
  await project({ 'app.js': md5 }, async root => {
    for (const lang of ['en', 'pt', 'es']) {
      const result = run(root, 'report', '.', '-o', 'out-' + lang + '.html', '--lang', lang);
      assert.equal(result.code, 0, result.stderr);
      const html = await readFile(join(root, 'out-' + lang + '.html'), 'utf8');
      assert.ok(html.includes('<html lang="' + (lang === 'pt' ? 'pt-BR' : lang) + '">'), lang);
    }
  });
});

test('the destination is replaced only when it is our report', async () => {
  const ours = '<!doctype html><meta name="generator" content="CryptoBridge report">one';
  await project({ 'foreign.html': 'keep me' }, async root => {
    const target = join(root, 'report.html');
    await writeReport(target, ours);
    await writeReport(target, ours + 'two');
    assert.equal(await readFile(target, 'utf8'), ours + 'two');
    await mkdir(join(root, 'folder'));
    for (const name of ['foreign.html', 'folder']) await assert.rejects(writeReport(join(root, name), ours), /CryptoBridge|regular file/);
    assert.equal(await readFile(join(root, 'foreign.html'), 'utf8'), 'keep me');
    const result = run(root, 'report', '-o', 'foreign.html');
    assert.equal(result.code, 2);
    assert.match(result.stderr, /^CryptoBridge: report output failed/);
    await assert.rejects(writeReport(join(root, 'no-such-dir', 'x.html'), ours));
    assert.deepEqual((await readdir(root)).sort(), ['folder', 'foreign.html', 'package.json', 'report.html']);
  });
});

test('a symbolic link destination is refused', async t => {
  const ours = '<meta name="generator" content="CryptoBridge report">';
  await project({ 'real.html': ours }, async root => {
    try {
      await symlink(join(root, 'real.html'), join(root, 'link.html'), 'file');
    } catch (error) {
      if (error.code === 'EPERM') return t.skip('symbolic links are not permitted');
      throw error;
    }
    await assert.rejects(writeReport(join(root, 'link.html'), ours + 'new'), /regular file/);
    assert.equal(await readFile(join(root, 'real.html'), 'utf8'), ours);
  });
});

test('a folder written as a path, or a leading option, means report', async () => {
  const absolute = tmpdir();
  for (const first of ['.', '..', './app', '../app', '.\\app', '..\\app', absolute, '--lang', '-o']) {
    assert.deepEqual(route([first, 'x']), ['report', first, 'x'], first);
  }
  for (const first of ['--help', '-h', '--version', '-v', 'scan', 'app']) assert.equal(route([first])[0], first);
  await project({ 'app.js': md5 }, async root => {
    for (const args of [['.'], [root], ['--lang', 'pt']]) {
      const result = run(root, ...args);
      assert.equal(result.code, 0, result.stderr);
      assert.equal(fileURLToPath(printedUrl(result.stdout)), join(root, 'cryptobridge-report.html'));
    }
  });
});

test('a wrong command suggests the close one', async () => {
  assert.deepEqual(['scna', 'chek', 'repor', 'frobnicate'].map(suggest), ['scan', 'check', 'report', undefined]);
  await project({}, async root => {
    assert.match(run(root, 'scna').stderr, /Unknown command: scna\nDid you mean "scan"\?/);
    assert.doesNotMatch(run(root, 'frobnicate').stderr, /Did you mean/);
  });
});

test('the destination is checked before the analysis', async () => {
  await project({ 'foreign.html': 'keep me' }, async root => {
    for (const output of ['foreign.html', join('no-such-dir', 'x.html')]) {
      // The folder to analyze does not exist either: only the destination error may appear.
      const result = run(root, 'report', 'nowhere', '-o', output);
      assert.equal(result.code, 2, output);
      assert.match(result.stderr, /^CryptoBridge: report output failed/, output);
      assert.doesNotMatch(result.stderr, /source analysis/);
    }
  });
});

test('the summary is spaced, and styled only with color', () => {
  const value = { operations: [], findings: [], semanticSkipped: [], skipped: [], lexicalSkipped: [],
    coverage: { truncated: false }, scopeExclusions: [], unsupportedFiles: [], inventory: { warnings: [] } };
  const options = { lang: 'en', project: 'p', path: join(tmpdir(), 'r.html'), version: '0' };
  const plain = summaryLines(value, options);
  assert.deepEqual([2, 4, 8].map(index => plain[index]), ['', '', '']);
  assert.ok(plain.length <= 24);
  assert.doesNotMatch(plain.join('\n'), /\x1b/);
  const color = summaryLines(value, { ...options, color: true });
  assert.equal(color[0], '\x1b[1mCryptoBridge 0\x1b[0m');
  assert.ok(color[3].startsWith('\x1b[1m'));
  assert.equal(color.filter(line => line.startsWith('\x1b[90m')).length, 2);
});

test('the saved report does not change scan, check or plan', async () => {
  const files = { 'app.js': 'export const value = 1;', 'policy.json': '{"version":"t","statuses":{}}' };
  await project(files, async root => {
    const before = run(root, 'check', '.', '--policy', 'policy.json');
    assert.equal(before.code, 0, before.stdout);
    for (const lang of ['en', 'pt', 'es']) {
      assert.equal(run(root, 'report', '--lang', lang).code, 0);
      for (const args of [['check', '.', '--policy', 'policy.json'], ['scan', '.'], ['plan', '.']]) {
        const result = run(root, ...args);
        assert.equal(result.code, 0, lang + ' ' + args[0]);
        assert.ok(JSON.parse(result.stdout).scopeExclusions.some(item =>
          item.path === 'cryptobridge-report.html' && item.reason === 'explicit'));
      }
    }
  });
});

test('any other HTML with that name is analyzed as before', async t => {
  const analyzed = root => JSON.parse(run(root, 'scan', '.').stdout).unsupportedFiles.map(item => item.file).filter(file => file.endsWith('.html'));
  await project({ 'app.js': 'export const value = 1;', 'policy.json': '{"version":"t","statuses":{}}' }, async root => {
    const target = join(root, 'cryptobridge-report.html');
    assert.equal(run(root, 'report').code, 0);
    const ours = await readFile(target);
    assert.equal(await isSavedReport(target), true);
    const altered = Buffer.from(ours);
    altered[reportPrefix('en').length - 2] ^= 1;
    for (const content of [altered, '<!doctype html><p>mine</p>', ' ' + ours.toString()]) {
      await writeFile(target, content);
      assert.equal(await isSavedReport(target), false);
      assert.deepEqual(analyzed(root), ['cryptobridge-report.html']);
      assert.equal(run(root, 'check', '.', '--policy', 'policy.json').code, 2);
    }
    await mkdir(join(root, 'sub'));
    await writeFile(join(root, 'sub', 'cryptobridge-report.html'), ours);
    await writeFile(target, ours);
    assert.deepEqual(analyzed(root), ['sub/cryptobridge-report.html']);
    await rm(target);
    try {
      await symlink(join(root, 'sub', 'cryptobridge-report.html'), target, 'file');
    } catch (error) {
      if (error.code === 'EPERM') return t.skip('symbolic links are not permitted');
      throw error;
    }
    assert.equal(await isSavedReport(target), false);
  });
});

test('a missing folder is explained without echoing any path', async () => {
  await project({ 'app.js': md5, 'taken.html': 'mine' }, async root => {
    const missing = run(root, './private-missing-directory');
    assert.equal(missing.code, 2);
    assert.match(missing.stderr, /source analysis failed \(ENOENT\)/);
    assert.match(missing.stderr, /Folder not found/);
    // Automation reads these messages: scan keeps the exact text of earlier versions.
    assert.equal(run(root, 'scan', './private-missing-directory').stderr, 'CryptoBridge: source analysis failed (ENOENT).\n');
    const output = run(root, 'report', '-o', 'private-missing-directory/a.html');
    assert.equal(output.code, 2);
    assert.match(output.stderr, /folder for the report was not found/);
    const taken = run(root, 'report', '-o', 'taken.html');
    assert.equal(taken.code, 2);
    assert.match(taken.stderr, /not created by CryptoBridge/);
    for (const { stderr } of [missing, output, taken]) {
      assert.ok(!stderr.includes(root) && !stderr.includes('private-missing-directory') && !stderr.includes('taken.html'), stderr);
    }
    assert.equal(await readFile(join(root, 'taken.html'), 'utf8'), 'mine');
  });
});

test('an earlier saved report does not count as unread in a report with another name', async () => {
  await project({ 'app.js': md5 }, async root => {
    assert.equal(run(root).code, 0);
    assert.equal(run(root, '-o', 'other.html').code, 0);
    const first = await readFile(join(root, 'cryptobridge-report.html'), 'utf8');
    assert.deepEqual(numbers(await readFile(join(root, 'other.html'), 'utf8')), numbers(first));
  });
});

test('a folder or a dangling link is never taken as the report destination', async t => {
  await project({ 'app.js': md5 }, async root => {
    await mkdir(join(root, 'folder.html'));
    const folder = run(root, 'report', '-o', 'folder.html');
    assert.equal(folder.code, 2);
    assert.match(folder.stderr, /not a regular file/);
    try {
      await symlink(join(root, 'absent.html'), join(root, 'link.html'), 'file');
    } catch (error) {
      if (error.code === 'EPERM') return t.skip('symbolic links are not permitted');
      throw error;
    }
    const link = run(root, 'report', '-o', 'link.html');
    assert.equal(link.code, 2);
    assert.match(link.stderr, /not a regular file/);
  });
});

test('the report warns when a branch may use an algorithm the policy blocks', async () => {
  await project({ 'app.js': "import { createHash } from 'node:crypto';\nlet name;\nif (process.argv[2]) name = 'md5'; else name = 'sha256';\ncreateHash(name);\n",
    'policy.json': '{"version":"t","statuses":{"MD5":"blocked"}}' }, async root => {
    const check = JSON.parse(run(root, 'check', '.', '--policy', 'policy.json').stdout);
    assert.equal(check.possibleBlockedOperations.length, 1);
    assert.equal(run(root, 'report', '.', '--policy', 'policy.json', '--lang', 'en').code, 0);
    const html = await readFile(join(root, 'cryptobridge-report.html'), 'utf8');
    assert.match(html, /Possibly blocked by the policy: 1\./);
    assert.match(html, /app\.js:4/);
  });
});
