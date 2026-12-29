import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdir, mkdtemp, readFile, readdir, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { PassThrough } from 'node:stream';
import { pathToFileURL, fileURLToPath } from 'node:url';
import test from 'node:test';
import { createProgress } from '../packages/cli/progress.js';
import { escaped, hasProject, interrupted, select, session, typedPath } from '../packages/cli/prompt.js';
import { scan } from '../packages/scanner/index.js';

const cli = fileURLToPath(new URL('../packages/cli/index.js', import.meta.url));
const up = '\x1b[A';
const down = '\x1b[B';
const enter = '\r';
const esc = '\x1b';
const ctrlC = '\x03';

async function folder(t, files = {}) {
  const root = await mkdtemp(join(tmpdir(), 'cb-term-'));
  t.after(() => rm(root, { recursive: true, force: true }));
  for (const [name, body] of Object.entries(files)) {
    await mkdir(resolve(root, name, '..'), { recursive: true });
    await writeFile(join(root, name), body);
  }
  return root;
}

// A fake terminal: every time the program starts waiting for keys, the next scripted answer is typed.
function terminal(answers = [], columns = 100) {
  const input = new PassThrough();
  const output = { isTTY: true, columns, text: '', write(chunk) { this.text += chunk; return true; } };
  const raw = [];
  input.setRawMode = value => {
    raw.push(value);
    if (!value) return;
    const answer = answers.shift() ?? esc;
    setImmediate(() => input.write(answer));
  };
  return { input, output, raw };
}

const plain = text => text.replace(/\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)/g, '').replace(/\x1b\[[0-9;?]*[A-Za-z]/g, '');

function sink() {
  const writes = [];
  return { columns: 80, writes, write(chunk) { writes.push(chunk); return true; } };
}

test('nothing is drawn outside a terminal or in CI', () => {
  const output = sink();
  assert.equal(createProgress({ output, isTTY: false, env: {}, lang: 'en' }), undefined);
  assert.equal(createProgress({ output, isTTY: undefined, env: {}, lang: 'en' }), undefined);
  for (const CI of ['true', '1', '']) assert.equal(createProgress({ output, isTTY: true, env: { CI }, lang: 'en' }), undefined);
  assert.deepEqual(output.writes, []);
});

test('the percentage is measured, never goes back, the last file is not the end, and the line is erased', () => {
  const output = sink();
  let time = 0;
  const bar = createProgress({ output, isTTY: true, env: {}, lang: 'en', platform: 'linux', now: () => (time += 200) });
  bar.update({ phase: 'read', done: 3 });
  for (const [done, total] of [[1, 4], [3, 4], [2, 4], [4, 4], [9, 4]]) bar.update({ phase: 'analyze', done, total });
  bar.finish();
  bar.clear();
  assert.match(output.writes[0], /^\rReading files {2}3 *$/);
  assert.match(output.writes[1], /^\rAnalyzing {2}\[\u2588{5}\u2591{15}\] {2}25% {2}1\/4 *$/);
  const percents = output.writes.flatMap(line => [...line.matchAll(/(\d+)%/g)].map(found => Number(found[1])));
  assert.deepEqual(percents, [25, 75, 75]);
  assert.match(output.writes.at(-2), /^\rFinishing *$/);
  assert.match(output.writes.at(-1), /^\r +\r$/);
  assert.doesNotMatch(output.writes.join(''), /\n|\x1b/);
});

test('redraws are limited, fit the width and use ASCII on a simple terminal', () => {
  for (const [platform, env] of [['win32', {}], ['linux', { TERM: 'dumb' }]]) {
    const output = sink();
    output.columns = 30;
    let time = 0;
    const bar = createProgress({ output, isTTY: true, env, lang: 'pt', platform, now: () => time });
    for (let done = 1; done <= 50; done++) {
      time += 10;
      bar.update({ phase: 'analyze', done, total: 50 });
    }
    assert.ok(output.writes.length <= 6, String(output.writes.length));
    for (const line of output.writes) assert.ok(line.length - 1 <= 29);
    assert.match(output.writes.join(''), /#/);
    assert.doesNotMatch(output.writes.join(''), /[\u2588\u2591]/);
  }
  const output = sink();
  createProgress({ output, isTTY: true, env: { WT_SESSION: 'a' }, lang: 'es', platform: 'win32' })
    .update({ phase: 'analyze', done: 19, total: 20 });
  assert.match(output.writes[0], /Analizando.*\u2588{19}\u2591.*95%/);
});

test('progress only observes the scan, even when the callback fails', async t => {
  const root = await folder(t, {
    'a.js': "import { createHash } from 'node:crypto';\ncreateHash('md5');\n",
    'b.ts': 'export const b = 1;\n', 'c.js': 'function (', 'test/d.js': "'sha1';\n"
  });
  const events = [];
  const without = await scan(root);
  const observed = await scan(root, { onProgress: event => events.push(event) });
  const thrown = await scan(root, { onProgress: () => { throw new Error('broken observer'); } });
  const rejected = await scan(root, { onProgress: async () => { throw new Error('broken observer'); } });
  for (const other of [observed, thrown, rejected]) assert.deepEqual(other, without);
  const read = events.filter(event => event.phase === 'read');
  const analyzed = events.filter(event => event.phase === 'analyze');
  assert.deepEqual(read.map(event => event.done), Array.from({ length: without.coverage.filesRead }, (_, i) => i + 1));
  assert.ok(analyzed.length > 0);
  assert.deepEqual(analyzed.map(event => event.done), Array.from({ length: analyzed[0].total }, (_, i) => i + 1));
  assert.equal(analyzed.at(-1).done, analyzed.at(-1).total);
  await assert.rejects(scan(root, { onProgress: 'yes' }), /onProgress/);
});

test('report draws no progress when its output is not a terminal', async t => {
  const root = await folder(t, { 'a.js': 'export const a = 1;\n' });
  const result = spawnSync(process.execPath, [cli, 'report', root, '-o', join(root, 'out.html')], { cwd: root, encoding: 'utf8' });
  assert.equal(result.status, 0);
  assert.equal(result.stderr, '');
  assert.doesNotMatch(result.stdout, /Reading files|Analyzing|What now/);
});

test('arrows, j and k, numbers, Enter, Esc and Ctrl+C choose in the menu', async () => {
  const cases = [[enter, 0], [down + enter, 1], [up + enter, 2], ['j' + 'j' + enter, 2], ['k' + enter, 2],
    ['2', 1], ['9' + enter, 0], [ctrlC, interrupted]];
  for (const [keys, expected] of cases) {
    const fake = terminal([keys]);
    assert.equal(await select('Pick', ['a', 'b', 'c'], { ...fake, env: {} }), expected, JSON.stringify(keys));
    assert.deepEqual(fake.raw, [true, false]);
    assert.ok(fake.input.isPaused());
    assert.match(fake.output.text, /\x1b\[\?25l[\s\S]*\x1b\[\?25h/);
    assert.equal(fake.input.listenerCount('keypress'), 0);
  }
  const fake = terminal([esc]);
  assert.equal(await select('Pick', ['a'], { ...fake, env: { NO_COLOR: '1' } }), escaped);
  assert.doesNotMatch(fake.output.text, /\x1b\[36m/);
});

test('raw mode is undone when drawing fails, and long lines are cut', async () => {
  const fake = terminal([], 12);
  let failed = false;
  fake.output.write = chunk => {
    fake.output.text += chunk;
    if (!failed && chunk.includes('1. ')) {
      failed = true;
      throw new Error('broken pipe');
    }
  };
  await assert.rejects(select('Pick', ['a'], { ...fake, env: {} }), /broken pipe/);
  assert.deepEqual(fake.raw, [true, false]);
  assert.ok(fake.input.isPaused());
  const narrow = terminal([enter], 12);
  await select('A very long question', ['A very long answer'], { ...narrow, env: { NO_COLOR: '' } });
  for (const line of plain(narrow.output.text).split(/[\r\n]+/)) assert.ok(line.length <= 11, line);
});

test('typed paths accept quotes, the home sign and relative folders', () => {
  const at = { cwd: resolve('base'), home: resolve('home') };
  assert.equal(typedPath('  "app dir" ', at), resolve('base', 'app dir'));
  assert.equal(typedPath("'app'", at), resolve('base', 'app'));
  assert.equal(typedPath('~', at), at.home);
  assert.equal(typedPath('~/app', at), join(at.home, 'app'));
  assert.equal(typedPath('   ', at), undefined);
  assert.equal(typedPath('""', at), undefined);
});

test('only the root and its first folders decide whether there is a project', async t => {
  assert.equal(await hasProject(await folder(t)), false);
  assert.equal(await hasProject(await folder(t, { 'note.txt': 'x', 'a/b/deep.js': 'x', 'node_modules/x.js': 'x' })), false);
  assert.equal(await hasProject(await folder(t, { 'package.json': '{}' })), true);
  assert.equal(await hasProject(await folder(t, { 'src/main.ts': 'x' })), true);
  assert.equal(await hasProject(join(await folder(t), 'missing')), true);
});

function result(dir, operations = [], skipped = []) {
  return { destination: join(dir, 'cryptobridge-report.html'), ownOutput: 'cryptobridge-report.html', report: {
    operations, skipped, semanticSkipped: [], lexicalSkipped: [], findings: [], coverage: { truncated: false }, scopeExclusions: [],
    unsupportedFiles: [], inventory: { dependencies: [], skipped: [] }
  } };
}

async function run(t, answers, { files = { 'a.js': '1' }, produce, env = {} } = {}) {
  const cwd = await folder(t, files);
  const fake = terminal(answers);
  const calls = [];
  const code = await session({ ...fake, env, lang: 'en', cwd, home: cwd,
    produce: async dir => {
      calls.push(dir);
      return produce ? produce(dir, calls.length) : result(dir);
    } });
  assert.ok(fake.input.isPaused() || fake.raw.length === 0);
  return { ...fake, code, calls, cwd, shown: plain(fake.output.text) };
}

const weak = (file, line) => ({ status: 'review', algorithm: 'md5', file, line, column: 1, purpose: 'hash' });

test('the menu lists attention points and unread files in pages, with project text cleaned', async t => {
  const operations = Array.from({ length: 20 }, (_, i) => weak('src/f' + i + '\x1b[31m.js', i + 1));
  const skipped = ['big\x07.js'];
  const session1 = await run(t, ['1', '1', '2', '4'], { produce: dir => result(dir, operations, skipped) });
  assert.equal(session1.code, 0);
  assert.equal((session1.shown.match(/^ {4}src\/f/gm) ?? []).length, 20);
  assert.match(session1.shown, /md5[\s\S]*src\/f0.*:1/);
  assert.match(session1.shown, /List More/);
  assert.match(session1.shown, /\(not-read\)[\s\S]*big\\u0007\.js/);
  assert.doesNotMatch(session1.output.text, /\x07\.js|\x1b\[31m/);
});

test('options without content are not offered, and the report address is the last text', async t => {
  const session1 = await run(t, [down + enter]);
  assert.equal(session1.code, 0);
  assert.doesNotMatch(session1.shown, /need attention|was not read/);
  assert.match(session1.shown, /1\. Analyze another folder/);
  const last = session1.shown.trimEnd().split('\n').slice(-4).join('\n');
  assert.match(last, /file:\/\//);
  assert.ok(last.includes(pathToFileURL(join(session1.cwd, 'cryptobridge-report.html')).href));
});

test('another folder is analyzed there; a missing one returns to the menu', async t => {
  const other = await folder(t, { 'b.js': '1' });
  const session1 = await run(t, ['1', join(other, 'nope') + enter, '1', enter, '1', '"' + other + '"' + enter, '2']);
  assert.equal(session1.code, 0);
  assert.deepEqual(session1.calls, [session1.cwd, other]);
  assert.match(session1.shown, /Folder not found\. Check the path you typed\./);
  assert.ok(session1.shown.trimEnd().includes(pathToFileURL(join(other, 'cryptobridge-report.html')).href));
  const failing = await run(t, ['1', other + enter, '2'], { produce: (dir, n) => n === 1 ? result(dir) : undefined });
  assert.equal(failing.code, 0);
  assert.ok(failing.shown.trimEnd().includes(pathToFileURL(join(failing.cwd, 'cryptobridge-report.html')).href));
});

test('a folder without project is asked about before any analysis', async t => {
  const quit = await run(t, ['3'], { files: {} });
  assert.equal(quit.code, 0);
  assert.deepEqual(quit.calls, []);
  assert.match(quit.shown, /No project found in this folder\./);
  const anyway = await run(t, ['2', '2'], { files: {} });
  assert.deepEqual(anyway.calls, [anyway.cwd]);
  const cancelled = await run(t, [ctrlC], { files: {} });
  assert.equal(cancelled.code, 130);
});

test('Ctrl+C leaves with 130 from the menu and the path question; a first failure returns 2', async t => {
  assert.equal((await run(t, [ctrlC])).code, 130);
  assert.equal((await run(t, ['1', 'ab' + ctrlC])).code, 130);
  assert.equal((await run(t, ['1', esc, '2'])).code, 0);
  const failed = await run(t, [], { produce: () => undefined });
  assert.equal(failed.code, 2);
  assert.equal(failed.output.text, '');
});

// The real command, with its terminal faked before it loads: it must answer, write and end by itself.
test('the bare command asks on a terminal, ends by itself and never asks in CI', async t => {
  const root = await folder(t, { 'a.js': 'export const a = 1;\n' });
  const hook = join(await folder(t), 'tty.mjs');
  await writeFile(hook, "process.stdin.isTTY = true;\nprocess.stdout.isTTY = true;\nprocess.stderr.isTTY = true;\n" +
    "process.stdin.setRawMode = value => { if (value) setImmediate(() => process.stdin.push('\\u0003')); };\n");
  const { CI, ...env } = process.env;
  const start = extra => spawnSync(process.execPath, ['--import', pathToFileURL(hook).href, cli], {
    cwd: root, encoding: 'utf8', timeout: 60000, input: '', env: { ...env, ...extra } });
  const asked = start({});
  assert.equal(asked.signal, null);
  assert.equal(asked.status, 130, asked.stderr);
  assert.match(plain(asked.stdout), /Quit|Sair|Salir/);
  assert.match(asked.stderr, /\r/);
  assert.match(plain(asked.stdout).trimEnd().split('\n').slice(-4).join('\n'), /file:\/\//);
  assert.deepEqual((await readdir(root)).sort(), ['a.js', 'cryptobridge-report.html']);
  assert.match(await readFile(join(root, 'cryptobridge-report.html'), 'utf8'), /<!doctype html>/i);
  const robot = start({ CI: 'true' });
  assert.equal(robot.status, 0, robot.stderr);
  assert.equal(robot.stderr, '');
  assert.doesNotMatch(plain(robot.stdout), /\u276f|> 1\./);
});
