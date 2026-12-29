import { emitKeypressEvents } from 'node:readline';
import { readdir, stat } from 'node:fs/promises';
import { join, resolve } from 'node:path';
import { attentionGroups, gapText, isTest, location, reasonFor, reportView, visibleText } from '../reports/html.js';
import { translator } from '../reports/html-text.js';
import { locationBlock } from './summary.js';
import { unicodeTerminal } from './progress.js';

const pageSize = 15;
const sourceName = /^package\.json$|\.(?:js|jsx|mjs|cjs|ts|tsx|mts|cts)$/i;
export const escaped = -1;
export const interrupted = -2;

// Only the root and its first folders are looked at; a read error counts as a project, so the analysis reports it.
export async function hasProject(root) {
  const found = entries => entries.some(entry => entry.isFile() && sourceName.test(entry.name));
  try {
    const entries = await readdir(root, { withFileTypes: true });
    if (found(entries)) return true;
    const folders = entries.filter(entry => entry.isDirectory() && !['node_modules', '.git'].includes(entry.name));
    for (const folder of folders.slice(0, 200)) {
      if (found(await readdir(join(root, folder.name), { withFileTypes: true }))) return true;
    }
    return false;
  } catch {
    return true;
  }
}

// A folder dragged into the terminal often arrives between quotes.
export function typedPath(text, { cwd, home }) {
  const value = text.trim().replace(/^(["'])(.*)\1$/, '$2');
  if (!value) return undefined;
  return /^~(?:$|[\\/])/.test(value) ? join(home, value.slice(1)) : resolve(cwd, value);
}

// EN: Raw mode, the cursor and the input are always given back, even after an error, so the process can end.
// ES: El modo raw, el cursor y la entrada se devuelven siempre, incluso tras un error.
// PT: O modo raw, o cursor e a entrada são sempre devolvidos, mesmo após um erro.
async function readKeys(input, output, start, handle) {
  emitKeypressEvents(input);
  let listener;
  let ended;
  try {
    input.setRawMode(true);
    return await new Promise((done, fail) => {
      listener = (text, key = {}) => {
        try {
          const result = key.ctrl && key.name === 'c' ? interrupted
            : key.name === 'escape' ? escaped : handle(text, key);
          if (result !== undefined) done(result);
        } catch (error) {
          fail(error);
        }
      };
      ended = () => done(escaped);
      input.on('keypress', listener);
      input.once('end', ended);
      input.resume();
      start();
    });
  } finally {
    input.off('keypress', listener);
    input.off('end', ended);
    input.setRawMode(false);
    input.pause();
    output.write('\x1b[?25h');
  }
}

const cut = (text, output) => text.slice(0, Math.max(1, (output.columns || 80) - 1));

export async function select(title, labels, { input, output, env }) {
  const pointer = unicodeTerminal(env) ? '\u276f' : '>';
  const color = env.NO_COLOR === undefined;
  let current = 0;
  let drawn = false;
  function draw() {
    const rows = labels.map((label, index) => {
      const row = cut((index === current ? pointer + ' ' : '  ') + (index + 1) + '. ' + label, output);
      return index === current && color ? '\x1b[36m' + row + '\x1b[0m' : row;
    });
    output.write((drawn ? '\x1b[' + rows.length + 'A' : '\n' + cut(title, output) + '\n') +
      rows.map(row => '\r' + row + '\x1b[K\n').join(''));
    drawn = true;
  }
  const choice = await readKeys(input, output, () => {
    output.write('\x1b[?25l');
    draw();
  }, (text, key) => {
    if (key.name === 'return' || key.name === 'enter') return current;
    const number = /^[1-9]$/.test(text ?? '') ? Number(text) - 1 : -1;
    if (number >= 0 && number < labels.length) return number;
    const step = key.name === 'up' || key.name === 'k' ? -1 : key.name === 'down' || key.name === 'j' ? 1 : 0;
    if (step) {
      current = (current + step + labels.length) % labels.length;
      draw();
    }
  });
  // The menu is erased and only the choice stays on screen.
  output.write('\x1b[' + (labels.length + 2) + 'A\r\x1b[J' +
    (choice >= 0 ? cut(title + ' ' + labels[choice], output) + '\n' : ''));
  return choice;
}

async function ask(label, { input, output }) {
  let value = '';
  const draw = () => {
    const room = Math.max(1, (output.columns || 80) - label.length - 2);
    output.write('\r' + label + ' ' + visibleText(value).slice(-room) + '\x1b[K');
  };
  const result = await readKeys(input, output, draw, (text, key) => {
    if (key.name === 'return' || key.name === 'enter') return value;
    if (key.name === 'backspace') value = [...value].slice(0, -1).join('');
    else if (text && !key.ctrl && !key.meta && text >= ' ') value += text;
    else return undefined;
    draw();
  });
  output.write('\n');
  return result;
}

function attentionRows(view, t) {
  return attentionGroups(view, t).flatMap(({ name, items }) => {
    const heading = [name, '  ' + reasonFor(items[0], t)];
    return [...items.filter(item => !isTest(item)), ...items.filter(isTest)]
      .map(item => ({ heading, text: location(item) + (isTest(item) ? ' (' + t('test') + ')' : '') }));
  });
}

function unreadRows(view, t) {
  return view.gaps.flatMap(group => {
    const { title, text } = gapText(group, t);
    const heading = [title + ' (' + group.code + ')', ...(text ? ['  ' + text] : []),
      ...(group.libraries.size ? ['  ' + t('libraries') + ': ' + [...group.libraries].join(', ')] : [])];
    const files = group.key === 'configuration' ? [] : [...group.files];
    return (files.length ? files : ['']).map(file => ({ heading,
      text: file === 'No root package.json' ? t('noManifest') : file }));
  });
}

// Returns false when the reader pressed Ctrl+C.
async function pages(rows, t, io) {
  for (let start = 0; start < rows.length; start += pageSize) {
    let heading;
    for (const row of rows.slice(start, start + pageSize)) {
      if (row.heading !== heading) io.output.write('\n' + row.heading.map(visibleText).join('\n') + '\n');
      heading = row.heading;
      if (row.text) io.output.write('    ' + visibleText(row.text) + '\n');
    }
    if (start + pageSize >= rows.length) break;
    const choice = await select(t('menuList'), [t('menuMore'), t('menuBack')], io);
    if (choice !== 0) return choice !== interrupted;
  }
  return true;
}

// EN: produce(folder) analyzes one folder, prints its summary and returns it, or returns undefined after an error.
// ES: produce(carpeta) analiza una carpeta, imprime su resumen y lo devuelve; tras un error devuelve undefined.
// PT: produce(pasta) analisa uma pasta, imprime o resumo e o devolve; depois de um erro devolve undefined.
export async function session({ input, output, env, lang, cwd, home, produce }) {
  const io = { input, output, env };
  const t = translator(lang);
  let result;
  if (await hasProject(cwd)) {
    result = await produce(cwd);
    if (!result) return 2;
  }
  let choice;
  while (choice !== 'quit') {
    const view = result && reportView(result.report, result.ownOutput);
    const actions = !view ? ['menuOther', 'menuAnyway'] : [
      ...(view.attention.length ? ['menuAttention'] : []),
      ...(view.gaps.some(group => group.key !== 'configuration') ? ['menuUnread'] : []),
      'menuOther'];
    actions.push('menuQuit');
    const index = await select(t(view ? 'menuWhat' : 'menuNoProject'), actions.map(key => t(key)), io);
    if (index === interrupted) break;
    choice = index < 0 || actions[index] === 'menuQuit' ? 'quit' : actions[index];
    if (choice === 'menuAttention' || choice === 'menuUnread') {
      const rows = choice === 'menuAttention' ? attentionRows(view, t) : unreadRows(view, t);
      if (!await pages(rows, t, io)) break;
    } else if (choice === 'menuAnyway') {
      result = await produce(cwd) ?? result;
    } else if (choice === 'menuOther') {
      const typed = await ask(t('menuPath'), io);
      if (typed === interrupted) break;
      const folder = typed === escaped ? undefined : typedPath(typed, { cwd, home });
      if (!folder) continue;
      if ((await stat(folder).catch(() => undefined))?.isDirectory()) result = await produce(folder) ?? result;
      else output.write(t('menuNotFound') + '\n');
    }
  }
  // The address is printed again so it stays the last text on screen.
  if (result) output.write(locationBlock(result.destination, lang, output.isTTY).join('\n') + '\n');
  return choice === 'quit' ? 0 : 130;
}
