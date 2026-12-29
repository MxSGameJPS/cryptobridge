import { performance } from 'node:perf_hooks';
import { translator } from '../reports/html-text.js';

const width = 20;
const interval = 100;

export function unicodeTerminal(env, platform = process.platform) {
  return env.TERM !== 'dumb' && !(platform === 'win32' && !env.WT_SESSION && !env.TERM_PROGRAM);
}

// EN: One line on stderr, redrawn only when progress arrives: no timer, no signal handler, no hidden cursor.
// ES: Una línea en stderr, redibujada solo cuando llega progreso: sin temporizador ni manejador de señales.
// PT: Uma linha em stderr, redesenhada só quando chega progresso: sem temporizador nem tratador de sinal.
export function createProgress({ output, isTTY, env, lang, platform, now = () => performance.now() }) {
  if (!isTTY || env.CI !== undefined) return undefined;
  const t = translator(lang);
  const [full, empty] = unicodeTerminal(env, platform) ? ['\u2588', '\u2591'] : ['#', '-'];
  let drawn = 0;
  let last = -Infinity;
  let current;
  let percent = 0;
  // Spaces erase the rest of the line, so no escape code reaches a simple terminal.
  function write(text, phase) {
    const time = now();
    if (phase === current && time - last < interval) return;
    current = phase;
    last = time;
    const line = text.slice(0, Math.max(1, (output.columns || 80) - 1));
    output.write('\r' + line.padEnd(drawn));
    drawn = line.length;
  }
  return {
    update({ phase, done, total }) {
      if (phase !== 'analyze') return write(t('progRead') + '  ' + done, phase);
      // The last file is not the end: the sources are checked again before the report is written.
      if (done >= total) return write(t('progFinish'), 'finish');
      percent = Math.max(percent, Math.min(100, Math.floor(done / total * 100) || 0));
      const filled = Math.floor(percent * width / 100);
      write(t('progAnalyze') + '  [' + full.repeat(filled) + empty.repeat(width - filled) + ']  ' +
        percent + '%  ' + done + '/' + total, phase);
    },
    finish() {
      write(t('progFinish'), 'finish');
    },
    clear() {
      if (drawn) output.write('\r' + ' '.repeat(drawn) + '\r');
      drawn = 0;
    }
  };
}
