import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const cli = fileURLToPath(new URL('../packages/cli/index.js', import.meta.url));
const [timeoutText, outputText, heapText, ...args] = process.argv.slice(2);
const timeout = Number(timeoutText);
const maxBuffer = Number(outputText);
const heap = Number(heapText);
if (!Number.isSafeInteger(timeout) || timeout < 1 || timeout > 180000 ||
    !Number.isSafeInteger(maxBuffer) || maxBuffer < 256 || maxBuffer > 64 * 1024 * 1024 ||
    !Number.isSafeInteger(heap) || heap < 64 || heap > 2048 || !args.length) {
  console.error('Usage: isolated-check.js timeout-ms output-bytes heap-MiB directory --policy file [check options]');
  process.exitCode = 3;
} else {
  const env = { ...process.env };
  delete env.NODE_OPTIONS;
  delete env.NODE_PATH;
  const result = spawnSync(process.execPath, ['--max-old-space-size=' + heap, cli, 'check', ...args], {
    env, encoding: 'utf8', timeout, maxBuffer, killSignal: 'SIGKILL', windowsHide: true
  });
  if (result.error || result.signal || ![0, 1, 2, 3].includes(result.status)) {
    const reason = result.error?.code === 'ETIMEDOUT' ? 'time-limit'
      : result.error?.code === 'ENOBUFS' ? 'output-limit' : 'child-failure';
    console.error('CryptoBridge isolated check: ' + reason + '. No complete report.');
    process.exitCode = 3;
  } else {
    process.stdout.write(result.stdout);
    process.stderr.write(result.stderr);
    process.exitCode = result.status;
  }
}
