import { TextDecoder } from 'node:util';
import { rpcError } from './protocol.js';

const frameLimit = 16 * 1024;
const responseLimit = 16 * 1024;
const sessionLimit = 256;

function parseFrame(bytes) {
  try {
    return { value: JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes)) };
  } catch {
    return { error: rpcError(null, -32700) };
  }
}

async function writeResponse(output, response) {
  if (response === undefined) return;
  const line = JSON.stringify(response) + '\n';
  if (Buffer.byteLength(line, 'utf8') > responseLimit) throw new Error('Response limit');
  await new Promise((resolve, reject) => output.write(line, error => error ? reject(error) : resolve()));
}

export async function serveReportProtocol(input, output, dispatch) {
  let pending = Buffer.alloc(0);
  let frames = 0;
  for await (const raw of input) {
    const chunk = Buffer.isBuffer(raw) ? raw : Buffer.from(raw);
    let start = 0;
    while (start < chunk.length) {
      const newline = chunk.indexOf(10, start);
      const end = newline < 0 ? chunk.length : newline;
      const length = end - start;
      if (pending.length + length > frameLimit) throw new Error('Frame limit');
      pending = Buffer.concat([pending, chunk.subarray(start, end)]);
      if (newline < 0) break;
      if (++frames > sessionLimit) throw new Error('Session limit');
      const parsed = parseFrame(pending);
      pending = Buffer.alloc(0);
      await writeResponse(output, parsed.error ?? await dispatch(parsed.value));
      start = newline + 1;
    }
  }
  if (pending.length) throw new Error('Incomplete frame');
}
