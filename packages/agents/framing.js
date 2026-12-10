import { TextDecoder } from 'node:util';
import { rpcError, isReportRequest, requestIdentity } from './protocol.js';
import { hasModernEnvelope, inspectModernParams } from './modern.js';

const frameLimit = 16 * 1024;
const discardLimit = 64 * 1024;
const responseLimit = 16 * 1024;
const sessionLimit = 256;
const queueLimit = 16;

function parseFrame(bytes) {
  try {
    return { value: JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes)) };
  } catch {
    return { error: rpcError(null, -32700) };
  }
}

function cancellationId(message) {
  if (!message || message.jsonrpc !== '2.0' || message.method !== 'notifications/cancelled' ||
      Object.hasOwn(message, 'id') || !message.params || Array.isArray(message.params) ||
      typeof message.params !== 'object' ||
      !Object.keys(message).every(key => ['jsonrpc', 'method', 'params'].includes(key)) ||
      !Object.keys(message.params).every(key => ['requestId', 'reason', '_meta'].includes(key))) return undefined;
  const { requestId, reason, _meta } = message.params;
  if (_meta !== undefined && (!_meta || typeof _meta !== 'object' || Array.isArray(_meta))) return undefined;
  if (hasModernEnvelope(message.params) && inspectModernParams(message.params).status !== 'valid') return undefined;
  if (reason !== undefined && typeof reason !== 'string') return undefined;
  if (Number.isSafeInteger(requestId) || typeof requestId === 'string' && requestId.length > 0 &&
      requestId.length <= 128 && !/[\x00-\x1f\x7f]/.test(requestId)) return requestId;
  return undefined;
}

function cancellable(job, id, notification) {
  return job?.cancellationEligible === true && job.value.id === id &&
    isReportRequest(job.value) &&
    (!hasModernEnvelope(notification.params) || inspectModernParams(job.value.params).status === 'valid');
}

function duration(value, maximum) {
  if (!Number.isSafeInteger(value) || value < 1 || value > maximum) throw new TypeError('Invalid transport deadline');
  return value;
}

async function writeResponse(output, response, signal) {
  if (response === undefined || signal.aborted) return;
  const line = JSON.stringify(response) + '\n';
  if (Buffer.byteLength(line, 'utf8') > responseLimit) throw new Error('Response limit');
  await new Promise((resolve, reject) => {
    const abort = () => {
      signal.removeEventListener('abort', abort);
      reject(new Error('Transport stopped'));
    };
    signal.addEventListener('abort', abort, { once: true });
    try {
      output.write(line, error => {
        signal.removeEventListener('abort', abort);
        if (error) reject(error);
        else resolve();
      });
    } catch (error) {
      signal.removeEventListener('abort', abort);
      reject(error);
    }
  });
}

export async function serveReportProtocol(input, output, dispatch, options = {}) {
  const idleTimeoutMs = duration(options.idleTimeoutMs ?? 60000, 300000);
  const sessionTimeoutMs = duration(options.sessionTimeoutMs ?? 600000, 3600000);
  const session = new AbortController();
  const pending = Buffer.alloc(frameLimit);
  let pendingLength = 0;
  let discardedLength = 0;
  let recoveredOversize = false;
  let frames = 0;
  const queue = [];
  const admittedIds = new Set();
  let active;
  let processing;
  let failure;
  let idleTimer;
  let writing = false;
  let ended = false;

  function stop(error) {
    if (failure) return;
    failure = error;
    session.abort();
    active?.controller.abort();
    queue.length = 0;
    clearTimeout(idleTimer);
    input.destroy();
    if (writing) output.destroy();
  }

  function idle() {
    clearTimeout(idleTimer);
    if (!ended && !failure && !active && queue.length === 0) {
      idleTimer = setTimeout(() => stop(new Error('Idle deadline')), idleTimeoutMs);
    }
  }

  async function drain() {
    while (!failure && queue.length) {
      active = queue.shift();
      const response = active.error ?? await dispatch(active.value, active.controller.signal);
      if (!failure && (!active.controller.signal.aborted || response?.error)) {
        writing = true;
        try { await writeResponse(output, response, session.signal); }
        finally { writing = false; }
      }
      active = undefined;
    }
  }

  function schedule() {
    clearTimeout(idleTimer);
    if (!processing && !failure && queue.length) {
      processing = drain().catch(stop).finally(() => {
        processing = undefined;
        if (!failure && queue.length) schedule();
        else idle();
      });
    }
  }

  function enqueue(parsed) {
    const id = cancellationId(parsed.value);
    if (id !== undefined) {
      const job = cancellable(active, id, parsed.value) ? active : queue.find(item => cancellable(item, id, parsed.value));
      job?.controller.abort();
      idle();
      return;
    }
    if (queue.length >= queueLimit) throw new Error('Queue limit');
    const identity = requestIdentity(parsed.value);
    const cancellationEligible = identity !== undefined && !admittedIds.has(identity);
    if (cancellationEligible) admittedIds.add(identity);
    queue.push({ ...parsed, cancellationEligible, controller: new AbortController() });
    schedule();
  }

  const totalTimer = setTimeout(() => stop(new Error('Session deadline')), sessionTimeoutMs);
  const outputClosed = () => stop(new Error('Output closed'));
  output.on('error', stop);
  output.on('close', outputClosed);
  output.on('finish', outputClosed);
  if (output.destroyed || output.closed || output.writableEnded) outputClosed();
  idle();
  try {
    for await (const raw of input) {
      if (failure) break;
      const chunk = Buffer.isBuffer(raw) ? raw : Buffer.from(raw);
      let start = 0;
      while (start < chunk.length && !failure) {
        const newline = chunk.indexOf(10, start);
        const end = newline < 0 ? chunk.length : newline;
        const length = end - start;
        if (discardedLength || pendingLength + length > frameLimit) {
          if (!discardedLength) {
            if (recoveredOversize) throw new Error('Frame limit');
            discardedLength = pendingLength;
            pendingLength = 0;
          }
          discardedLength += length;
          if (discardedLength > discardLimit) throw new Error('Frame limit');
          if (newline < 0) break;
          if (++frames > sessionLimit) throw new Error('Session limit');
          recoveredOversize = true;
          discardedLength = 0;
          enqueue({ error: rpcError(null, -32700) });
        } else {
          chunk.copy(pending, pendingLength, start, end);
          pendingLength += length;
          if (newline < 0) break;
          if (++frames > sessionLimit) throw new Error('Session limit');
          const parsed = parseFrame(pending.subarray(0, pendingLength));
          pendingLength = 0;
          enqueue(parsed);
        }
        start = newline + 1;
      }
    }
    ended = true;
    clearTimeout(idleTimer);
    if ((pendingLength || discardedLength) && !failure) stop(new Error('Incomplete frame'));
  } catch (error) {
    stop(error);
  } finally {
    while (processing) await processing;
    clearTimeout(totalTimer);
    clearTimeout(idleTimer);
    output.removeListener('error', stop);
    output.removeListener('close', outputClosed);
    output.removeListener('finish', outputClosed);
  }
  if (failure) throw failure;
}
