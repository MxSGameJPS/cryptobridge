import { suites, validateResult } from '../public/playground/protocol.mjs';

export const timeoutMs = 10000;

export function createPlaygroundController({ createWorker, onResult, schedule = setTimeout, unschedule = clearTimeout }) {
  let active = null;

  function dispose() {
    if (!active) return false;
    const run = active;
    active = null;
    if (run.timer !== null) unschedule(run.timer);
    run.worker.onmessage = null;
    run.worker.onerror = null;
    run.worker.onmessageerror = null;
    run.worker.terminate();
    return true;
  }

  function start(suite) {
    if (active || !suites.includes(suite)) return false;
    onResult({ status: 'running' });
    try {
      const worker = createWorker();
      const run = { worker, timer: null };
      active = run;
      function finish(value) {
        if (active !== run) return;
        dispose();
        onResult(value);
      }
      worker.onmessage = event => finish(validateResult(event.data, suite));
      worker.onerror = event => { event.preventDefault(); finish({ status: 'unknown' }); };
      worker.onmessageerror = () => finish({ status: 'unknown' });
      run.timer = schedule(() => finish({ status: 'timeout' }), timeoutMs);
      worker.postMessage({ experiment: 'signature', suite });
    } catch {
      dispose();
      onResult({ status: 'unknown' });
    }
    return true;
  }

  function cancel() {
    if (!dispose()) return false;
    onResult({ status: 'cancelled' });
    return true;
  }

  return Object.freeze({ start, cancel, dispose });
}
