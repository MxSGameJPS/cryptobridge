import { parentPort, workerData } from 'node:worker_threads';
import { readRegisteredReview, readRegisteredReport, unavailable } from './workspace.js';
import { summarizeReportComparison } from './comparison.js';

async function run() {
  const { scope, operation, path, beforePath, afterPath } = workerData;
  if (operation === 'review') return readRegisteredReview(scope, path);
  if (operation !== 'comparison') return unavailable();
  try {
    const before = await readRegisteredReport(scope, beforePath);
    const after = await readRegisteredReport(scope, afterPath);
    return summarizeReportComparison(before, after);
  } catch {
    return unavailable();
  }
}

parentPort.postMessage(JSON.stringify(await run()));
parentPort.close();
