import { parentPort, workerData } from 'node:worker_threads';
import { readRegisteredReview, readRegisteredReport, unavailable } from './workspace.js';
import { summarizeReportComparison } from './comparison.js';
import { summarizePolicyCheck } from './policy-check.js';
import { exportRegisteredCbom } from './cbom-export.js';

async function run() {
  const { scope, operation, path, beforePath, afterPath, activePolicy } = workerData;
  if (operation === 'review') return readRegisteredReview(scope, path);
  try {
    if (operation === 'policy') return summarizePolicyCheck(await readRegisteredReport(scope, path), activePolicy);
    if (operation === 'cbom') return exportRegisteredCbom(await readRegisteredReport(scope, path));
    if (operation !== 'comparison') return unavailable();
    const before = await readRegisteredReport(scope, beforePath);
    const after = await readRegisteredReport(scope, afterPath);
    return summarizeReportComparison(before, after);
  } catch {
    return unavailable();
  }
}

parentPort.postMessage(JSON.stringify(await run()));
parentPort.close();
