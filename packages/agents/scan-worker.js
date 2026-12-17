import { parentPort, workerData } from 'node:worker_threads';
import { verifyDirectory } from '../core/read-source.js';
import { scanRestricted } from '../scanner/scan.js';
import { summarizeRestrictedScan } from './scan-summary.js';
import { unavailable } from './workspace.js';

async function run() {
  const { workspace, project } = workerData;
  try {
    await verifyDirectory(workspace, project.path);
    const result = await scanRestricted(project);
    await verifyDirectory(workspace, project.path);
    await verifyDirectory(project, project.path);
    return summarizeRestrictedScan(result);
  } catch {
    return unavailable();
  }
}

parentPort.postMessage(JSON.stringify(await run()));
parentPort.close();
