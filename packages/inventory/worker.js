import { parentPort, workerData } from 'node:worker_threads';
import { collectInventory } from './index.js';
import { collectAdapterEvidence } from './adapter-lockfiles.js';
import { openScope } from '../core/read-source.js';

parentPort.once('message', async command => {
  try {
    if (command === 'start') {
      parentPort.postMessage(typeof workerData === 'string' ? await collectInventory(workerData)
        : await collectAdapterEvidence(await openScope(workerData.root), workerData.packages));
    }
  } finally {
    parentPort.close();
  }
});
parentPort.postMessage('ready');
