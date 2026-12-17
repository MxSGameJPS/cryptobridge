import { parentPort, workerData } from 'node:worker_threads';
import { collectInventory } from './index.js';

parentPort.once('message', async command => {
  try {
    if (command === 'start') parentPort.postMessage(await collectInventory(workerData));
  } finally {
    parentPort.close();
  }
});
parentPort.postMessage('ready');
