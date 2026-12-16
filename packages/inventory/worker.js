import { parentPort, workerData } from 'node:worker_threads';
import { collectInventory } from './index.js';

parentPort.postMessage(await collectInventory(workerData));
parentPort.close();
