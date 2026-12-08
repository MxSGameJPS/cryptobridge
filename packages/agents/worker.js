import { parentPort, workerData } from 'node:worker_threads';
import { readRegisteredReview } from './workspace.js';

const summary = await readRegisteredReview(workerData.scope, workerData.path);
parentPort.postMessage(JSON.stringify(summary));
parentPort.close();
