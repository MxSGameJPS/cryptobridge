import { parentPort } from 'node:worker_threads';
parentPort.postMessage('x'.repeat(4097));
parentPort.close();
