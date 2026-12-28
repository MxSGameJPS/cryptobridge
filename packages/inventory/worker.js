import { parentPort, workerData } from 'node:worker_threads';
import { existsSync } from 'node:fs';
import { join } from 'node:path';
import { collectAdapterEvidence } from './adapter-lockfiles.js';
import { openScope } from '../core/read-source.js';

// EN: Load every module before "ready": terminating a worker while it loads modules can abort the caller.
// ES: Cargar todo antes de "ready": terminar un worker mientras carga módulos puede abortar al llamador.
// PT: Carregar tudo antes de "ready": encerrar um worker durante a carga de módulos pode abortar o chamador.
const inventory = typeof workerData === 'string' ? await import('./index.js') : undefined;
if (!inventory && existsSync(join(workerData.root, 'bun.lock'))) await import('./bun-text.js');

parentPort.once('message', async command => {
  try {
    if (command === 'start') {
      parentPort.postMessage(inventory ? await inventory.collectInventory(workerData)
        : await collectAdapterEvidence(await openScope(workerData.root), workerData.packages));
    }
  } finally {
    parentPort.close();
  }
});
parentPort.postMessage('ready');
