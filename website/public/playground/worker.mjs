import { runExperiment } from './experiment.mjs';

self.addEventListener('message', async event => {
  const result = await runExperiment(event.data);
  self.postMessage(result);
  self.close();
}, { once: true });
