import { readFile } from 'node:fs/promises';
import { createHash } from 'node:crypto';
import { join, basename } from 'node:path';

const inputs = JSON.parse(await readFile(new URL('../reference/validation-inputs.json', import.meta.url), 'utf8'));
const [group, directory] = process.argv.slice(2);
const repositories = { schema: 'CycloneDX/specification', wycheproof: 'C2SP/wycheproof' };
if (!Object.hasOwn(repositories, group) || !directory) throw new Error('Expected validation input group and directory');
const selected = inputs.filter(item => item.repo === repositories[group]);
if (selected.length !== (group === 'schema' ? 3 : 2)) throw new Error('Invalid reference manifest');
for (const item of selected) {
  const name = basename(item.path);
  const bytes = await readFile(join(directory, name));
  const digest = createHash('sha256').update(bytes).digest('hex');
  if (digest !== item.sha256) throw new Error('Reference digest mismatch: ' + name);
  console.log(name + ': SHA-256 verified');
}
