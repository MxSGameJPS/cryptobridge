import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFile, writeFile } from 'node:fs/promises';

const source = await readFile(new URL('../../packages/bridge/webcrypto.js', import.meta.url));
const blob = createHash('sha1').update('blob ' + source.length + '\0').update(source).digest('hex');
assert.equal(blob, '0d3cfa08c76877c622eeec73d64ef6aea32304de', 'Review adapter provenance before updating the Playground');
await writeFile(new URL('../public/playground/bridge.mjs', import.meta.url), source);
