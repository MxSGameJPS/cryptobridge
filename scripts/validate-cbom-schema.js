import { readFile } from 'node:fs/promises';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';
import assert from 'node:assert/strict';

const [dir, modulePath] = process.argv.slice(2);
if (!dir || !modulePath) throw new Error('Expected schema directory and locked Ajv entry point');
const { default: Ajv } = await import(pathToFileURL(modulePath).href);
const read = async name => JSON.parse(await readFile(join(dir, name), 'utf8'));
const ajv = new Ajv({ strict: false, validateFormats: false, allErrors: true });
for (const name of ['spdx.schema.json', 'jsf-0.82.schema.json']) ajv.addSchema(await read(name));
const validate = ajv.compile(await read('bom-1.6.schema.json'));
for (const name of ['fixture.json', 'candidate-fixture.json', 'agent-fixture.json', 'parameter-fixture.json', 'parameter-agent-fixture.json']) {
  assert.equal(validate(await read(name)), true, JSON.stringify(validate.errors));
}
for (const name of ['toolkit-0.1.2', 'toolkit-0.1.5', 'toolkit-0.1.6', 'launcher-0.1.6', 'toolkit-0.1.7', 'launcher-0.1.7']) {
  const distribution = JSON.parse(await readFile(new URL(`../reviews/community-readiness/${name}.candidate.cdx.json`, import.meta.url), 'utf8'));
  assert.equal(validate(distribution), true, JSON.stringify(validate.errors));
}
assert.equal(validate({ bomFormat: 'CycloneDX', specVersion: '1.6', components: [{ type: 'not-valid' }] }), false);
console.log('CycloneDX JSON schema: valid fixture accepted, malformed fixture rejected');
