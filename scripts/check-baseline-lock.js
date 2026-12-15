import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';

// EN: Ignore only the project release version; every dependency lock field must still match.
// ES: Ignorar solo la versión del proyecto; todos los campos de dependencias deben coincidir.
// PT: Ignorar apenas a versão do projeto; todos os campos de dependências devem coincidir.
export function compareBaselineLocks(current, baseline) {
  function normalized(input) {
    const value = structuredClone(input);
    assert.equal(value.lockfileVersion, 3);
    assert.equal(value.name, 'cryptobridge-research');
    assert.equal(value.packages[''].name, value.name);
    assert.match(value.version, /^\d+\.\d+\.\d+$/);
    assert.equal(value.packages[''].version, value.version);
    delete value.version;
    delete value.packages[''].version;
    return value;
  }
  assert.deepEqual(normalized(current), normalized(baseline));
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  assert.equal(process.argv.length, 4);
  const read = path => JSON.parse(readFileSync(path, 'utf8'));
  compareBaselineLocks(read(process.argv[2]), read(process.argv[3]));
  console.log('Historical dependency locks match except project release version');
}
