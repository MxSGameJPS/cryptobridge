import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, mkdir, writeFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { measureImports } from '../scripts/import-footprint.js';

test('import measurement reports independent observations and rejects invalid samples', async () => {
  const temp = await mkdtemp(join(tmpdir(), 'cryptobridge-import-'));
  try {
    for (const name of ['cryptobridge-research', 'cryptobridge-runtime-research']) {
      const dir = join(temp, 'node_modules', name);
      await mkdir(dir, { recursive: true });
      await writeFile(join(dir, 'package.json'), JSON.stringify({
        name, type: 'module', exports: { '.': './index.js', './bridge': './index.js' }
      }));
      await writeFile(join(dir, 'index.js'), 'export const fixture = true;');
    }
    assert.throws(() => measureImports({ full: temp, runtime: temp, samples: 2 }), /odd integer/);
    const report = measureImports({ full: temp, runtime: temp, samples: 3 });
    assert.equal(report.results.length, 4);
    for (const result of report.results) {
      assert.equal(result.observations.length, 3);
      assert.ok(result.summary.processMs.min > 0);
      assert.ok(result.summary.importMs.median >= 0);
      assert.ok(result.summary.rssBytes.median > 0);
    }
    await assert.rejects(async () => measureImports({ full: temp, runtime: join(temp, 'missing'), samples: 3 }), /Import probe failed/);
  } finally {
    await rm(temp, { recursive: true, force: true });
  }
});
