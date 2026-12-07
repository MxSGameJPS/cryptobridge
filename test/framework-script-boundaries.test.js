import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, writeFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { standaloneScript } from '../packages/scanner/markup.js';
import { scan } from '../packages/scanner/index.js';

const call = "require('node:crypto').createHash('md5');";

test('extracts a single script surrounded by supported passive markup without moving positions', () => {
  for (const [file, source] of [
    ['app.vue', '<template><div>Text<br></div></template>\r\n<script lang="ts" setup>\r\n' + call + '\r\n</script>'],
    ['app.vue', '<script>\n' + call + '\n</script>\n<template><p>Text</p></template>'],
    ['app.svelte', '<script>\n' + call + '\n</script>\n<section><p>Text</p></section>'],
    ['app.astro', '---\n' + call + '\n---\n<main><h1>Text</h1></main>']
  ]) {
    const extracted = standaloneScript(file, source);
    assert.equal(extracted.length, source.length, file);
    assert.equal(extracted.indexOf(call), source.indexOf(call), file);
    assert.equal(extracted.trim(), call, file);
    assert.deepEqual(extracted.match(/[\r\n]/g), source.match(/[\r\n]/g), file);
  }
});

test('declines ambiguous scripts, active templates and unsupported markup rather than guessing', () => {
  const script = '<script>' + call + '</script>';
  for (const [file, source] of [
    ['app.vue', '<!-- ' + script + ' -->'],
    ['app.vue', '<template><div title="' + script + '"></div></template>'],
    ['app.vue', '<template><p>{{ name }}</p></template>' + script],
    ['app.vue', '<template><p v-if="ready">Text</p></template>' + script],
    ['app.vue', '<template><script>' + call + '</script></template>'],
    ['app.vue', script + script],
    ['app.vue', '<template><div></span></template>' + script],
    ['app.vue', '<template>' + '<div>'.repeat(65) + '</div>'.repeat(65) + '</template>' + script],
    ['app.vue', script + '<template>' + '<br>'.repeat(4097) + '</template>'],
    ['app.vue', '<script src="./external.js"></script>'],
    ['app.svelte', script + '<p>{value}</p>'],
    ['app.svelte', script + '<style>p { color: red }</style>'],
    ['app.svelte', '<script context="module">' + call + '</script>' + script],
    ['app.astro', '---\n' + call + '\n---\n<div>{value}</div>'],
    ['app.astro', '---\n' + call + '\n---\n<script>other()</script>'],
    ['app.html', script + '<p>Text</p>']
  ]) assert.equal(standaloneScript(file, source), undefined, file + ': ' + source.slice(0, 100));
});

test('Discovery retains source positions and incomplete framework coverage', async () => {
  const root = await mkdtemp(join(tmpdir(), 'cryptobridge-framework-'));
  try {
    await writeFile(join(root, 'app.vue'), '<template><div>Text</div></template>\n<script>\n' + call + '\n</script>');
    await writeFile(join(root, 'page.astro'), '---\n' + call + '\n---\n<p>Text</p>');
    await writeFile(join(root, 'widget.svelte'), '<script>\n' + call + '\n</script>\n<p>Text</p>');
    await writeFile(join(root, 'unsupported.vue'), '<template><p>{{ value }}</p></template>' + '<script>' + call + '</script>');
    const report = await scan(root);
    assert.equal(report.coverage.unsupportedSources, 4);
    assert.equal(report.coverage.filesParsed, 3);
    assert.deepEqual(report.operations.map(item => [item.file, item.line, item.column, item.algorithm]), [
      ['app.vue', 3, 1, 'MD5'],
      ['page.astro', 2, 1, 'MD5'],
      ['widget.svelte', 2, 1, 'MD5']
    ]);
    assert.ok(report.findings.some(item => item.file === 'unsupported.vue' && item.algorithm === 'MD5'));
  } finally {
    await rm(root, { recursive: true, force: true });
  }
});
