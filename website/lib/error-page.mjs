import assert from 'node:assert/strict';
import { readFile, writeFile } from 'node:fs/promises';
import { resolve } from 'node:path';

export const errorPolicy = "default-src 'none'; script-src 'none'; style-src 'self'; connect-src 'none'; worker-src 'none'; object-src 'none'; base-uri 'none'; form-action 'none'";
const template = new URL('../error-page/404.html', import.meta.url);
const stylesheet = new URL('../public/error-page.css', import.meta.url);
const paths = ['404.html', '404/index.html', '_not-found.html', '_not-found/index.html'];
const links = ['/error-page.css', '/', '/docs/index.html', '/pt-br/', '/docs/index.html?lang=pt', '/es/', '/docs/index.html?lang=es'];

export function verifyErrorMarkup(html) {
  assert.match(html, /^<!doctype html>\s*<html lang="en" translate="no" class="notranslate">\s*<head>\s*<meta charset="utf-8">\s*<meta http-equiv="Content-Security-Policy" content="([^"]+)">/i);
  assert.equal(html.match(/http-equiv="Content-Security-Policy" content="([^"]+)"/g)?.length, 1);
  assert.ok(html.includes('content="' + errorPolicy + '"'));
  assert.ok(html.includes('<meta name="robots" content="noindex, nofollow">'));
  assert.doesNotMatch(html, /<(?:script|style|iframe|object|embed|form|base|img|svg|audio|video)\b|\s(?:style|on[a-z]+|src|srcset)\s*=/i);
  assert.doesNotMatch(html, /http-equiv\s*=\s*["']?refresh/i);
  assert.deepEqual([...html.matchAll(/\bhref="([^"]+)"/g)].map(match => match[1]), links);
  assert.equal([...html.matchAll(/\bhref\s*=/gi)].length, links.length);
  assert.equal([...html.matchAll(/<link\b/gi)].length, 1);
  assert.ok(html.includes('<link rel="stylesheet" href="/error-page.css">'));
  for (const lang of ['en', 'pt-BR', 'es']) assert.ok(html.includes('<section lang="' + lang + '"'));
  assert.equal([...html.matchAll(/<h1>/g)].length, 1);
  return true;
}

async function readAlias(root, path) {
  try { return await readFile(resolve(root, path), 'utf8'); }
  catch (error) {
    if (path !== paths[0] && error.code === 'ENOENT') return null;
    throw error;
  }
}

export async function installErrorPage(root) {
  const html = await readFile(template, 'utf8');
  verifyErrorMarkup(html);
  for (const path of paths) {
    if (await readAlias(root, path) !== null) await writeFile(resolve(root, path), html, 'utf8');
  }
  return verifyErrorExport(root);
}

export async function verifyErrorExport(root) {
  const html = await readFile(template, 'utf8');
  verifyErrorMarkup(html);
  const checked = [];
  for (const path of paths) {
    const actual = await readAlias(root, path);
    if (actual === null) continue;
    assert.equal(actual, html, 'Unexpected error-page export: ' + path);
    checked.push(path);
  }
  const css = await readFile(stylesheet, 'utf8');
  assert.doesNotMatch(css, /@import\b|url\s*\(/i, 'Error stylesheet must not load other resources');
  assert.equal(await readFile(resolve(root, 'error-page.css'), 'utf8'), css);
  return checked;
}
