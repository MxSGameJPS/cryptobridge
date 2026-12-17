const passiveTags = new Set([
  'div', 'span', 'p', 'section', 'main', 'article', 'header', 'footer',
  'h1', 'h2', 'h3', 'h4', 'h5', 'h6', 'ul', 'ol', 'li', 'strong', 'em',
  'small', 'b', 'i', 'pre', 'code', 'blockquote', 'br', 'hr'
]);
const voidTags = new Set(['br', 'hr']);
const passiveAttributes = new Set(['class', 'id', 'title', 'role', 'aria-label']);

function mask(text) {
  return text.replace(/[^\r\n]/g, ' ');
}

function tagEnd(source, start, closing) {
  const end = /\s*(\/?)>/y;
  const attribute = /\s+([a-z][a-z0-9-]*)\s*=\s*(?:"([^"{}<>&]*)"|'([^'{}<>&]*)')/y;
  const seen = new Set();
  let cursor = start;
  while (true) {
    end.lastIndex = cursor;
    const suffix = end.exec(source);
    if (suffix) return { cursor: end.lastIndex, selfClosing: suffix[1] === '/' };
    if (closing || seen.size >= 16) return;
    attribute.lastIndex = cursor;
    const match = attribute.exec(source);
    if (!match || !passiveAttributes.has(match[1]) || seen.has(match[1]) ||
        (match[2] ?? match[3]).length > 512) return;
    seen.add(match[1]);
    cursor = attribute.lastIndex;
  }
}

function passiveMarkup(source) {
  if (/[{}]/.test(source)) return false;
  const stack = [];
  let cursor = 0;
  let tags = 0;
  const tag = /<(\/?)([a-z][a-z0-9]*)(?=[\s/>])/gy;
  while (cursor < source.length) {
    const start = source.indexOf('<', cursor);
    if (start === -1) return !stack.length && !source.slice(cursor).includes('>');
    if (source.slice(cursor, start).includes('>') || ++tags > 4096) return false;
    tag.lastIndex = start;
    const match = tag.exec(source);
    if (!match || !passiveTags.has(match[2])) return false;
    const [, closing, name] = match;
    const suffix = tagEnd(source, tag.lastIndex, Boolean(closing));
    if (!suffix) return false;
    if (closing) {
      if (suffix.selfClosing || voidTags.has(name) || stack.pop() !== name) return false;
    } else if (!voidTags.has(name)) {
      if (suffix.selfClosing || stack.length >= 64) return false;
      stack.push(name);
    }
    cursor = suffix.cursor;
  }
  return stack.length === 0;
}

function passiveTemplate(source) {
  const template = /^\s*<template\s*>([\s\S]*)<\/template\s*>\s*$/.exec(source);
  return Boolean(template && passiveMarkup(template[1]));
}

function withoutTrailingStyle(file, suffix) {
  const pattern = /\.vue$/i.test(file)
    ? /<style(?:[ \t]+scoped)?[ \t]*>[^<>\x00]{0,65536}<\/style[ \t]*>\s*$/
    : /\.svelte$/i.test(file)
      ? /<style[ \t]*>[^<>\x00]{0,65536}<\/style[ \t]*>\s*$/
      : null;
  const match = pattern?.exec(suffix);
  return match ? suffix.slice(0, match.index) : suffix;
}

export function standaloneScript(file, source) {
  if (/\.astro$/i.test(file)) {
    const opening = /^---[ \t]*\r?\n/.exec(source);
    if (!opening) return;
    const closing = /^---[ \t]*(?:\r?\n|$)/gm;
    closing.lastIndex = opening[0].length;
    const end = closing.exec(source);
    if (!end) return;
    const suffix = source.slice(closing.lastIndex);
    if (suffix.trim() && !passiveMarkup(suffix)) return;
    return mask(opening[0]) + source.slice(opening[0].length, end.index) + mask(source.slice(end.index));
  }
  if (!/\.(?:vue|svelte|html|htm)$/i.test(file)) return;
  const openingPattern = /\.vue$/i.test(file)
    ? /<script(?:(?:\s+lang=(?:"(?:js|ts)"|'(?:js|ts)'))?(?:\s+setup)?|\s+setup\s+lang=(?:"(?:js|ts)"|'(?:js|ts)'))\s*>/i
    : /<script(?:\s+lang=(?:"(?:js|ts)"|'(?:js|ts)'))?\s*>/i;
  const opening = openingPattern.exec(source);
  if (!opening) return;
  const start = opening.index + opening[0].length;
  const closing = /<\/script\s*>/gi;
  closing.lastIndex = start;
  const end = closing.exec(source);
  if (!end) return;
  const prefix = source.slice(0, opening.index);
  const suffix = withoutTrailingStyle(file, source.slice(closing.lastIndex));
  const body = source.slice(start, end.index);
  if (/<\/?script\b/i.test(body)) return;
  if (prefix.trim() || suffix.trim()) {
    if (/\.vue$/i.test(file)) {
      if (prefix.trim() && suffix.trim()) return;
      if (!passiveTemplate(prefix.trim() ? prefix : suffix)) return;
    } else if (/\.svelte$/i.test(file)) {
      if (prefix.trim() || !passiveMarkup(suffix)) return;
    } else return;
  }
  return mask(source.slice(0, start)) + body + mask(source.slice(end.index));
}
