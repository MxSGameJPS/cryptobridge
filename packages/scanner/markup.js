function mask(text) {
  return text.replace(/[^\r\n]/g, ' ');
}

export function standaloneScript(file, source) {
  if (/\.astro$/i.test(file)) {
    const opening = /^---[ \t]*\r?\n/.exec(source);
    if (!opening) return;
    const closing = /^---[ \t]*(?:\r?\n|$)/gm;
    closing.lastIndex = opening[0].length;
    const end = closing.exec(source);
    if (!end || source.slice(closing.lastIndex).trim()) return;
    return mask(opening[0]) + source.slice(opening[0].length, end.index) + mask(source.slice(end.index));
  }
  if (!/\.(?:vue|svelte|html|htm)$/i.test(file)) return;
  const opening = /^\s*<script(?:\s+lang=["'](?:js|ts)["'])?(?:\s+setup)?\s*>/i.exec(source);
  if (!opening) return;
  const closing = /<\/script\s*>\s*$/i.exec(source);
  if (!closing || closing.index < opening[0].length) return;
  const body = source.slice(opening[0].length, closing.index);
  if (/<\/?script\b/i.test(body)) return;
  return mask(opening[0]) + body + mask(source.slice(closing.index));
}
