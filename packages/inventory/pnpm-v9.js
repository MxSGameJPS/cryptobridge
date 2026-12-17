const packageKey = /^((?:@[a-z0-9._-]+\/)?[a-z0-9._-]+)@((?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?)$/;
const sectionKey = /^([A-Za-z][A-Za-z0-9]*):(?:[ \t]+(?![ \t])(.*))?$/;

export function pnpmV9Packages(source, known) {
  if (Buffer.byteLength(source, 'utf8') > 8 * 1024 * 1024) throw new Error('pnpm lockfile byte limit');
  const lines = source.split(/\r?\n/);
  if (lines.length > 200000) throw new Error('pnpm lockfile line limit');
  const sections = new Set();
  const keys = new Set();
  const packages = new Map();
  let section;
  let records = 0;
  let sectionBlock = false;
  let recordBlock = false;
  for (const line of lines) {
    if (line.length > 8192) throw new Error('pnpm lockfile line length limit');
    if (/^\s*$/.test(line) || /^ *#/.test(line)) continue;
    if (/^[ \t]*\t/.test(line) || /^(?:---|\.\.\.)(?:\s|$)/.test(line)) return undefined;
    if (!line.startsWith(' ')) {
      const match = sectionKey.exec(line);
      if (!match || sections.has(match[1])) return undefined;
      section = match[1];
      sections.add(section);
      const value = (match[2] ?? '').trim();
      if (section === 'lockfileVersion' && !/^(?:9\.0|'9\.0'|"9\.0")$/.test(value)) return undefined;
      if (section === 'packages' && value !== '' && value !== '{}') return undefined;
      sectionBlock = value === '';
      if (/^[>|&*!]/.test(value) || /^['"]/.test(value) && !/^(?:'[^']*'|"[^"\\]*")$/.test(value)) return undefined;
      recordBlock = false;
      continue;
    }
    if (!sectionBlock) return undefined;
    if (section !== 'packages') continue;
    if (!/^  \S/.test(line)) {
      if (!recordBlock || !/^ {4,}\S/.test(line)) return undefined;
      continue;
    }
    if (++records > 20000) throw new Error('pnpm package record limit');
    const record = /^  (.+):(?:[ \t]+\{\})?[ \t]*$/.exec(line);
    if (!record) return undefined;
    recordBlock = !/\{\}[ \t]*$/.test(line);
    let key = record[1];
    if (/^'[^']*'$/.test(key) || /^"[^"\\]*"$/.test(key)) key = key.slice(1, -1);
    if (keys.has(key)) throw new Error('Duplicate pnpm package key');
    keys.add(key);
    const match = packageKey.exec(key);
    if (!match || match[2].length > 100 || !known.has(match[1])) continue;
    packages.set(key, { name: match[1], version: match[2], file: 'pnpm-lock.yaml', status: 'review-usage' });
  }
  if (!sections.has('lockfileVersion') || !sections.has('packages')) return undefined;
  return [...packages.values()].sort((a, b) => {
    const left = a.name + '@' + a.version;
    const right = b.name + '@' + b.version;
    return left < right ? -1 : left > right ? 1 : 0;
  });
}
