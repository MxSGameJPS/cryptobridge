const packageKey = /^((?:@[a-z0-9._-]+\/)?[a-z0-9._-]+)@((?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?)$/;
const sectionKey = /^([A-Za-z][A-Za-z0-9]*):(?:[ \t]+(?![ \t])(.*))?$/;

export function pnpmProjectDocument(source) {
  if (!source.startsWith('---')) return source;
  if (Buffer.byteLength(source, 'utf8') > 8 * 1024 * 1024) throw new Error('pnpm lockfile byte limit');
  const lines = source.split(/\r?\n/);
  if (lines.length > 200000) throw new Error('pnpm lockfile line limit');
  if (lines[0].length > 8192) throw new Error('pnpm lockfile line length limit');
  if (!/^---[ \t]*$/.test(lines[0])) return;
  let split = 0;
  for (let i = 1; i < lines.length; i++) {
    if (lines[i].length > 8192) throw new Error('pnpm lockfile line length limit');
    if (/^---[ \t]*$/.test(lines[i])) {
      if (split) return;
      split = i;
    }
  }
  if (!split) return;
  const budget = { records: 0 };
  const known = new Set();
  const project = lines.slice(split + 1);
  if (!readPackages(lines.slice(1, split), known, true, budget) ||
      !readPackages(project, known, false, budget)) return;
  return project.join('\n');
}

export function pnpmV9Packages(source, known) {
  const project = pnpmProjectDocument(source);
  if (project === undefined) return;
  if (Buffer.byteLength(source, 'utf8') > 8 * 1024 * 1024) throw new Error('pnpm lockfile byte limit');
  const lines = project.split(/\r?\n/);
  if (lines.length > 200000) throw new Error('pnpm lockfile line limit');
  return readPackages(lines, known);
}

// EN: pnpm 12 lists the tool keys under the only importer `.` instead of at the top.
// ES: pnpm 12 lista las claves de herramientas bajo el único importer `.` y no en la raíz.
// PT: O pnpm 12 lista as chaves de ferramentas sob o único importer `.`, e não no topo.
function onlyToolImporter([root = '', ...lines]) {
  if (!/^  (?:\.|'\.'|"\."):[ \t]*$/.test(root)) return false;
  const fields = new Set();
  let open = false;
  for (const line of lines) {
    if (open && line.startsWith('      ')) continue;
    const field = /^    (configDependencies|packageManagerDependencies):(?:[ \t]+(\{\}))?[ \t]*$/.exec(line);
    if (!field || fields.has(field[1])) return false;
    fields.add(field[1]);
    open = !field[2];
  }
  return fields.size > 0;
}

function readPackages(lines, known, tools = false, budget = { records: 0 }) {
  const sections = new Set();
  const keys = new Set();
  const packages = new Map();
  const importers = [];
  let section;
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
      if ((section === 'packages' || tools && ['configDependencies', 'packageManagerDependencies'].includes(section)) &&
          value !== '' && value !== '{}') return undefined;
      sectionBlock = value === '';
      if (/^[>|&*!]/.test(value) || /^['"]/.test(value) && !/^(?:'[^']*'|"[^"\\]*")$/.test(value)) return undefined;
      recordBlock = false;
      continue;
    }
    if (!sectionBlock) return undefined;
    if (tools && section === 'importers') importers.push(line);
    if (section !== 'packages') continue;
    if (!/^  \S/.test(line)) {
      if (!recordBlock || !/^ {4,}\S/.test(line)) return undefined;
      continue;
    }
    if (++budget.records > 20000) throw new Error('pnpm package record limit');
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
  if (!sections.has('lockfileVersion') || (tools
    ? !sections.has('configDependencies') && !sections.has('packageManagerDependencies') && !onlyToolImporter(importers)
    : !sections.has('packages'))) return undefined;
  return [...packages.values()].sort((a, b) => {
    const left = a.name + '@' + a.version;
    const right = b.name + '@' + b.version;
    return left < right ? -1 : left > right ? 1 : 0;
  });
}
