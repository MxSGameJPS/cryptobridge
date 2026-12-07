const selector = /^((?:@[a-z0-9._-]+\/)?[a-z0-9._-]+)@npm:([0-9v.*^~<>=| +\-]{1,100})$/;
const versionPattern = /^(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$/;

function scalar(value) {
  const text = value.trim();
  if (/^"[^"\\]*"$/.test(text) || /^'[^']*'$/.test(text)) return text.slice(1, -1);
  return /^[^"'\\\s]+$/.test(text) ? text : undefined;
}

export function yarnModernPackages(source, known) {
  if (Buffer.byteLength(source, 'utf8') > 8 * 1024 * 1024) throw new Error('Yarn modern byte limit');
  const lines = source.split(/\r?\n/);
  if (lines.length > 200000) throw new Error('Yarn modern line limit');
  let metadata = false;
  let format;
  let record;
  let count = 0;
  const keys = new Set();
  const selectors = new Set();
  const packages = new Map();

  function finish() {
    if (!record || record.invalid || !known.has(record.name)) return;
    const { version, resolution, languageName, linkType } = record.fields;
    if (!version || version.length > 100 || !versionPattern.test(version) ||
        resolution !== record.name + '@npm:' + version || languageName !== 'node' || linkType !== 'hard') return;
    packages.set(record.name + '@' + version, { name: record.name, version, file: 'yarn.lock', status: 'review-usage' });
  }

  for (const line of lines) {
    if (line.length > 8192) throw new Error('Yarn modern line length limit');
    if (!line.trim() || /^ *#/.test(line)) continue;
    if (/^[ \t]*\t/.test(line) || /^(?:---|\.\.\.)(?:\s|$)/.test(line)) return undefined;
    if (!line.startsWith(' ')) {
      finish();
      record = undefined;
      if (line === '__metadata:') {
        if (metadata || count) return undefined;
        metadata = true;
        continue;
      }
      if (!metadata || format !== '8') return undefined;
      if (!line.endsWith(':')) return undefined;
      if (++count > 20000) throw new Error('Yarn modern record limit');
      const key = scalar(line.slice(0, -1));
      if (!key) return undefined;
      if (keys.has(key)) throw new Error('Duplicate Yarn modern record');
      keys.add(key);
      record = { fields: Object.create(null), invalid: false, nested: false };
      const descriptors = key.split(', ');
      if (descriptors.length > 128) throw new Error('Yarn modern selector limit');
      for (const descriptor of descriptors) {
        if (selectors.has(descriptor)) throw new Error('Duplicate Yarn modern selector');
        selectors.add(descriptor);
        if (selectors.size > 100000) throw new Error('Yarn modern selector limit');
        const match = selector.exec(descriptor);
        if (!match) { record.invalid = true; continue; }
        if (record.name && record.name !== match[1]) record.invalid = true;
        record.name = match[1];
      }
      continue;
    }
    if (!record) {
      if (!metadata || count) return undefined;
      if (/^  version: /.test(line)) {
        if (format !== undefined) return undefined;
        format = scalar(line.slice(11));
      } else if (!/^  cacheKey: \S+$/.test(line)) return undefined;
      continue;
    }
    const field = /^  ([A-Za-z][A-Za-z0-9]*):(?: +(.+))?$/.exec(line);
    if (field) {
      const [, name, value] = field;
      if (Object.hasOwn(record.fields, name)) record.invalid = true;
      record.fields[name] = value === undefined ? null : scalar(value);
      record.nested = value === undefined && ['dependencies', 'peerDependencies', 'dependenciesMeta', 'peerDependenciesMeta', 'bin'].includes(name);
      if (!['version', 'resolution', 'languageName', 'linkType', 'checksum', 'conditions', 'dependencies', 'peerDependencies', 'dependenciesMeta', 'peerDependenciesMeta', 'bin'].includes(name)) record.invalid = true;
    } else if (!record.nested || !/^ {4,}\S/.test(line)) {
      record.invalid = true;
    }
  }
  finish();
  if (!metadata || format !== '8') return undefined;
  return [...packages.values()].sort((a, b) => {
    const left = a.name + '@' + a.version;
    const right = b.name + '@' + b.version;
    return left < right ? -1 : left > right ? 1 : 0;
  });
}
