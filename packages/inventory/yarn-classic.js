const descriptor = /^(?:(@[a-z0-9._-]+\/[a-z0-9._-]+)|([a-z0-9._-]+))@([0-9v.*^~<>=|x +\-]{1,100})$/;
const exactVersion = /^(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$/;

function unquote(value) {
  const text = value.trim();
  if (!text.startsWith('"')) return text.includes('"') ? null : text;
  return /^"[^"\\]*"$/.test(text) ? text.slice(1, -1) : null;
}

export function readYarnClassic(source, known) {
  if (Buffer.byteLength(source, 'utf8') > 8 * 1024 * 1024) throw new Error('Yarn lockfile byte limit');
  const lines = source.split(/\r?\n/);
  if (lines.length > 200000) throw new Error('Yarn lockfile line limit');
  let recognized = false;
  let record;
  let records = 0;
  const selectors = new Set();
  const packages = new Map();
  const entries = [];
  let unsupportedRecords = 0;
  let dependencyCount = 0;

  function finish() {
    if (!record) return;
    if (record.invalid || !record.name || !record.version) { unsupportedRecords++; return; }
    entries.push(record);
    if (known.has(record.name)) {
      const key = record.name + '@' + record.version;
      packages.set(key, { name: record.name, version: record.version, file: 'yarn.lock', status: 'review-usage' });
    }
  }

  for (const line of lines) {
    if (line.length > 8192) throw new Error('Yarn lockfile line length limit');
    if (!line.trim() || line.startsWith('#')) {
      if (!records && /^# yarn lockfile v1[ \t]*$/.test(line)) recognized = true;
      continue;
    }
    if (!recognized) return undefined;
    if (!/^\s/.test(line)) {
      finish();
      if (!line.endsWith(':') || ++records > 20000) throw new Error('Unsupported Yarn record structure');
      record = { invalid: false, versionSeen: false, section: false, selectors: [], dependencies: [], dependencyKeys: new Map(), dependencySections: new Set(), graphInvalid: false };
      const keys = line.slice(0, -1).split(',');
      if (keys.length > 128) throw new Error('Yarn selector limit');
      for (const raw of keys) {
        const key = unquote(raw);
        const match = key && descriptor.exec(key);
        if (!match) { record.invalid = true; continue; }
        const name = match[1] || match[2];
        if (name.split('/').some(part => part === '.' || part === '..' || part === '@.' || part === '@..')) record.invalid = true;
        if (selectors.has(key)) throw new Error('Duplicate Yarn selector');
        selectors.add(key);
        record.selectors.push(key);
        if (selectors.size > 100000) throw new Error('Yarn selector limit');
        if (record.name && record.name !== name) record.invalid = true;
        record.name = name;
      }
      continue;
    }
    if (!record) throw new Error('Yarn field outside a record');
    if (/^  version(?:\s|$)/.test(line)) {
      const value = unquote(line.slice(9));
      if (record.versionSeen || !value || value.length > 100 || !exactVersion.test(value)) record.invalid = true;
      else record.version = value;
      record.versionSeen = true;
      record.section = false;
    } else if (/^  (?:dependencies|optionalDependencies):[ \t]*$/.test(line)) {
      record.section = line.trim().slice(0, -1);
      if (record.dependencySections.has(record.section)) record.graphInvalid = true;
      record.dependencySections.add(record.section);
    } else if (/^  (?:resolved|integrity) /.test(line)) {
      record.section = false;
    } else if (!record.section || !/^    \S/.test(line)) {
      record.invalid = true;
    } else {
      if (++dependencyCount > 100000) throw new Error('Yarn dependency limit');
      const match = /^    ("[^"\\]*"|[^\s"]+) +("[^"\\]*"|[^\s"]+)[ \t]*$/.exec(line);
      const name = match && unquote(match[1]);
      const range = match && unquote(match[2]);
      const key = name && range ? name + '@' + range : null;
      const identity = record.section + ':' + name;
      if (name && record.dependencyKeys.has(identity)) record.graphInvalid = true;
      if (name && record.dependencyKeys.has(name) && record.dependencyKeys.get(name) !== key) record.graphInvalid = true;
      if (name) { record.dependencyKeys.set(identity, key); record.dependencyKeys.set(name, key); }
      record.dependencies.push(key && descriptor.test(key) ? key : null);
    }
  }
  finish();
  if (!recognized) return undefined;
  const evidence = [...packages.values()].sort((a, b) => {
    const left = a.name + '@' + a.version;
    const right = b.name + '@' + b.version;
    return left < right ? -1 : left > right ? 1 : 0;
  });
  return { packages: evidence, entries, unsupportedRecords };
}

export function yarnClassicPackages(source, known) {
  return readYarnClassic(source, known)?.packages;
}
