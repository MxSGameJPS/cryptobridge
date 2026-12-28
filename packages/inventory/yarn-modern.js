const selector = /^((?:@[a-z0-9._-]+\/)?[a-z0-9._-]+)@npm:([0-9v.*^~<>=|x +\-]{1,100})$/;
const versionPattern = /^(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$/;

function scalar(value) {
  const text = value.trim();
  if (/^"[^"\\]*"$/.test(text) || /^'[^']*'$/.test(text)) return text.slice(1, -1);
  return /^[^"'\\\s]+$/.test(text) ? text : undefined;
}

export function readYarnModern(source, known) {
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
  const entries = [];
  let unsupportedRecords = 0;
  let requests = 0;
  let cacheKeySeen = false;

  function finish() {
    if (!record) return;
    if (record.invalid || !record.name) { unsupportedRecords++; return; }
    const { version, resolution, languageName, linkType } = record.fields;
    if (!version || version.length > 100 || !versionPattern.test(version) ||
        resolution !== record.name + '@npm:' + version || languageName !== 'node' || linkType !== 'hard') { unsupportedRecords++; return; }
    record.version = version;
    entries.push(record);
    if (!known.has(record.name)) return;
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
      record = { fields: Object.create(null), invalid: false, nested: false, selectors: [], dependencies: [], dependencyNames: new Set(), graphInvalid: false };
      const descriptors = key.split(', ');
      if (descriptors.length > 128) throw new Error('Yarn modern selector limit');
      for (const descriptor of descriptors) {
        if (selectors.has(descriptor)) throw new Error('Duplicate Yarn modern selector');
        selectors.add(descriptor);
        if (selectors.size > 100000) throw new Error('Yarn modern selector limit');
        const match = selector.exec(descriptor);
        if (!match) { record.invalid = true; continue; }
        record.selectors.push(descriptor);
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
      } else if (/^  cacheKey: \S+$/.test(line) && !cacheKeySeen) cacheKeySeen = true;
      else return undefined;
      continue;
    }
    // EN: After the separator, capture from the first nonspace so untrusted blanks cannot cause quadratic backtracking.
    // ES: Tras el separador, capturar desde el primer carácter no blanco para evitar el retroceso cuadrático.
    // PT: Após o separador, capturar a partir do primeiro caractere não branco para evitar retrocesso quadrático.
    const field = /^  ([A-Za-z][A-Za-z0-9]*):(?: +([^ \n\r\u2028\u2029].*| ))?$/.exec(line);
    if (field) {
      const [, name, value] = field;
      if (Object.hasOwn(record.fields, name)) record.invalid = true;
      record.fields[name] = value === undefined ? null : scalar(value);
      record.nested = value === undefined && ['dependencies', 'peerDependencies', 'dependenciesMeta', 'peerDependenciesMeta', 'bin'].includes(name) ? name : false;
      if (name === 'dependencies' && value !== undefined && value !== '{}') record.graphInvalid = true;
      if (name === 'conditions' || name === 'peerDependencies' || name === 'peerDependenciesMeta') record.graphInvalid = true;
      if (name === 'dependenciesMeta' && value !== '{}') record.graphInvalid = true;
      if (!['version', 'resolution', 'languageName', 'linkType', 'checksum', 'conditions', 'dependencies', 'peerDependencies', 'dependenciesMeta', 'peerDependenciesMeta', 'bin'].includes(name)) record.invalid = true;
    } else if (!record.nested || !/^ {4,}\S/.test(line)) {
      record.invalid = true;
    } else if (record.nested === 'dependencies') {
      if (++requests > 100000) throw new Error('Yarn modern dependency limit');
      const match = /^    ("[^"\\]*"|'[^']*'|[a-z0-9._-]+): +([^ \n\r\u2028\u2029].*| )$/.exec(line);
      const name = match && scalar(match[1]);
      const range = match && scalar(match[2]);
      if (!name || record.dependencyNames.has(name)) record.graphInvalid = true;
      if (name) record.dependencyNames.add(name);
      const key = name && range ? name + '@' + range : null;
      record.dependencies.push(key && selector.test(key) ? key : null);
    }
  }
  finish();
  if (!metadata || format !== '8') return undefined;
  const evidence = [...packages.values()].sort((a, b) => {
    const left = a.name + '@' + a.version;
    const right = b.name + '@' + b.version;
    return left < right ? -1 : left > right ? 1 : 0;
  });
  return { packages: evidence, entries, unsupportedRecords };
}

export function yarnModernPackages(source, known) {
  return readYarnModern(source, known)?.packages;
}

