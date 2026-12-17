const rootSections = ['dependencies', 'devDependencies', 'optionalDependencies'];
const scope = 'root manifest and exact Yarn Classic selector matches; not installed paths, peer resolution, workspace membership or verified semver satisfaction';

export function selectorTraces(parsed, manifest, known, { file = 'yarn.lock', format, scope, rootSelector }) {
  if (!manifest || typeof manifest !== 'object' || Array.isArray(manifest)) return undefined;
  if (manifest.resolutions !== undefined && (!manifest.resolutions || typeof manifest.resolutions !== 'object' ||
      Array.isArray(manifest.resolutions) || Object.keys(manifest.resolutions).length)) return undefined;
  const records = parsed.entries.filter(item => !item.graphInvalid && item.selectors.every(key => key.length <= 320));
  const bySelector = new Map();
  for (const record of records) {
    record.id = [...record.selectors].sort()[0];
    for (const key of record.selectors) bySelector.set(key, record);
  }
  const outgoing = new Map();
  let edgeCount = 0;
  let unresolvedCount = 0;
  function connect(from, requests) {
    const targets = new Set();
    for (const request of requests) {
      if (edgeCount + unresolvedCount >= 100000) throw new Error('Yarn graph edge limit');
      const target = bySelector.get(request);
      if (target) {
        if (!targets.has(target.id)) { targets.add(target.id); edgeCount++; }
      } else unresolvedCount++;
    }
    outgoing.set(from, [...targets].sort());
  }
  const requests = new Map();
  let invalidSections = 0;
  let rootRequests = 0;
  for (const section of rootSections) {
    if (!Object.hasOwn(manifest, section)) continue;
    const values = manifest[section];
    if (!values || typeof values !== 'object' || Array.isArray(values)) { invalidSections++; continue; }
    for (const [name, range] of Object.entries(values)) {
      if (++rootRequests > 100000) throw new Error('Yarn root request limit');
      const key = typeof range === 'string' ? rootSelector(name, range) : null;
      if (requests.has(name) && requests.get(name) !== key) requests.set(name, null);
      else requests.set(name, key);
    }
  }
  connect('', [...requests.values(), ...Array(invalidSections).fill(null)]);
  for (const record of records) connect(record.id, record.dependencies);
  const previous = new Map([['', null]]);
  const queue = [''];
  for (let i = 0; i < queue.length; i++) {
    for (const next of outgoing.get(queue[i]) ?? []) {
      if (previous.has(next)) continue;
      previous.set(next, queue[i]);
      queue.push(next);
    }
  }
  const traces = [];
  let steps = 0;
  for (const record of records.filter(item => known.has(item.name)).sort((a, b) => a.id < b.id ? -1 : a.id > b.id ? 1 : 0)) {
    const path = [];
    if (previous.has(record.id)) {
      for (let current = record.id; current !== ''; current = previous.get(current)) {
        if (++steps > 50000 || path.length >= 128) throw new Error('Yarn trace limit');
        path.push(current);
      }
      path.reverse();
    }
    traces.push({ name: record.name, version: record.version, descriptor: record.id, path, reachable: path.length > 0 });
  }
  return {
    file, format, scope, status: 'partial',
    recordCount: records.length, edgeCount, unresolvedCount,
    unsupportedCount: parsed.unsupportedRecords + parsed.entries.length - records.length,
    traces
  };
}

export function classicTraces(parsed, manifest, known) {
  if (!manifest || typeof manifest !== 'object' || Array.isArray(manifest)) return undefined;
  if (Object.hasOwn(manifest, 'workspaces')) return undefined;
  for (const key of ['dependenciesMeta', 'peerDependencies']) {
    if (!Object.hasOwn(manifest, key)) continue;
    const value = manifest[key];
    if (!value || typeof value !== 'object' || Array.isArray(value) || Object.keys(value).length) return undefined;
  }
  return selectorTraces(parsed, manifest, known, {
    format: 'classic-v1', scope, rootSelector: (name, range) => name + '@' + range
  });
}
