import { selectorTraces } from './yarn-classic-graph.js';

const namePattern = /^(?:@[a-z0-9._-]+\/)?[a-z0-9._-]+$/;
const versionPattern = /^(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$/;
const rangePattern = /^[0-9v.*^~<>=| +\-]{1,100}$/;
const excludedMetadata = new Set(['peerDependencies', 'peerDependenciesMeta', 'cpu', 'os', 'libc', 'engines', 'conditions']);
const rootKinds = ['dependencies', 'devDependencies', 'optionalDependencies'];
const scope = 'root manifest matched to pnpm root importer and plain snapshot keys; not installed paths, peer contexts, workspace membership or verified semver satisfaction';

function scalar(text) {
  const value = text.trim();
  if (/^'[^']*'$/.test(value) || /^"[^"\\]*"$/.test(value)) return value.slice(1, -1);
  return /^[a-zA-Z0-9@._/*^~<>=|+\-]+$/.test(value) ? value : undefined;
}

function mapping(line, indent, opaque = false) {
  if (line.length <= indent || line[indent] === ' ' || line.search(/[^ ]/) !== indent ||
      /[\n\r\u2028\u2029]/.test(line.slice(indent + 1))) return undefined;
  // EN: Scan separators once; untrusted lines must not cause quadratic backtracking.
  // ES: Recorrer los separadores una sola vez; las líneas no confiables no deben causar retroceso cuadrático.
  // PT: Percorrer os separadores uma única vez; linhas não confiáveis não devem causar retrocesso quadrático.
  let colon = line.indexOf(':', indent + 1);
  while (colon !== -1 && colon !== line.length - 1 && !(line[colon + 1] === ' ' && colon + 2 < line.length)) {
    colon = line.indexOf(':', colon + 1);
  }
  if (colon === -1) return undefined;
  const raw = line.slice(indent, colon);
  const key = scalar(raw) ?? (opaque && /^[a-zA-Z0-9@./_+()%-]+$/.test(raw) ? raw : undefined);
  if (key === undefined) return undefined;
  const rest = line.slice(colon + 1);
  return { key, value: rest === '' ? undefined : rest.replace(/^ +/, '') || ' ' };
}

function exact(name, version) {
  return namePattern.test(name) && typeof version === 'string' && version.length <= 100 &&
    versionPattern.test(version) ? name + '@' + version : null;
}

function packageIdentity(key) {
  const at = key.lastIndexOf('@');
  const name = key.slice(0, at);
  const version = key.slice(at + 1);
  return at > 0 && exact(name, version) === key ? { name, version } : undefined;
}

function rootImporter(lines, manifest) {
  const importer = new Map();
  let section;
  let record;
  const sections = new Set();
  const names = new Set();
  for (const line of lines) {
    const field = mapping(line, 4);
    if (field) {
      if (!rootKinds.includes(field.key) || sections.has(field.key) ||
          (field.value !== undefined && field.value !== '{}')) return undefined;
      sections.add(field.key);
      section = field.value === undefined ? field.key : undefined;
      record = undefined;
      continue;
    }
    const dep = mapping(line, 6);
    if (dep) {
      if (!section || !namePattern.test(dep.key) || dep.value !== undefined) return undefined;
      const id = section + ':' + dep.key;
      if (names.has(id)) return undefined;
      names.add(id);
      record = Object.create(null);
      importer.set(id, record);
      continue;
    }
    const value = mapping(line, 8);
    if (!record || !value || !['specifier', 'version'].includes(value.key) ||
        Object.hasOwn(record, value.key) || value.value === undefined) return undefined;
    record[value.key] = scalar(value.value);
  }
  const targets = new Map();
  for (const section of rootKinds) {
    const declared = manifest[section];
    if (declared === undefined) continue;
    if (!declared || typeof declared !== 'object' || Array.isArray(declared)) return undefined;
    for (const [name, specifier] of Object.entries(declared)) {
      const record = importer.get(section + ':' + name);
      const target = record && typeof specifier === 'string' && rangePattern.test(specifier) && record.specifier === specifier ?
        exact(name, record.version) : null;
      if (typeof specifier !== 'string') continue;
      const id = name + '@' + specifier;
      if (targets.has(id) && targets.get(id) !== target) targets.set(id, null);
      else targets.set(id, target);
    }
  }
  return targets;
}

export function pnpmTraces(source, manifest, known) {
  if (!manifest || typeof manifest !== 'object' || Array.isArray(manifest) ||
      Buffer.byteLength(source, 'utf8') > 8 * 1024 * 1024) return undefined;
  if (manifest.overrides !== undefined || manifest.pnpm?.overrides !== undefined ||
      manifest.pnpm?.patchedDependencies !== undefined || manifest.pnpm?.packageExtensions !== undefined) return undefined;
  const lines = source.split(/\r?\n/);
  if (lines.length > 200000) throw new Error('pnpm graph line limit');
  const sections = new Map();
  let section;
  for (const line of lines) {
    if (line.length > 8192) throw new Error('pnpm graph line length limit');
    if (!line.trim() || /^ *#/.test(line)) continue;
    if (/^[ \t]*\t/.test(line)) return undefined;
    if (!line.startsWith(' ')) {
      const field = mapping(line, 0);
      if (!field || sections.has(field.key)) return undefined;
      section = { value: field.value, lines: [] };
      sections.set(field.key, section);
    } else {
      if (!section || section.value !== undefined) return undefined;
      section.lines.push(line);
    }
  }
  if (scalar(sections.get('lockfileVersion')?.value ?? '') !== '9.0' ||
      ['overrides', 'patchedDependencies', 'packageExtensionsChecksum', 'pnpmfileChecksum'].some(key => sections.has(key))) return undefined;
  const split = name => {
    const data = sections.get(name);
    if (!data || (data.value !== undefined && data.value !== '{}')) return undefined;
    const records = new Map();
    let record;
    for (const line of data.lines) {
      if (/^  \S/.test(line)) {
        const field = mapping(line, 2, true);
        if (!field || records.has(field.key) ||
            (field.value !== undefined && field.value !== '{}')) return undefined;
        if (records.size >= 20000) throw new Error('pnpm graph record limit');
        record = { inline: field.value === '{}', lines: [] };
        records.set(field.key, record);
      } else {
        if (!record || record.inline || !/^ {4,}\S/.test(line)) return undefined;
        record.lines.push(line);
      }
    }
    return records;
  };
  const importers = split('importers');
  const packages = split('packages');
  const snapshots = split('snapshots');
  if (!importers?.has('.') || !packages || !snapshots) return undefined;
  const targets = rootImporter(importers.get('.').lines, manifest);
  if (!targets) return undefined;
  const entries = [];
  let unsupportedRecords = 0;
  let requests = 0;
  for (const [key, snapshot] of snapshots) {
    const identity = packageIdentity(key);
    const metadata = packages.get(key);
    if (!identity || !metadata || key.length > 320 ||
        metadata.lines.some(line => {
          if (!/^    \S/.test(line)) return false;
          const field = mapping(line, 4);
          return !field || excludedMetadata.has(field.key);
        })) {
      unsupportedRecords++;
      continue;
    }
    let kind;
    let invalid = false;
    const seen = new Set();
    const dependencies = [];
    for (const line of snapshot.lines) {
      const field = mapping(line, 4);
      if (field) {
        if (!['dependencies', 'optionalDependencies'].includes(field.key) ||
            seen.has(field.key) || (field.value !== undefined && field.value !== '{}')) { invalid = true; break; }
        seen.add(field.key);
        kind = field.value === undefined ? field.key : undefined;
        continue;
      }
      const dep = mapping(line, 6);
      if (!kind || !dep || !namePattern.test(dep.key) || dep.value === undefined ||
          seen.has(dep.key)) { invalid = true; break; }
      seen.add(dep.key);
      if (++requests > 100000) throw new Error('pnpm graph request limit');
      dependencies.push(exact(dep.key, scalar(dep.value)));
    }
    if (invalid) { unsupportedRecords++; continue; }
    entries.push({ ...identity, selectors: [key], dependencies });
  }
  return selectorTraces({ entries, unsupportedRecords }, manifest, known, {
    file: 'pnpm-lock.yaml', format: 'pnpm-v9', scope,
    rootSelector: (name, specifier) => targets.get(name + '@' + specifier) ?? null
  });
}
