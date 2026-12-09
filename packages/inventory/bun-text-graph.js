import ts from 'typescript';
import { selectorTraces } from './yarn-classic-graph.js';

const namePattern = /^(?:@[a-z0-9._-]+\/)?[a-z0-9._-]+$/;
const pathPattern = /^(?:(?:@[a-z0-9._-]+\/)?[a-z0-9._-]+\/)*(?:@[a-z0-9._-]+\/)?[a-z0-9._-]+$/;
const exactVersion = /^(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)$/;
const kinds = ['dependencies', 'devDependencies', 'optionalDependencies'];
const scope = 'Bun root workspace matched to root manifest and unambiguous flat exact-version tuples; not installed paths, nested placement, peer contexts or semver range resolution';

function fields(node) {
  return ts.isObjectLiteralExpression(node) ? new Map(node.properties.map(p => [p.name.text, p.initializer])) : undefined;
}

function requests(node) {
  const map = fields(node);
  if (!map) return undefined;
  const result = new Map();
  for (const [name, value] of map) {
    if (!namePattern.test(name) || !ts.isStringLiteral(value)) return undefined;
    result.set(name, value.text);
  }
  return result;
}

export function bunTraces(parsed, manifest, known) {
  if (!manifest || typeof manifest !== 'object' || Array.isArray(manifest)) return undefined;
  const unsupported = ['overrides', 'resolutions', 'patchedDependencies', 'catalog', 'catalogs', 'workspaces', 'installConfig'];
  if (unsupported.some(key => Object.hasOwn(manifest, key))) return undefined;
  const root = fields(parsed.root);
  if (!root || [...root.keys()].some(key => !['lockfileVersion', 'configVersion', 'workspaces', 'packages'].includes(key))) return undefined;
  if (root.has('configVersion')) {
    const config = root.get('configVersion');
    if (!ts.isNumericLiteral(config) || !['0', '1'].includes(config.getText())) return undefined;
  }
  const workspaces = root.has('workspaces') && fields(root.get('workspaces'));
  if (!workspaces || workspaces.size !== 1 || !workspaces.has('')) return undefined;
  const workspace = fields(workspaces.get(''));
  if (!workspace || [...workspace.keys()].some(key => !['name', 'version', ...kinds].includes(key))) return undefined;
  for (const key of ['name', 'version']) {
    const locked = workspace.get(key);
    if (workspace.has(key) && (!ts.isStringLiteral(locked) || !locked.text.trim() ||
        (Object.hasOwn(manifest, key) && manifest[key] !== locked.text))) return undefined;
    if (Object.hasOwn(manifest, key) && (typeof manifest[key] !== 'string' || !manifest[key].trim())) return undefined;
  }
  for (const key of ['peerDependencies', 'peerDependenciesMeta']) {
    if (!Object.hasOwn(manifest, key)) continue;
    const value = manifest[key];
    if (!value || typeof value !== 'object' || Array.isArray(value) || Object.keys(value).length) return undefined;
  }

  const declared = new Map();
  for (const kind of kinds) {
    const locked = workspace.has(kind) ? requests(workspace.get(kind)) : new Map();
    const current = Object.hasOwn(manifest, kind) ? manifest[kind] : {};
    if (!locked || !current || typeof current !== 'object' || Array.isArray(current)) return undefined;
    const entries = Object.entries(current);
    if (entries.length !== locked.size || entries.some(([name, range]) => typeof range !== 'string' || locked.get(name) !== range)) return undefined;
    for (const [name, range] of entries) {
      if (declared.has(name) && declared.get(name) !== range) return undefined;
      declared.set(name, range);
    }
  }

  const nested = new Set();
  for (const key of parsed.records.keys()) {
    if (key.length > 320 || !pathPattern.test(key)) return undefined;
    if (!namePattern.test(key)) {
      const parts = key.split('/');
      const last = parts.at(-1);
      const before = parts.at(-2);
      nested.add(before.startsWith('@') ? before + '/' + last : last);
    }
  }

  const eligible = new Map();
  for (const [key, record] of parsed.records) {
    if (!record || key !== record.name || nested.has(key)) continue;
    const info = fields(record.info);
    if (!info || [...info.keys()].some(name => !['dependencies', 'optionalDependencies', 'bin'].includes(name))) continue;
    const deps = new Map();
    let invalid = false;
    for (const section of ['dependencies', 'optionalDependencies']) {
      const values = info.has(section) ? requests(info.get(section)) : new Map();
      if (!values) { invalid = true; break; }
      for (const [name, version] of values) {
        if (deps.has(name) && deps.get(name) !== version) invalid = true;
        deps.set(name, version);
      }
    }
    if (!invalid) eligible.set(key, { ...record, deps });
  }
  function target(name, version) {
    return exactVersion.test(version) && eligible.get(name)?.version === version ? name : null;
  }
  let count = 0;
  const entries = [];
  for (const [key, record] of eligible) {
    const dependencies = [];
    for (const [name, version] of record.deps) {
      if (++count > 100000) throw new Error('Bun graph request limit');
      dependencies.push(target(name, version));
    }
    entries.push({ name: record.name, version: record.version, selectors: [key], dependencies });
  }
  return selectorTraces({ entries, unsupportedRecords: parsed.records.size - eligible.size }, manifest, known, {
    file: 'bun.lock', format: 'bun-text-v1', scope,
    rootSelector: (name, version) => target(name, version)
  });
}
