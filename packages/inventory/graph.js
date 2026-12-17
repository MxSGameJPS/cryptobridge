import { safeLocation, workspacePatterns, matchesWorkspace } from './workspaces.js';

const sections = ['dependencies', 'optionalDependencies', 'devDependencies', 'peerDependencies'];
const own = (object, key) => Object.hasOwn(object, key);
const packageName = /^(?:@[a-zA-Z0-9._-]+\/)?[a-zA-Z0-9._-]+$/;

function dependencyNames(metadata, root) {
  const names = new Map();
  for (const section of sections) {
    if (!root && section === 'devDependencies') continue;
    const values = metadata[section];
    if (!values || typeof values !== 'object' || Array.isArray(values)) continue;
    for (const name of Object.keys(values)) {
      if (!packageName.test(name) || name.split('/').some(part => part === '.' || part === '..')) continue;
      const kinds = names.get(name) ?? [];
      kinds.push(section);
      names.set(name, kinds);
    }
  }
  return names;
}

function resolveDependency(packages, location, name, peer, countProbe) {
  let parent = location;
  if (peer && parent) {
    const index = parent.lastIndexOf('node_modules/');
    parent = index === -1 ? parent.split('/').slice(0, -1).join('/') : parent.slice(0, index).replace(/\/$/, '');
  }
  while (true) {
    countProbe();
    const candidate = (parent ? parent + '/' : '') + 'node_modules/' + name;
    if (own(packages, candidate)) return candidate;
    if (!parent) return null;
    const index = parent.lastIndexOf('node_modules/');
    parent = index === -1 ? parent.split('/').slice(0, -1).join('/') : parent.slice(0, index).replace(/\/$/, '');
  }
}

export function dependencyGraph(lock) {
  if (![2, 3].includes(lock?.lockfileVersion) || !lock.packages ||
      typeof lock.packages !== 'object' || Array.isArray(lock.packages) || !own(lock.packages, '')) {
    throw new Error('Expected an npm lockfile with a root package');
  }
  const packages = lock.packages;
  const locations = Object.keys(packages).sort();
  if (locations.length > 20000) throw new Error('Dependency graph exceeds package limit');
  const { patterns, unsupported: unsupportedPatterns } = workspacePatterns(packages['']?.workspaces);
  const workspaces = new Set(locations.filter(location => matchesWorkspace(location, patterns) &&
    packages[location] && typeof packages[location] === 'object' && !Array.isArray(packages[location]) && !packages[location].link));
  const links = new Map();
  for (const location of locations) {
    const metadata = packages[location];
    if (!metadata?.link || !safeLocation(location) || !location.startsWith('node_modules/') ||
        !workspaces.has(metadata.resolved)) continue;
    const name = location.slice('node_modules/'.length);
    const targetName = packages[metadata.resolved].name ?? metadata.resolved.split('/').at(-1);
    if (packageName.test(name) && targetName === name) links.set(location, metadata.resolved);
  }
  let probes = 0;
  const countProbe = () => {
    if (++probes > 1000000) throw new Error('Dependency graph resolution limit');
  };
  const nodes = [];
  const edges = [];
  const unresolved = [];
  const unsupported = [];
  if (unsupportedPatterns) unsupported.push('[unsupported workspace patterns]');
  for (const location of workspaces) {
    if (edges.length >= 100000) throw new Error('Dependency graph exceeds edge limit');
    edges.push({ from: '', to: location, name: packageName.test(packages[location].name ?? '') ? packages[location].name : location, kind: 'workspaces' });
  }

  for (const location of locations) {
    const metadata = packages[location];
    if (!metadata || typeof metadata !== 'object' || Array.isArray(metadata)) {
      unsupported.push(!location || safeLocation(location) ? location : '[unsafe package location]');
      continue;
    }
    if (links.has(location)) continue;
    const nested = location.indexOf('/node_modules/');
    const installed = location.startsWith('node_modules/') ||
      (nested > 0 && workspaces.has(location.slice(0, nested)));
    if (location && (!safeLocation(location) || (!installed && !workspaces.has(location)) || metadata.link)) {
      unsupported.push(safeLocation(location) ? location : '[unsafe package location]');
      continue;
    }
    nodes.push(location);
    for (const [name, kinds] of dependencyNames(metadata, location === '' || workspaces.has(location))) {
      for (const kind of kinds) {
        if (edges.length + unresolved.length >= 100000) throw new Error('Dependency graph exceeds edge limit');
        const target = resolveDependency(packages, location, name, kind === 'peerDependencies', countProbe);
        const resolved = links.get(target) ?? target;
        if (resolved !== null && packages[resolved] && !packages[resolved].link) {
          edges.push({ from: location, to: resolved, name, kind });
        } else {
          unresolved.push({ from: location, name, kind });
        }
      }
    }
  }
  const accepted = new Set(nodes);
  const validEdges = edges.filter(edge => {
    if (accepted.has(edge.to)) return true;
    unresolved.push({ from: edge.from, name: edge.name, kind: edge.kind });
    return false;
  });
  return {
    nodes, edges: validEdges, unresolved, unsupported,
    scope: 'npm lockfile placement and declared literal/single-level workspaces; external links, aliases and runtime resolution are not verified'
  };
}

export function traceDependencies(graph, targets) {
  const outgoing = new Map();
  for (const edge of graph.edges) {
    const children = outgoing.get(edge.from) ?? [];
    children.push(edge.to);
    outgoing.set(edge.from, children);
  }
  const queue = [''];
  const previous = new Map([['', null]]);
  for (let i = 0; i < queue.length; i++) {
    const current = queue[i];
    for (const child of outgoing.get(current) ?? []) {
      if (previous.has(child)) continue;
      previous.set(child, current);
      queue.push(child);
    }
  }
  let steps = 0;
  return [...new Set(targets)].sort().map(location => {
    const path = [];
    if (previous.has(location)) {
      for (let current = location; current !== null; current = previous.get(current)) {
        if (++steps > 50000 || path.length >= 128) throw new Error('Dependency graph trace limit');
        path.push(current);
      }
      path.reverse();
    }
    return { location, path, reachable: path.length > 0 };
  });
}
