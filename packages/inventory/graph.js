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

function resolveDependency(packages, location, name, peer) {
  let parent = location;
  if (peer && parent) {
    const index = parent.lastIndexOf('node_modules/');
    parent = index === -1 ? '' : parent.slice(0, index).replace(/\/$/, '');
  }
  while (true) {
    const candidate = (parent ? parent + '/' : '') + 'node_modules/' + name;
    if (own(packages, candidate)) return candidate;
    if (!parent) return null;
    const index = parent.lastIndexOf('node_modules/');
    parent = index === -1 ? '' : parent.slice(0, index).replace(/\/$/, '');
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
  const nodes = [];
  const edges = [];
  const unresolved = [];
  const unsupported = [];

  for (const location of locations) {
    const metadata = packages[location];
    if (!metadata || typeof metadata !== 'object' || Array.isArray(metadata)) {
      unsupported.push(location);
      continue;
    }
    if (location && (!location.startsWith('node_modules/') || metadata.link ||
        location.split('/').some(part => !part || part === '.' || part === '..'))) {
      unsupported.push(location);
      continue;
    }
    nodes.push(location);
    for (const [name, kinds] of dependencyNames(metadata, location === '')) {
      for (const kind of kinds) {
        if (edges.length + unresolved.length >= 100000) throw new Error('Dependency graph exceeds edge limit');
        const target = resolveDependency(packages, location, name, kind === 'peerDependencies');
        if (target !== null && packages[target] && !packages[target].link) {
          edges.push({ from: location, to: target, name, kind });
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
    scope: 'npm lockfile placement only; workspace links, aliases and runtime resolution are not verified'
  };
}

export function traceDependencies(graph, targets) {
  const reverse = new Map();
  for (const edge of graph.edges) {
    const incoming = reverse.get(edge.to) ?? [];
    incoming.push(edge.from);
    reverse.set(edge.to, incoming);
  }
  const traces = [];
  for (const target of [...new Set(targets)].sort()) {
    const queue = [target];
    const next = new Map([[target, null]]);
    for (let i = 0; i < queue.length; i++) {
      const current = queue[i];
      if (current === '') break;
      for (const parent of reverse.get(current) ?? []) {
        if (next.has(parent)) continue;
        next.set(parent, current);
        queue.push(parent);
      }
    }
    const path = [];
    if (next.has('')) {
      let current = '';
      while (current !== null) {
        path.push(current);
        current = next.get(current);
      }
    }
    traces.push({ location: target, path, reachable: path.length > 0 });
  }
  return traces;
}
