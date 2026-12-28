import { selectorTraces } from './yarn-classic-graph.js';

const rangePattern = /^[0-9v.*^~<>=|x +\-]{1,100}$/;
const scope = 'root manifest and exact Yarn Modern npm selector matches; not installed paths, peer or virtual resolution, workspace membership or verified semver satisfaction';

export function modernTraces(parsed, manifest, known) {
  if (!manifest || typeof manifest !== 'object' || Array.isArray(manifest)) return undefined;
  if (Object.hasOwn(manifest, 'workspaces')) return undefined;
  for (const key of ['peerDependencies', 'peerDependenciesMeta', 'dependenciesMeta']) {
    if (!Object.hasOwn(manifest, key)) continue;
    const value = manifest[key];
    if (!value || typeof value !== 'object' || Array.isArray(value) || Object.keys(value).length) return undefined;
  }
  return selectorTraces(parsed, manifest, known, {
    format: 'modern-v8',
    scope,
    rootSelector(name, range) {
      const value = range.startsWith('npm:') ? range.slice(4) : range;
      return rangePattern.test(value) ? name + '@npm:' + value : null;
    }
  });
}
