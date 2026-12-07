import { selectorTraces } from './yarn-classic-graph.js';

const rangePattern = /^[0-9v.*^~<>=| +\-]{1,100}$/;
const scope = 'root manifest and exact Yarn Modern npm selector matches; not installed paths, peer or virtual resolution, workspace membership or verified semver satisfaction';

export function modernTraces(parsed, manifest, known) {
  return selectorTraces(parsed, manifest, known, {
    format: 'modern-v8',
    scope,
    rootSelector(name, range) {
      const value = range.startsWith('npm:') ? range.slice(4) : range;
      return rangePattern.test(value) ? name + '@npm:' + value : null;
    }
  });
}
