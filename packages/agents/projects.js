import { isAbsolute, join, parse, relative, resolve } from 'node:path';
import { openScope, verifyDirectory } from '../core/read-source.js';

const idPattern = /^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$/;
const segmentPattern = /^[A-Za-z0-9_-][A-Za-z0-9._-]{0,127}$/;
const reserved = /^(?:CON|PRN|AUX|NUL|COM[0-9]|LPT[0-9])(?:\.|$)/i;
const excluded = new Set(['node_modules', 'coverage', 'dist', 'secret', 'secrets',
  'credential', 'credentials', 'private', 'key', 'keys']);

function projectPath(value) {
  return typeof value === 'string' && value.length <= 512 &&
    value.split('/').length <= 16 && value.split('/').every(part =>
      segmentPattern.test(part) && !part.endsWith('.') && !reserved.test(part) &&
      !excluded.has(part.toLowerCase()));
}

function registrations(options) {
  if (!options || Object.keys(options).length !== 1 || !Object.hasOwn(options, 'projects') ||
      !Array.isArray(options.projects) || options.projects.length > 32) {
    throw new TypeError('Invalid project workspace configuration');
  }
  const entries = new Map();
  const paths = [];
  for (const entry of options.projects) {
    if (!entry || Object.keys(entry).length !== 2 || !Object.hasOwn(entry, 'id') ||
        !Object.hasOwn(entry, 'path') || typeof entry.id !== 'string' ||
        !idPattern.test(entry.id) || !projectPath(entry.path) || entries.has(entry.id)) {
      throw new TypeError('Invalid project registration');
    }
    const folded = entry.path.toLowerCase();
    if (paths.some(path => path === folded || path.startsWith(folded + '/') ||
        folded.startsWith(path + '/'))) throw new TypeError('Overlapping project registration');
    paths.push(folded);
    entries.set(entry.id, entry.path);
  }
  return entries;
}

function fixedScope(scope) {
  return Object.freeze({ path: scope.path,
    identity: Object.freeze({ dev: scope.identity.dev, ino: scope.identity.ino }) });
}

export async function registerProjectWorkspace(root, options) {
  if (typeof root !== 'string' || !isAbsolute(root) || resolve(root) === parse(resolve(root)).root) {
    throw new TypeError('Expected explicit absolute project workspace');
  }
  const entries = registrations(options);
  const projects = new Map();
  let workspace;
  try {
    workspace = fixedScope(await openScope(root));
    if (workspace.path === parse(workspace.path).root) throw new Error('Invalid workspace root');
    for (const [id, path] of entries) {
      const target = join(workspace.path, ...path.split('/'));
      await verifyDirectory(workspace, target);
      const scope = fixedScope(await openScope(target));
      if (relative(target, scope.path) !== '' || [...projects.values()].some(previous =>
        previous.identity.dev === scope.identity.dev && previous.identity.ino === scope.identity.ino)) {
        throw new Error('Invalid project identity');
      }
      await verifyDirectory(workspace, target);
      await verifyDirectory(scope, target);
      projects.set(id, scope);
    }
    await verifyDirectory(workspace, workspace.path);
  } catch {
    throw new Error('Project workspace unavailable');
  }
  return Object.freeze({
    projectScanEnabled: projects.size > 0,
    registeredScope(id) {
      return typeof id === 'string' && idPattern.test(id) ? projects.get(id) ?? null : null;
    },
    async resolveProject(id) {
      if (typeof id !== 'string' || !idPattern.test(id) || !projects.has(id)) return null;
      const scope = projects.get(id);
      try {
        await verifyDirectory(workspace, scope.path);
        await verifyDirectory(scope, scope.path);
        return scope;
      } catch {
        return null;
      }
    }
  });
}
