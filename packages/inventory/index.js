import { join, resolve } from 'node:path';
import { Worker } from 'node:worker_threads';
import { performance } from 'node:perf_hooks';
import { lstat, opendir } from 'node:fs/promises';
import { safeLocation, workspacePatterns, matchesWorkspace } from './workspaces.js';
import { readSource, openScope, verifyDirectory } from '../core/read-source.js';
import { dependencyGraph, traceDependencies } from './graph.js';
import { readYarnClassic } from './yarn-classic.js';
import { classicTraces } from './yarn-classic-graph.js';
import { readYarnModern } from './yarn-modern.js';
import { modernTraces } from './yarn-modern-graph.js';
import { pnpmV9Packages, pnpmProjectDocument } from './pnpm-v9.js';
import { pnpmTraces } from './pnpm-v9-graph.js';
import { readBunText } from './bun-text.js';
import { bunTraces } from './bun-text-graph.js';

const known = new Set([
  'jose', 'jsonwebtoken', 'node-forge', 'crypto-js', 'elliptic',
  '@noble/curves', '@noble/post-quantum', '@noble/hashes', '@noble/ciphers',
  'libsodium-wrappers', 'bcrypt', 'argon2', 'tweetnacl', 'node-rsa', 'openpgp',
  'bcryptjs', 'jwt-simple', 'sjcl', 'ssh2', 'node-jose', 'scrypt-js', 'js-sha256',
  'md5', 'sha1', '@peculiar/webcrypto', 'asn1.js', 'libsodium-wrappers-sumo',
  'sodium-native', 'hash.js', 'js-sha3', 'js-sha512', '@peculiar/asn1-schema',
  'pkijs', 'jwa', 'jws', 'paseto', 'otplib', 'speakeasy', 'webcrypto-core', 'cookie-signature',
  'web-push', 'notp', 'password-hash', 'radius', 'nostr-tools', 'otpauth', 'apache-md5',
  'unix-crypt-td-js'
]);

function safeRange(value) {
  return typeof value === 'string' && /^[0-9v.*^~<>=| +\-]{1,100}$/.test(value)
    ? value : '[non-semver specification omitted]';
}

const sections = ['dependencies', 'devDependencies', 'optionalDependencies', 'peerDependencies'];

function declarations(result, manifest, workspace) {
  for (const section of sections) {
    const values = manifest[section];
    if (!values || typeof values !== 'object' || Array.isArray(values)) continue;
    for (const [name, range] of Object.entries(values)) {
      if (known.has(name)) result.dependencies.push({
        name, range: safeRange(range), section, status: 'review-usage',
        ...(workspace ? { workspace } : {})
      });
    }
  }
}

async function safeDirectory(scope, location) {
  const path = join(scope.path, location);
  await verifyDirectory(scope, path);
  return path;
}

async function workspaceManifests(scope, manifest, result) {
  const { patterns, unsupported } = workspacePatterns(manifest.workspaces);
  if (unsupported) result.warnings.push('Unsupported workspace patterns');
  const locations = new Set();
  let visited = 0;
  let limited = false;
  for (const { base, wildcard } of patterns) {
    if (limited) break;
    try {
      const dir = await safeDirectory(scope, base);
      if (!wildcard) locations.add(base);
      else {
        for await (const entry of await opendir(dir)) {
          if (++visited > 20000 || locations.size >= 1024) { limited = true; break; }
          if (entry.isDirectory() && !entry.isSymbolicLink() && safeLocation(entry.name) &&
              !['node_modules', '.git'].includes(entry.name)) locations.add(base + '/' + entry.name);
          else if (entry.isSymbolicLink()) result.warnings.push('Workspace symbolic link skipped');
        }
      }
    } catch {
      result.warnings.push('Workspace directory could not be read safely');
    }
  }
  if (limited) result.warnings.push('Workspace discovery limit reached');
  let manifestBytes = 0;
  for (const location of [...locations].sort()) {
    try {
      const dir = await safeDirectory(scope, location);
      const source = await readSource(join(dir, 'package.json'), 1024 * 1024, scope);
      manifestBytes += Buffer.byteLength(source, 'utf8');
      if (manifestBytes > 16 * 1024 * 1024) {
        result.warnings.push('Workspace manifest byte limit reached');
        break;
      }
      const value = JSON.parse(source);
      if (!value || typeof value !== 'object' || Array.isArray(value)) throw new Error('Invalid manifest');
      result.workspaces.push(location);
      declarations(result, value, location);
    } catch (error) {
      if (error.code !== 'ENOENT' || patterns.some(p => !p.wildcard && p.base === location)) {
        result.warnings.push('Workspace manifest could not be read or parsed');
      }
    }
  }
}

function incompleteInventory(warning) {
  return { dependencies: [], resolved: [], warnings: [warning], graph: null,
    workspaces: [], lockfiles: [], incomplete: true };
}

function checkDuration(maxDurationMs) {
  if (!Number.isSafeInteger(maxDurationMs) || maxDurationMs < 1 || maxDurationMs > 120000) {
    throw new TypeError('Expected maxDurationMs between 1 and 120000');
  }
}

export async function inventory(root, { maxDurationMs = 30000 } = {}) {
  checkDuration(maxDurationMs);
  return runWorker(resolve(root), maxDurationMs);
}

// Internal to the scanner's adapter version check; not part of the inventory report.
export async function adapterEvidence(root, packages, { maxDurationMs = 30000 } = {}) {
  checkDuration(maxDurationMs);
  const result = await runWorker({ root: resolve(root), packages }, maxDurationMs);
  return result.incomplete ? undefined : result;
}

function runWorker(workerData, maxDurationMs) {
  const deadline = performance.now() + maxDurationMs;
  return new Promise((resolveResult, reject) => {
    const worker = new Worker(new URL('./worker.js', import.meta.url), {
      workerData, execArgv: [], env: {},
      resourceLimits: { maxOldGenerationSizeMb: 256, maxYoungGenerationSizeMb: 32, stackSizeMb: 4 }
    });
    let result;
    let error;
    let timedOut = false;
    let started = false;
    const timer = setTimeout(() => {
      timedOut = true;
      if (started) worker.terminate().catch(reject);
    }, Math.max(0, deadline - performance.now()));
    worker.on('message', value => {
      if (value === 'ready') {
        if (timedOut || performance.now() >= deadline) {
          timedOut = true;
          worker.postMessage('cancel');
        } else {
          started = true;
          worker.postMessage('start');
        }
      } else if (started) result = value;
    });
    worker.once('messageerror', value => {
      error = value;
      if (started) worker.terminate().catch(reject);
      else worker.postMessage('cancel');
    });
    worker.once('error', value => { error = value; });
    worker.once('exit', code => {
      clearTimeout(timer);
      if (timedOut || performance.now() >= deadline) {
        resolveResult(incompleteInventory('Inventory processing time limit reached'));
      } else if (error?.code === 'ERR_WORKER_OUT_OF_MEMORY') {
        resolveResult(incompleteInventory('Inventory worker memory limit reached'));
      } else if (error) reject(error);
      else if (code !== 0 || !result) resolveResult(incompleteInventory('Inventory worker did not complete'));
      else resolveResult(result);
    });
  });
}

export async function collectInventory(root) {
  const result = { dependencies: [], resolved: [], warnings: [], graph: null, workspaces: [], lockfiles: [] };
  let manifest;
  const scope = await openScope(root);
  root = scope.path;
  try {
    manifest = JSON.parse(await readSource(join(root, 'package.json'), 1024 * 1024, scope));
    if (!manifest || typeof manifest !== 'object' || Array.isArray(manifest)) throw new Error('Invalid manifest');
    declarations(result, manifest);
    await workspaceManifests(scope, manifest, result);
  } catch (error) {
    result.warnings.push(error.code === 'ENOENT' ? 'No root package.json' : 'Root package.json could not be read or parsed');
  }

  try {
    await lstat(join(root, 'yarn.lock'));
    try {
      const source = await readSource(join(root, 'yarn.lock'), 8 * 1024 * 1024, scope);
      const classic = readYarnClassic(source, known);
      const modern = classic === undefined ? readYarnModern(source, known) : undefined;
      const packages = classic?.packages ?? modern?.packages;
      if (packages === undefined) {
        result.lockfiles.push({ file: 'yarn.lock', status: 'unsupported' });
        result.warnings.push('Unsupported dependency lockfile: yarn.lock');
      } else {
        result.lockfilePackages = packages;
        result.lockfiles.push({ file: 'yarn.lock', status: 'partial' });
        result.warnings.push((classic === undefined ? 'Yarn Modern v8' : 'Yarn Classic') + ' lockfile package evidence only; dependency graph unavailable');
        if (classic || modern) {
          try {
            const graph = classic ? classicTraces(classic, manifest, known) : modernTraces(modern, manifest, known);
            if (graph) {
              result.lockfileGraphs = [graph];
              result.warnings[result.warnings.length - 1] = (classic ? 'Yarn Classic' : 'Yarn Modern v8') + ' lockfile evidence and selector traces only; installed dependency graph unavailable';
            }
          } catch {
            result.warnings.push((classic ? 'Yarn Classic' : 'Yarn Modern v8') + ' selector graph could not be constructed within supported limits');
          }
        }
      }
    } catch {
      result.lockfiles.push({ file: 'yarn.lock', status: 'unreadable' });
      result.warnings.push('Yarn lockfile could not be read or parsed within supported limits');
    }
  } catch (error) {
    if (error.code !== 'ENOENT') result.warnings.push('Lockfile presence could not be verified: yarn.lock');
  }
  try {
    await lstat(join(root, 'pnpm-lock.yaml'));
    try {
      const source = await readSource(join(root, 'pnpm-lock.yaml'), 8 * 1024 * 1024, scope);
      const project = pnpmProjectDocument(source);
      const packages = project === undefined ? undefined : pnpmV9Packages(project, known);
      if (packages === undefined) {
        result.lockfiles.push({ file: 'pnpm-lock.yaml', status: 'unsupported' });
        result.warnings.push('Unsupported dependency lockfile: pnpm-lock.yaml');
      } else {
        result.lockfilePackages = [...(result.lockfilePackages ?? []), ...packages];
        result.lockfiles.push({ file: 'pnpm-lock.yaml', status: 'partial' });
        result.warnings.push('pnpm v9 lockfile package-key evidence only; dependency graph unavailable');
        try {
          const graph = pnpmTraces(project, manifest, known);
          if (graph) {
            result.lockfileGraphs = [...(result.lockfileGraphs ?? []), graph];
            result.warnings[result.warnings.length - 1] = 'pnpm v9 lockfile evidence and snapshot traces only; installed dependency graph unavailable';
          }
        } catch {
          result.warnings.push('pnpm v9 snapshot graph could not be constructed within supported limits');
        }
      }
    } catch {
      result.lockfiles.push({ file: 'pnpm-lock.yaml', status: 'unreadable' });
      result.warnings.push('pnpm lockfile could not be read or parsed within supported limits');
    }
  } catch (error) {
    if (error.code !== 'ENOENT') result.warnings.push('Lockfile presence could not be verified: pnpm-lock.yaml');
  }
  try {
    await lstat(join(root, 'bun.lock'));
    try {
      const parsed = readBunText(await readSource(join(root, 'bun.lock'), 8 * 1024 * 1024, scope), known);
      const packages = parsed?.packages;
      if (packages === undefined) {
        result.lockfiles.push({ file: 'bun.lock', status: 'unsupported' });
        result.warnings.push('Unsupported dependency lockfile: bun.lock');
      } else {
        result.lockfilePackages = [...(result.lockfilePackages ?? []), ...packages];
        result.lockfiles.push({ file: 'bun.lock', status: 'partial' });
        result.warnings.push(parsed.versionLiteral === '2'
          ? 'Bun text v2 lockfile package evidence only; dependency graph and integrity verification unavailable'
          : 'Bun text v1 lockfile package evidence only; dependency graph unavailable');
        try {
          const graph = bunTraces(parsed, manifest, known);
          if (graph) {
            result.lockfileGraphs = [...(result.lockfileGraphs ?? []), graph];
            result.warnings[result.warnings.length - 1] = 'Bun text v1 lockfile evidence and flat exact-version traces only; installed dependency graph unavailable';
          }
        } catch {
          result.warnings.push('Bun text v1 graph could not be constructed within supported limits');
        }
      }
    } catch {
      result.lockfiles.push({ file: 'bun.lock', status: 'unreadable' });
      result.warnings.push('Bun lockfile could not be read or parsed within supported limits');
    }
  } catch (error) {
    if (error.code !== 'ENOENT') result.warnings.push('Lockfile presence could not be verified: bun.lock');
  }
  for (const file of ['bun.lockb']) {
    try {
      await lstat(join(root, file));
      result.lockfiles.push({ file, status: 'unsupported' });
      result.warnings.push('Unsupported dependency lockfile: ' + file);
    } catch (error) {
      if (error.code !== 'ENOENT') result.warnings.push('Lockfile presence could not be verified: ' + file);
    }
  }
  let lockfile = 'package-lock.json';
  try {
    await lstat(join(root, 'npm-shrinkwrap.json'));
    lockfile = 'npm-shrinkwrap.json';
    try {
      await lstat(join(root, 'package-lock.json'));
      result.lockfiles.push({ file: 'package-lock.json', status: 'superseded' });
    } catch (error) {
      if (error.code !== 'ENOENT') result.warnings.push('Secondary npm lockfile presence could not be verified');
    }
  } catch (error) {
    if (error.code !== 'ENOENT') {
      result.warnings.push('npm shrinkwrap presence could not be verified');
      return result;
    }
  }
  try {
    const lock = JSON.parse(await readSource(join(root, lockfile), 8 * 1024 * 1024, scope));
    if (![2, 3].includes(lock?.lockfileVersion) || !lock.packages || typeof lock.packages !== 'object' || Array.isArray(lock.packages) || Object.keys(lock.packages).length > 20000) {
      result.lockfiles.push({ file: lockfile, status: 'unsupported' });
      result.warnings.push('Unsupported npm lockfile format');
      return result;
    }
    result.lockfiles.push({ file: lockfile, status: 'parsed' });
    for (const [location, metadata] of Object.entries(lock.packages)) {
      if (!safeLocation(location)) continue;
      const index = ('/' + location).lastIndexOf('/node_modules/');
      if (index === -1) continue;
      const name = location.slice(index + 'node_modules/'.length);
      if (!known.has(name) || metadata?.link) continue;
      result.resolved.push({
        name,
        version: safeRange(metadata?.version),
        location,
        status: 'review-usage'
      });
    }
    result.resolved.sort((a, b) => a.location < b.location ? -1 : a.location > b.location ? 1 : 0);
    if (Object.hasOwn(lock.packages, '') && lock.packages[''] && typeof lock.packages[''] === 'object') {
      try {
        const graph = dependencyGraph(lock);
        const { patterns } = workspacePatterns(lock.packages[''].workspaces);
        const lockedWorkspaces = graph.nodes.filter(location => matchesWorkspace(location, patterns));
        if (JSON.stringify(lockedWorkspaces.sort()) !== JSON.stringify(result.workspaces)) result.warnings.push('Workspace manifests and npm lockfile entries differ');
        result.graph = {
          packageCount: graph.nodes.length,
          edgeCount: graph.edges.length,
          unresolvedCount: graph.unresolved.length,
          unsupportedCount: graph.unsupported.length,
          traces: traceDependencies(graph, result.resolved.map(item => item.location)),
          scope: graph.scope
        };
        if (graph.unresolved.length || graph.unsupported.length) {
          result.warnings.push('Dependency graph contains unresolved or unsupported entries');
        }
      } catch {
        result.warnings.push('Dependency graph could not be constructed within supported limits');
      }
    } else {
      result.warnings.push('Lockfile root package entry missing; dependency graph unavailable');
    }
  } catch (error) {
    if (error.code !== 'ENOENT') {
      result.lockfiles.push({ file: lockfile, status: 'unreadable' });
      result.warnings.push('npm lockfile could not be read or parsed');
    } else if (result.workspaces.length) result.warnings.push('Workspace dependency graph requires a supported npm lockfile');
  }

  result.warnings = [...new Set(result.warnings)];
  return result;
}
