import { join, posix } from 'node:path';
import { lstat } from 'node:fs/promises';
import { performance } from 'node:perf_hooks';
import { adapterEvidence } from '../inventory/index.js';
import { collectAdapterEvidence } from '../inventory/adapter-lockfiles.js';
import { matchesWorkspace } from '../inventory/workspaces.js';
import { adapters, exactVersion, supportedVersion, compareVersions } from './libraries/index.js';
import { boundedLibraries } from './library-coverage.js';
import { adapterRecords } from './adapter-usage.js';

const restrictedLockfileBytes = 2 * 1024 * 1024;
const priority = ['crypto-acquisition-unresolved', 'crypto-binding-escape',
  'crypto-library-unsupported', 'crypto-library-version-unverified', 'crypto-native-unsupported', 'crypto-library-suspected'];
const unverified = Object.freeze({ status: 'unverified' });

function ancestors(file) {
  const result = [];
  for (let dir = posix.dirname(file); dir !== '.'; dir = posix.dirname(dir)) result.push(dir);
  result.push('');
  return result;
}

async function nearestManifest(root, file) {
  for (const dir of ancestors(file)) {
    try {
      await lstat(join(root, dir, 'package.json'));
      return dir;
    } catch (error) {
      if (error.code !== 'ENOENT') return;
    }
  }
}

function judgeVersions(name, versions, method) {
  if (!versions.length || !versions.every(exactVersion)) return unverified;
  const inside = versions.filter(version => supportedVersion(name, version, method)).length;
  if (!inside) return { status: 'unsupported' };
  if (inside !== versions.length) return unverified;
  return { status: 'verified', versions: [...new Set(versions)].sort(compareVersions) };
}

function judgeLockfile(lockfile, file, name, method) {
  if (lockfile.kind === 'flat') {
    const found = lockfile.packages[name];
    return !found || found.ambiguous ? unverified : judgeVersions(name, found.versions, method);
  }
  if (lockfile.kind !== 'npm') return unverified;
  // EN: The nearest installed copy decides; never climb past a link or an alias.
  // ES: Decide la copia instalada más cercana; nunca subir más allá de un enlace o un alias.
  // PT: Decide a cópia instalada mais próxima; nunca subir além de um link ou alias.
  for (const dir of ancestors(file)) {
    const key = (dir ? dir + '/' : '') + 'node_modules/' + name;
    if (!Object.hasOwn(lockfile.entries, key)) continue;
    const entry = lockfile.entries[key];
    if (entry.link || entry.foreign || entry.name !== null && entry.name !== name) return unverified;
    return judgeVersions(name, [entry.version], method);
  }
  return unverified;
}

async function judge(root, evidence, file, name, method, manifests) {
  if (!evidence?.lockfiles.length) return unverified;
  const dir = posix.dirname(file);
  if (!manifests.has(dir)) manifests.set(dir, await nearestManifest(root, file));
  const manifest = manifests.get(dir);
  if (manifest === undefined || manifest !== '' && !matchesWorkspace(manifest, evidence.workspaces)) return unverified;
  const results = evidence.lockfiles.map(lockfile => judgeLockfile(lockfile, file, name, method));
  return results.every(result => JSON.stringify(result) === JSON.stringify(results[0])) ? results[0] : unverified;
}

async function evidenceFor(scope, packages, { restricted, expired, deadline }) {
  if (expired()) return;
  try {
    if (restricted) {
      return await collectAdapterEvidence(scope, packages,
        { limit: restrictedLockfileBytes, rejectHardLinks: true, expired });
    }
    const maxDurationMs = Math.max(1, Math.floor(deadline - performance.now()));
    return await adapterEvidence(scope.path, packages, { maxDurationMs });
  } catch {
    return;
  }
}

function confirmed(operation, versions) {
  const { algorithm, parameters, conditional } = adapterRecords.get(operation);
  const { file, line, column, library, method, purpose, confidence, part } = operation;
  return {
    file, line, column, library, method, purpose,
    ...(conditional && algorithm !== null ? { algorithm: null, possibleAlgorithms: [algorithm], possibleAlgorithmsIncomplete: false }
      : { algorithm, ...(parameters ? { parameters: { ...parameters } } : {}) }),
    libraryVersion: { status: 'verified', ...(versions.length === 1
      ? { version: versions[0] } : { versions: versions.slice(0, 16) }) },
    confidence, ...(part ? { part } : {}), ...(conditional ? { conditional } : {})
  };
}

function addReason(semanticSkipped, entries, file, reason, names) {
  const entry = entries.get(file);
  if (!entry) {
    const added = { file, reason, libraries: boundedLibraries(names) };
    entries.set(file, added);
    semanticSkipped.push(added);
  } else if (priority.includes(entry.reason)) {
    if (priority.indexOf(reason) < priority.indexOf(entry.reason)) entry.reason = reason;
    entry.libraries = boundedLibraries(new Set([...entry.libraries ?? [], ...names]));
  }
}

// EN: `reads` lists files that load an adapter library, so auxiliary-only files are checked too.
// ES: `reads` lista los archivos que cargan una biblioteca con adaptador, para comprobar también los de solo auxiliares.
// PT: `reads` lista os arquivos que carregam biblioteca com adaptador, para conferir também os só de auxiliares.
export async function verifyAdapterVersions({ scope, operations, auxiliaryOperations = [], reads = [], semanticSkipped,
  sources, restricted, expired, deadline }) {
  const adapted = operations.filter(operation => operation.libraryVersion);
  const auxiliary = auxiliaryOperations.filter(item => adapters.has(item.library));
  if (!adapted.length && !reads.length && !auxiliary.length) return;
  const packages = [...new Set([...[...adapted, ...auxiliary].map(item => item.library),
    ...reads.flatMap(read => [...read.libraries, ...(read.defaultNamespaces ?? [])])])].sort();
  const evidence = await evidenceFor(scope, packages, { restricted, expired, deadline });
  for (const [path, digest, limit] of evidence?.digests ?? []) sources.set(path, { digest, limit });
  const decisions = new Map();
  const manifests = new Map();
  const reasons = new Map();
  const kept = [];
  async function decide(file, library, method) {
    const key = library + '\0' + method + '\0' + file;
    if (decisions.has(key)) return decisions.get(key);
    const decision = expired() ? unverified : await judge(scope.path, evidence, file, library, method, manifests);
    decisions.set(key, decision);
    if (decision.status === 'verified') return decision;
    const reason = decision.status === 'unsupported' ? 'crypto-library-unsupported' : 'crypto-library-version-unverified';
    if (!reasons.has(file)) reasons.set(file, new Map());
    const byReason = reasons.get(file);
    if (!byReason.has(reason)) byReason.set(reason, new Set());
    byReason.get(reason).add(library);
    return decision;
  }
  for (const operation of operations) {
    if (!operation.libraryVersion) {
      kept.push(operation);
      continue;
    }
    const decision = await decide(operation.file, operation.library, adapterRecords.get(operation).interval);
    if (decision.status === 'verified') kept.push(confirmed(operation, decision.versions));
    else if (decision.status === 'unverified' && !adapters.get(operation.library)?.warningOnly) kept.push(operation);
  }
  for (const { file, libraries, defaultNamespaces = [] } of reads) {
    for (const library of libraries) await decide(file, library);
    for (const library of defaultNamespaces) await decide(file, library, adapters.get(library).defaultNamespaceInterval);
  }
  operations.length = 0;
  for (const operation of kept) operations.push(operation);
  // EN: An auxiliary of a library with adapter is listed only for a verified version.
  // ES: Un auxiliar de una biblioteca con adaptador solo se lista con versión verificada.
  // PT: Auxiliar de biblioteca com adaptador só é listado com versão verificada.
  const listed = [];
  for (const item of auxiliaryOperations) {
    if (!adapters.has(item.library) || (await decide(item.file, item.library, item.method)).status === 'verified') listed.push(item);
  }
  auxiliaryOperations.length = 0;
  for (const item of listed) auxiliaryOperations.push(item);
  const entries = new Map(semanticSkipped.map(entry => [entry.file, entry]));
  for (const [file, byReason] of reasons) {
    for (const [reason, names] of byReason) addReason(semanticSkipped, entries, file, reason, names);
  }
}
