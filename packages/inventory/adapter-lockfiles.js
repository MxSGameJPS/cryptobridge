import { join } from 'node:path';
import { lstat } from 'node:fs/promises';
import { readSource } from '../core/read-source.js';
import { sourceDigest } from '../scanner/source-integrity.js';
import { matchesWorkspace, workspacePatterns } from './workspaces.js';
import { readYarnClassic } from './yarn-classic.js';
import { readYarnModern } from './yarn-modern.js';
import { pnpmV9Packages, pnpmProjectDocument } from './pnpm-v9.js';
import { pnpmWorkspacePatterns } from './pnpm-workspace.js';

// EN: Internal channel for the adapter version check only; none of these fields enter a report.
// ES: Canal interno solo para la comprobación de versión de adaptadores; ningún campo entra en un informe.
// PT: Canal interno só para a conferência de versão dos adaptadores; nenhum campo entra em relatório.

const exact = /^(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)$/;
const unquoted = value => value.trim().replace(/^(['"])(.*)\1$/, '$2');
const bare = line => line.trim().replace(/^['"]/, '');
const withoutPeers = value => unquoted(value).replace(/\(.*$/, '');

// EN: Only a registry tarball of the same name and version proves what the version number stands for.
// ES: Solo un tarball de registro con el mismo nombre y versión prueba qué significa el número de versión.
// PT: Só um tarball de registro com o mesmo nome e versão prova o que o número de versão representa.
function registryTarball(value, name, version) {
  if (typeof value !== 'string' || !URL.canParse(value)) return false;
  const { protocol, pathname } = new URL(value);
  return /^https?:$/.test(protocol) && pathname.endsWith(`/${name}/-/${name}-${version}.tgz`);
}

function npmEvidence(source, packages) {
  const lock = JSON.parse(source);
  if (![2, 3].includes(lock?.lockfileVersion) || !lock.packages || typeof lock.packages !== 'object' ||
      Array.isArray(lock.packages) || Object.keys(lock.packages).length > 20000) return;
  const entries = {};
  for (const [location, metadata] of Object.entries(lock.packages)) {
    const name = packages.find(item => location === 'node_modules/' + item || location.endsWith('/node_modules/' + item));
    if (!name) continue;
    entries[location] = {
      link: metadata?.link === true,
      foreign: metadata?.resolved !== undefined && !registryTarball(metadata.resolved, name, metadata.version),
      name: typeof metadata?.name === 'string' ? metadata.name : null,
      version: typeof metadata?.version === 'string' ? metadata.version : null
    };
  }
  return { kind: 'npm', entries };
}

// EN: A dropped or aliased record for the same name makes the listed versions unreliable.
// ES: Un registro descartado o con alias del mismo nombre hace poco fiables las versiones listadas.
// PT: Um registro descartado ou com alias do mesmo nome torna as versões listadas pouco confiáveis.
function yarnAmbiguous(source, name, entries) {
  let records = 0;
  let own = false;
  let version;
  for (const line of source.split(/\r?\n/)) {
    if (!line || /^[\s#]/.test(line)) {
      const field = own && /^  (version|resolved) +"?([^"\s]+)"?\s*$/.exec(line);
      if (field?.[1] === 'version') version = field[2];
      else if (field && !registryTarball(field[2], name, version)) return true;
      continue;
    }
    own = false;
    const descriptors = line.replace(/:\s*$/, '').replace(/["']/g, '').split(',').map(item => item.trim())
      .filter(item => item.startsWith(name + '@'));
    if (!descriptors.length) continue;
    if (!descriptors.every(item => /^(?:npm:)?[0-9v.*^~<>=|x +\-]+$/.test(item.slice(name.length + 1)))) return true;
    records++;
    own = true;
  }
  return records !== entries.filter(entry => entry.name === name).length;
}

const patched = value => /^[\d.]+\(patch_hash=/.test(value);

function registryResolution(value, name, version) {
  const body = /^\{(.*)\}$/.exec(value.trim());
  return Boolean(body) && body[1].split(',').every(item => {
    const [, key, text] = /^\s*([A-Za-z]+):\s*(.*?)\s*$/.exec(item) ?? [];
    return key === 'integrity' || key === 'tarball' && registryTarball(unquoted(text), name, version);
  });
}

// EN: An override that only narrows the range keeps the package; a protocol or path swaps what gets installed.
// ES: Un override que solo acota el rango conserva el paquete; un protocolo o ruta cambia lo que se instala.
// PT: Um override que só restringe o intervalo mantém o pacote; protocolo ou caminho troca o que é instalado.
function replaced(line, name) {
  const [, key, value] = /^  (.+?):\s+(.*)$/.exec(line) ?? [];
  return Boolean(key) && `>${unquoted(key)}@`.includes(`>${name}@`) && /[:\/]/.test(value);
}

function pnpmAmbiguous(source, name) {
  let block = '';
  let depth = 0;
  let section = '';
  let version;
  for (const line of source.split(/\r?\n/)) {
    if (!line.trim()) continue;
    const indent = line.length - line.trimStart().length;
    if (!indent) section = line.split(':')[0];
    if (indent <= 2) version = undefined;
    if (section === 'patchedDependencies' && indent === 2 && bare(line).startsWith(name) &&
      /^(?:@|['"]?:)/.test(bare(line).slice(name.length))) return true;
    if (section === 'overrides' && replaced(line, name)) return true;
    const resolution = version && /^    resolution:(.*)$/.exec(line);
    if (resolution && !registryResolution(resolution[1], name, version)) return true;
    if (depth && indent > depth) {
      const field = /^\s+(specifier|version):\s*(.*)$/.exec(line);
      if (field?.[1] === 'specifier' && unquoted(field[2]).includes(':')) return true;
      if (field?.[1] === 'version' && (patched(unquoted(field[2])) || !exact.test(withoutPeers(field[2])))) return true;
      continue;
    }
    depth = 0;
    if (indent <= 4) block = line.trim();
    if (indent === 2 && bare(line).startsWith(name + '@')) {
      const record = unquoted(line.trim().replace(/:(?:\s+\{\})?$/, '')).slice(name.length + 1);
      if (patched(record) || !exact.test(withoutPeers(record))) return true;
      if (section === 'packages') version = record;
      continue;
    }
    const match = /^( {4,})['"]?([^\s'":]+)['"]?:(.*)$/.exec(line);
    if (match?.[2] !== name || /peerDependencies|transitivePeerDependencies/.test(block)) continue;
    if (!match[3].trim()) depth = match[1].length;
    else if (patched(unquoted(match[3])) || !exact.test(withoutPeers(match[3]))) return true;
  }
  return false;
}

function bunAmbiguous({ records, root, parsed }, name) {
  const patches = root.properties.find(item => item.name.text === 'patchedDependencies')?.initializer;
  if (patches && [`"${name}@`, `"${name}"`].some(item => patches.getText(parsed).includes(item))) return true;
  for (const [key, record] of records) {
    const parts = key.split('/');
    const last = parts.at(-2)?.startsWith('@') ? parts.slice(-2).join('/') : parts.at(-1);
    if (last !== name) continue;
    if (record?.name !== name) return true;
    // EN: An empty origin is the default registry; otherwise accept a registry base or the package tarball.
    // ES: Un origen vacío es el registro por defecto; si no, se acepta la base de un registro o el tarball del paquete.
    // PT: Origem vazia é o registro padrão; fora isso, aceita a base de um registro ou o tarball do pacote.
    if (record.origin && !(/^https?:\/\/[^?#]*\/$/.test(record.origin) ||
        registryTarball(record.origin, name, record.version))) return true;
  }
  return false;
}

function flat(packages, found, ambiguous) {
  return { kind: 'flat', packages: Object.fromEntries(packages.map(name => [name, {
    versions: found.filter(item => item.name === name).map(item => item.version),
    ambiguous: ambiguous(name)
  }])) };
}

function yarnEvidence(source, packages) {
  const known = new Set(packages);
  const parsed = readYarnClassic(source, known) ?? readYarnModern(source, known);
  if (parsed) return flat(packages, parsed.packages, name => yarnAmbiguous(source, name, parsed.entries));
}

// EN: The folders the root lockfile describes; an unreadable entry discards them all.
// ES: Las carpetas que describe el lockfile raíz; una entrada ilegible las descarta todas.
// PT: As pastas que o lockfile raiz descreve; uma entrada ilegível descarta todas.
function pnpmImporters(source) {
  const found = new Set();
  let inside = false;
  for (const line of source.split(/\r?\n/)) {
    if (/^\s*(?:#|$)/.test(line)) continue;
    const indent = line.length - line.trimStart().length;
    if (!indent) inside = line.split(':')[0] === 'importers';
    if (!inside || indent !== 2) continue;
    const match = /^  (.+):(?:[ \t]+\{\})?[ \t]*$/.exec(line);
    const key = match && unquoted(match[1]);
    if (!match || found.has(key)) return [];
    found.add(key);
  }
  return [...found];
}

function pnpmEvidence(source, packages) {
  const project = pnpmProjectDocument(source);
  if (project === undefined) return;
  const found = pnpmV9Packages(project, new Set(packages));
  if (found) return { ...flat(packages, found, name => pnpmAmbiguous(project, name)), importers: pnpmImporters(project) };
}

// EN: Loaded on demand because only this reader needs the TypeScript parser.
// ES: Carga bajo demanda: solo este lector necesita el analizador de TypeScript.
// PT: Carregado sob demanda: só este leitor precisa do analisador do TypeScript.
async function bunEvidence(source, packages) {
  const { readBunText } = await import('./bun-text.js');
  const parsed = readBunText(source, new Set(packages));
  if (parsed) return flat(packages, parsed.packages, name => bunAmbiguous(parsed, name));
}

const readers = [
  ['yarn.lock', yarnEvidence], ['pnpm-lock.yaml', pnpmEvidence], ['bun.lock', bunEvidence],
  ['bun.lockb', null], ['npm-shrinkwrap.json', npmEvidence], ['package-lock.json', npmEvidence]
];

export async function collectAdapterEvidence(scope, packages, { limit = 8 * 1024 * 1024, rejectHardLinks = false, expired = () => false } = {}) {
  const result = { workspaces: [], lockfiles: [], digests: [] };
  async function read(file, maximum) {
    const path = join(scope.path, file);
    const source = await readSource(path, maximum, scope, { rejectHardLinks });
    result.digests.push([path, sourceDigest(source), maximum]);
    return source;
  }
  try {
    const manifest = JSON.parse(await read('package.json', Math.min(limit, 1024 * 1024)));
    const { patterns, unsupported } = workspacePatterns(manifest?.workspaces);
    if (!unsupported) result.workspaces = patterns;
  } catch {
    // Without a readable root manifest no workspace is recognized.
  }
  let shrinkwrap = false;
  let pnpmFolders;
  for (const [file, reader] of readers) {
    if (file === 'package-lock.json' && shrinkwrap) continue;
    try {
      await lstat(join(scope.path, file));
    } catch (error) {
      if (error.code !== 'ENOENT') result.lockfiles.push({ file, kind: 'unusable' });
      continue;
    }
    if (file === 'npm-shrinkwrap.json') shrinkwrap = true;
    let evidence;
    try {
      if (reader && !expired()) evidence = await reader(await read(file, limit), packages);
    } catch {
      evidence = undefined;
    }
    const { importers, ...lockfile } = evidence ?? { kind: 'unusable' };
    pnpmFolders ??= importers;
    result.lockfiles.push({ file, ...lockfile });
  }
  // EN: A folder counts only when it matches a pattern and the root lockfile lists what it installs.
  // ES: Una carpeta solo cuenta si coincide con un patrón y el lockfile raíz lista lo que instala.
  // PT: Uma pasta só conta se casa com um padrão e o lockfile raiz lista o que ela instala.
  if (pnpmFolders && !expired()) {
    try {
      const patterns = pnpmWorkspacePatterns(await read('pnpm-workspace.yaml', Math.min(limit, 1024 * 1024)));
      if (patterns) {
        result.workspaces = [...result.workspaces, ...pnpmFolders.filter(folder => matchesWorkspace(folder, patterns))
          .map(base => ({ base, wildcard: false }))];
      }
    } catch {
      // Without a readable pnpm-workspace.yaml no folder is added.
    }
  }
  return result;
}
