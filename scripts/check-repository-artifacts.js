import { spawnSync } from 'node:child_process';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';

const retained = new Map([
  ['reviews/claude-opus-fase1-r5.pdf', '5d8b4a8b3ced80681e44cfcdc3d7970d7f99595d'],
  ['reviews/codex-astra-evidence/repeticao.zip', '12fc27ae591229f4b19c24666cad2ca5053044b8'],
  ['reviews/codex-fase1/avaliacao-cryptobridge-7e8502a.zip', 'b4200eb80945e3eb089ec1cb0cc7685e3e0b4557'],
  ['reviews/codex-fase1/avaliacao-fase-1/parecer.pdf', 'ea051aa10254d1336908cd49df8a1380076d4e55'],
]);
const graphics = new Map([
  ['website/public/share-card.png', '9c356ffcb880bfbfca976d9fabaa2f03747e604c'],
]);
const decoder = new TextDecoder('utf-8', { fatal: true });
const objectId = /^(?:[a-f0-9]{40}|[a-f0-9]{64})$/;
const binaryExtension = /\.(?:exe|dll|so(?:\.\d+)*|dylib|a|o|obj|class|jar|wasm|pyc|bin|zip|tgz|gz|7z|rar|pdf)$/i;
const signatures = ['7f454c46', '4d5a', '0061736d', 'cafebabe', 'feedface', 'feedfacf', 'cefaedfe', 'cffaedfe', '504b0304', '504b0506', '1f8b'];

export function classifyArtifact({ path, oid, mode, bytes }) {
  if (!objectId.test(oid) || !['100644', '100755'].includes(mode)) return 'unsupported-entry';
  if (retained.get(path) === oid) return 'historical-evidence';
  if (graphics.get(path) === oid) return 'known-graphic';
  const prefix = bytes.subarray(0, 4).toString('hex');
  if (binaryExtension.test(path) || signatures.some(signature => prefix.startsWith(signature)) || bytes.includes(0)) return 'unreviewed-binary';
  try {
    const text = decoder.decode(bytes);
    if (text.startsWith('version https://git-lfs.github.com/spec/v1')) return 'external-object-pointer';
    return 'text';
  } catch {
    return 'unreviewed-binary';
  }
}

function git(root, args, input) {
  const result = spawnSync('git', args, { cwd: root, input, maxBuffer: 64 * 1024 * 1024, timeout: 60000, windowsHide: true });
  if (result.error || result.status !== 0) throw new Error('Git object inspection failed');
  return result.stdout;
}

export function inspectArtifacts(root) {
  const listing = decoder.decode(git(root, ['ls-tree', '-r', '-z', '--full-tree', 'HEAD']));
  const records = listing.split('\0').filter(Boolean).map(line => {
    const match = /^(\d+) (blob|commit) ([a-f0-9]+)\t([\s\S]+)$/.exec(line);
    if (!match || !objectId.test(match[3])) throw new Error('Unexpected Git tree entry');
    return { mode: match[1], type: match[2], oid: match[3], path: match[4] };
  });
  if (records.length > 20000) throw new Error('Repository artifact entry limit exceeded');
  const ids = [...new Set(records.filter(record => record.type === 'blob').map(record => record.oid))];
  const output = git(root, ['cat-file', '--batch'], ids.length ? ids.join('\n') + '\n' : '');
  const blobs = new Map();
  let cursor = 0;
  for (const oid of ids) {
    const end = output.indexOf(10, cursor);
    if (end < 0) throw new Error('Incomplete Git object header');
    const match = /^([a-f0-9]+) blob (\d+)$/.exec(output.subarray(cursor, end).toString('ascii'));
    if (!match || match[1] !== oid) throw new Error('Unexpected Git object identity');
    const size = Number(match[2]);
    cursor = end + 1;
    if (!Number.isSafeInteger(size) || size > output.length - cursor - 1 || output[cursor + size] !== 10) throw new Error('Incomplete Git object body');
    blobs.set(oid, output.subarray(cursor, cursor + size));
    cursor += size + 1;
  }
  if (cursor !== output.length) throw new Error('Unexpected Git object data');
  const entries = records.map(record => ({ path: record.path, oid: record.oid, disposition: record.type === 'blob' ? classifyArtifact({ ...record, bytes: blobs.get(record.oid) }) : 'unsupported-entry' }));
  const findings = entries.filter(entry => !['text', 'known-graphic', 'historical-evidence'].includes(entry.disposition));
  return { revision: git(root, ['rev-parse', 'HEAD']).toString('ascii').trim(), entries: entries.length, historicalEvidence: entries.filter(entry => entry.disposition === 'historical-evidence'), graphics: entries.filter(entry => entry.disposition === 'known-graphic'), findings };
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  try {
    const result = inspectArtifacts(process.cwd());
    console.log(JSON.stringify(result, null, 2));
    process.exitCode = result.findings.length ? 1 : 0;
  } catch (error) {
    console.error(error.message);
    process.exitCode = 2;
  }
}
