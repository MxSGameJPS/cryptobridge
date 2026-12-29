import { constants } from 'node:fs';
import { lstat, open, rename, rm, stat, writeFile } from 'node:fs/promises';
import { dirname, join } from 'node:path';
import { randomUUID } from 'node:crypto';
import { reportPrefix } from '../reports/html.js';

const marker = '<meta name="generator" content="CryptoBridge report">';

function refuse(message) {
  return Object.assign(new Error(message), { diagnostic: message });
}

// The file is opened first and checked through its handle, so it cannot be swapped between the check and the read.
// Returns undefined for a link, a folder or a device. Windows has no O_NOFOLLOW, so the path must name the same file.
async function openRegular(path) {
  let handle;
  try {
    handle = await open(path, constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0) | (constants.O_NONBLOCK ?? 0));
    const [opened, named] = [await handle.stat({ bigint: true }), await lstat(path, { bigint: true })];
    if (opened.isFile() && named.isFile() && opened.ino === named.ino && opened.dev === named.dev) return handle;
  } catch (error) {
    await handle?.close();
    handle = undefined;
    const dangling = error.code === 'ENOENT' && await lstat(path).catch(() => undefined);
    if (!dangling && !['ELOOP', 'EMLINK', 'EISDIR', 'ENXIO'].includes(error.code)) throw error;
  }
  await handle?.close();
}

// EN: Only a regular file that starts like our own report may be replaced; a link is never followed.
// ES: Solo se reemplaza un archivo común que empiece como nuestro informe; nunca se sigue un enlace.
// PT: Só um arquivo comum que comece como o nosso relatório é substituído; link nunca é seguido.
export async function checkDestination(path) {
  let handle;
  try {
    handle = await openRegular(path);
  } catch (error) {
    if (error.code !== 'ENOENT') throw error;
    // A missing folder fails here, before the analysis, instead of after it.
    if ((await stat(dirname(path))).isDirectory()) return;
    throw error;
  }
  if (!handle) throw refuse('The report destination is not a regular file; choose another with --output.');
  try {
    const head = Buffer.alloc(1024);
    const { bytesRead } = await handle.read(head, 0, head.length, 0);
    if (!head.subarray(0, bytesRead).includes(marker)) {
      throw refuse('The report destination exists and was not created by CryptoBridge; choose another with --output.');
    }
  } finally {
    await handle.close();
  }
}

// EN: True only for a regular file that starts exactly like a report of this version; anything else is analyzed.
// ES: Verdadero solo para un archivo común que empiece exactamente como un informe de esta versión.
// PT: Verdadeiro só para arquivo comum que comece exatamente como um relatório desta versão.
export async function isSavedReport(path) {
  try {
    const handle = await openRegular(path);
    if (!handle) return false;
    try {
      for (const lang of ['en', 'pt', 'es']) {
        const prefix = Buffer.from(reportPrefix(lang));
        const head = Buffer.alloc(prefix.length);
        const { bytesRead } = await handle.read(head, 0, head.length, 0);
        if (bytesRead === prefix.length && head.equals(prefix)) return true;
      }
      return false;
    } finally {
      await handle.close();
    }
  } catch {
    return false;
  }
}

export async function writeReport(path, content) {
  await checkDestination(path);
  const temporary = join(dirname(path), '.cryptobridge-' + randomUUID() + '.tmp');
  try {
    await writeFile(temporary, content, { flag: 'wx', mode: 0o600 });
    await rename(temporary, path);
  } catch (error) {
    await rm(temporary, { force: true });
    throw error;
  }
}
