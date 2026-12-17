// Lexical flood fixture: 8 x ~1 MiB files of algorithm mentions in comments. Synthetic.
import { mkdtemp, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
const dir = await mkdtemp(join(tmpdir(), 'cb-flood-'));
const line = '// md5 sha1 rsa des rc4 md5 sha1 rsa des rc4 md5 sha1 rsa des rc4 md5 sha1 rsa des rc4\n';
const body = line.repeat(Math.floor((1024 * 1024 - 100) / line.length));
await writeFile(join(dir, 'package.json'), '{"name":"f","version":"0.0.0"}');
for (let i = 0; i < 8; i++) await writeFile(join(dir, `f${i}.js`), body);
console.log(dir);
