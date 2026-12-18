"""Reproduce the npm bootstrap inventory offline from a reviewed archive."""
import hashlib
import io
import json
from pathlib import Path
import re
import sys
import tarfile


def inventory(path):
    with path.open('rb') as stream:
        data = stream.read(33554433)
    digest = hashlib.sha512(data).hexdigest()
    source = Path(__file__).with_name('preview-npm12.sh').read_text(encoding='utf-8')
    if len(data) > 33554432 or f"npm_integrity='{digest}'" not in source.splitlines():
        raise ValueError('Unrecognized bootstrap archive')
    rows = {}
    with tarfile.open(fileobj=io.BytesIO(data), mode='r:gz') as archive:
        for entry in archive:
            if not re.fullmatch(r'package/(?:node_modules/(?:@[^/]+/)?[^/]+/)+package.json', entry.name):
                continue
            if not entry.isfile() or entry.name in rows:
                raise ValueError('Invalid or duplicate package manifest')
            raw = archive.extractfile(entry).read()
            package = json.loads(raw)
            if entry.name.split('node_modules/')[-1] != package['name'] + '/package.json':
                raise ValueError('Package name mismatch')
            rows[entry.name] = dict(path=entry.name, name=package['name'], version=package['version'],
                                    manifestSha256=hashlib.sha256(raw).hexdigest())
    if not rows:
        raise ValueError('Missing bundled dependencies')
    return dict(archiveSha512=digest, manifests=[rows[key] for key in sorted(rows)])


if __name__ == '__main__':
    print(json.dumps(inventory(Path(sys.argv[1])), indent=2))
