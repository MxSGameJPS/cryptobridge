"""Verifica destinos locais nos documentos HTML e no README distribuídos no tarball."""
import html.parser
import json
from pathlib import Path
import posixpath
import re
import subprocess
import sys
import urllib.parse

class Links(html.parser.HTMLParser):
    def __init__(self):
        super().__init__()
        self.links = []
    def handle_starttag(self, tag, attrs):
        if tag in {"a", "link"}:
            value = dict(attrs).get("href")
            if value:
                self.links.append(value)

root = Path(sys.argv[1]).resolve()
pack = json.loads(subprocess.check_output(
    ["npm", "pack", "--dry-run", "--ignore-scripts", "--json"], cwd=root))[0]
included = {f["path"] for f in pack["files"]}
checks = []
for src in sorted(included):
    if not (src.startswith("doc/") and src.endswith(".html") or src == "README.md"):
        continue
    content = (root / src).read_text()
    if src.endswith(".md"):
        urls = re.findall(r"\[[^\]]*\]\(([^ )]+)\)", content)
    else:
        parser = Links()
        parser.feed(content)
        urls = parser.links
    for url in sorted(set(urls)):
        dest = urllib.parse.urlsplit(url)
        if dest.scheme or dest.netloc or not dest.path:
            continue
        path = posixpath.normpath(posixpath.join(posixpath.dirname(src), urllib.parse.unquote(dest.path)))
        exists = path in included or any(f.startswith(path + "/") for f in included)
        checks.append(dict(origem=src, destino=path, checkout=(root / path).exists(), pacote=exists))
print(json.dumps(dict(verificados=len(checks), ausentes=[c for c in checks if not c["pacote"]],
                      arquivosAnalisados=sorted({c["origem"] for c in checks})), indent=2))

