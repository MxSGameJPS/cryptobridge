"""Consulta fontes públicas, sem autenticação, e guarda somente metadados de identificação."""
import concurrent.futures
import hashlib
import json
import re
import subprocess
import urllib.parse
from pathlib import Path
from datetime import datetime, timezone
from html import unescape

base = "https://api.github.com/repos/MxSGameJPS/CryptoBridge"
run_id = 47976868910
sources = {
    "CBOMkit": "https://github.com/IBM/CBOMkit",
    "Sonar Cryptography": "https://github.com/IBM/sonar-cryptography",
    "CodeQL JS e TS": "https://codeql.github.com/docs/codeql-language-guides/codeql-for-javascript/",
    "cdxgen": "https://github.com/CycloneDX/cdxgen",
    "OPA": "https://www.openpolicyagent.org/docs",
    "liboqs": "https://openquantumsafe.org/liboqs/",
    "FIPS 203": "https://csrc.nist.gov/pubs/fips/203/final",
    "FIPS 204": "https://csrc.nist.gov/pubs/fips/204/final",
    "FIPS 205": "https://csrc.nist.gov/pubs/fips/205/final",
    "RFC 7518": "https://www.rfc-editor.org/rfc/rfc7518.html",
    "RFC 8032": "https://www.rfc-editor.org/rfc/rfc8032.html",
    "Web Crypto": "https://www.w3.org/TR/WebCryptoAPI/",
    "CycloneDX 1.6": "https://cyclonedx.org/docs/1.6/json/",
}
def get(url):
    return subprocess.check_output(["curl","--fail","--silent","--show-error","--location",
                                    "--max-time","40","--retry","1",url])
def source(item):
    label,url=item
    try:
        body=get(url)
        title=re.search(r"<title[^>]*>(.*?)</title>",body.decode(errors="replace"),re.S|re.I)
        return dict(nome=label,url=url,titulo=unescape(" ".join(title[1].split())) if title else None,
                    sha256=hashlib.sha256(body).hexdigest())
    except subprocess.CalledProcessError as err:
        return dict(nome=label,url=url,erro=err.returncode)
def fields(data, keys):
    return {k:data.get(k) for k in keys.split()}
def run_fields(r):
    return fields(r,"id run_number head_sha head_branch event status conclusion html_url created_at updated_at")
run = json.loads(get(f"{base}/actions/runs/{run_id}"))
assert run["head_sha"] == "fe7c82c0e05aa9b9eaedea810de2a43d9575ebe2"
jobs=json.loads(get(f"{base}/actions/runs/{run_id}/jobs?per_page=100"))["jobs"]
history=[]
for prefix in ["0c7e200", "02eff65", "6ead6de", "9874396", "fe7c82c"]:
    sha=subprocess.check_output(["git","rev-parse",prefix],text=True).strip()
    url=f"{base}/actions/runs?head_sha={sha}&per_page=100"
    history.append(dict(sha=sha,runs=[run_fields(r) for r in json.loads(get(url))["workflow_runs"]]))
with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
    refs=list(pool.map(source,sources.items()))
print(json.dumps(dict(consulteiEm=datetime.now(timezone.utc).isoformat(), workflow=run_fields(run),
    jobs=[fields(j,"name conclusion status html_url") for j in jobs],historico=history,fontes=refs),
    indent=2, ensure_ascii=False))

