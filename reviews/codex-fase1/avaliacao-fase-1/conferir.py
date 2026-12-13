"""Confere cópia, modalidades do tar, conteúdo e hashes contra as saídas registradas."""
import hashlib, json, sys, subprocess, tarfile
from pathlib import Path
sha='7e8502ad4444b7d224086b079008f152e6aa6724'
out=Path(sys.argv[1]).resolve()
jobs=json.loads((Path(__file__).parent / 'evidencias/ci-logs.json').read_text())
ci=jobs['150910110769']['dados']
tree=subprocess.check_output(['git','-C',out/'git','ls-tree','-r',sha]).decode().splitlines()
div=[]
for line in tree:
    meta,name=line.split('\t')
    data=Path(name).read_bytes()
    if hashlib.sha1(b'blob '+str(len(data)).encode()+b'\0'+data).hexdigest()!=meta.split()[-1]:div.append(name)
result={'revision':sha,'trackedFiles':len(tree),'differentBlobs':div,'packages':[]}
def examine(path):
    with tarfile.open(path) as f:
        members={e.name:[e.mode,e.size,hashlib.sha256(f.extractfile(e).read()).hexdigest()] for e in f if e.isfile()}
    return hashlib.sha256(path.read_bytes()).hexdigest(),members
for name,i in [('cryptobridge-research',0),('cryptobridge-runtime-research',2)]:
    base=name+'-0.1.0.tgz'
    one,m=examine(out/base)
    two,n=examine(out/'referencias/package-preview/package-preview'/base)
    result['packages'].append(dict(file=base,sha256=one,expected=ci[i]['archiveSha256'],match=one==ci[i]['archiveSha256'],bytes=(out/base).stat().st_size,unpacked=sum(t[1] for t in m.values()),count=len(m),alternativeSha256=two,differentFiles=[k for k in set(m)|set(n) if k not in m or k not in n or m[k][1:]!=n[k][1:]],differentModes=sum(m[k][0]!=n[k][0] for k in set(m)&set(n)),members=m))
print(json.dumps(result,indent=1))
assert not div and all(p['match'] for p in result['packages'])

