"""Varredura integral por bloco de arquivos e histórico, referências cruzadas e links internos."""
import hashlib,json,re,subprocess,sys
from pathlib import Path
from lxml import html
repo=Path(sys.argv[1]).resolve()
revision='7e8502ad4444b7d224086b079008f152e6aa6724'
def git(*args):
    return subprocess.check_output(['git','-C',str(repo),*args])
records=[]
edges={}
issues=[]
docs={}
traces={}
for name in git('ls-tree','-r','--name-only',revision).decode().splitlines():
    path=Path(name)
    data=path.read_bytes()
    text=data.decode('utf-8',errors='replace') if path.suffix!='.zip' else ''
    row=dict(path=name,sha256=hashlib.sha256(data).hexdigest(),lines=len(text.splitlines()))
    ids=sorted(set(re.findall(r'\b(?:CB-\d\d|CX-\d{3}|N-\d\d|R[34]-\d\d)\b',text)))
    if ids: row['ids']=ids
    if path.suffix in ('.js','.ts','.mjs'):
        row['symbols']=re.findall(r'^(?:export )?(?:async )?function (\w+)',text,re.M)
        row['tests']=re.findall(r"""^test\(\s*['"`](.+?)['"`]\s*,""",text,re.M)
        refs=re.findall(r"""\bfrom ['"](\.[^'"]+)['"]""",text)
        edges[name]=[str((path.parent/ref).resolve().relative_to(Path.cwd())) for ref in refs]
        row['imports']=edges[name]
    if path.suffix=='.html':
        page=html.fromstring(data.decode())
        docs[name]=page
        row['sections']=page.xpath('//h1/text()|//h2/text()')
    records.append(row)
for name,page in docs.items():
    for ref in page.xpath('//a/@href|//link/@href|//script/@src'):
        if re.match('^(?:https?:|mailto:|//)',ref):continue
        target,_,fragment=ref.partition('#')
        p=Path(name).parent/target if target else Path(name)
        if not p.exists() or (fragment and str(p) in docs and not docs[str(p)].xpath('//*[@id=$id]',id=fragment)):
            issues.append([name,ref])
cycles=[]
seen=set()
def visit(key,ancestors):
    if key in ancestors:
        cycles.append(ancestors+[key])
        return
    if key in seen or not key.startswith('packages/'):return
    seen.add(key)
    for other in edges.get(key,[]):visit(other,ancestors+[key])
for key in edges:visit(key,[])
history=git('log','--format=%H%x09%as%x09%B%x00',revision).decode().split('\0')
commits=[]
for item in history:
    if not item.strip():continue
    sha,date,msg=item.strip().split('\t',2)
    commits.append([sha,date,msg.splitlines()[0]])
    for key in set(re.findall(r'\b(?:CB-\d\d|CX-\d{3}|N-\d\d|R[34]-\d\d)\b',msg)):
        traces.setdefault(key,[]).append(sha[:12])
print(json.dumps(dict(files=records,commits=commits,links=issues,cycles=cycles,trace=traces),ensure_ascii=False,indent=1))

