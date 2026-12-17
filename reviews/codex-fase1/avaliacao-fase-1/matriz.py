"""Usa a CLI real sobre fixtures históricas, sem executar o conteúdo dos arquivos examinados."""
from pathlib import Path
import sys, json, subprocess
dest=Path(sys.argv[1]).resolve()
base=Path('reviews')
policy=Path('policies/example.json')
param=Path('policies/parameter-example.json')
rows=[]
def run(label,path,pol,mode):
    cmd=['node','packages/cli/index.js','check',str(path),'--policy',str(pol),'--'+mode]
    p=subprocess.run(cmd,capture_output=True,text=True,timeout=90)
    r=json.loads(p.stdout) if p.stdout else {}
    rows.append(dict(fixture=label,mode=mode,policy=str(pol),exit=p.returncode,check=r.get('check'),
                     skips=r.get('semanticSkipped'),operations=r.get('operations'),error=p.stderr[:120]))
    dest.write_text(json.dumps(rows,indent=2))
for version in ['r4','r3']:
    fixtures=base/f'claude-opus-fase1-{version}-evidence/fixtures'
    for path in sorted({p.parent for p in fixtures.rglob('*') if p.suffix in ['.mjs','.cjs','.js']}):
        pol=policy
        if path.parent.name=='pp':
            pol=param if path.name!='p10' else path.parent/'md5-param.json'
        for mode in ['strict','investigative']:
            run(version+'/'+str(path.relative_to(fixtures)),path,pol,mode)
pp=base/'claude-opus-fase1-r4-evidence/fixtures/pp'
for bad in sorted(pp.glob('bad*.json')):
    run(bad.stem,pp/'p01',bad,'strict')
run('policy-legacy',pp/'p01',policy,'strict')

