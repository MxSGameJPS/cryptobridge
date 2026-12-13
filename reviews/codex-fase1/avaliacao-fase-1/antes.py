"""Mesmo argumento e mesma política contra a implementação lida pelo quarto parecer e a candidata."""
from pathlib import Path
import subprocess,json
cases=[]
for group in ['adv','fp']:
    for path in sorted(Path('reviews/claude-opus-fase1-r4-evidence/fixtures',group).iterdir()):
        if not path.is_dir():continue
        case={'fixture':group+'/'+path.name}
        for root,k in [(Path('../r4'),'3dfc9fa'),(Path('.'),'7e8502a')]:
            p=subprocess.run(['node',root/'packages/cli/index.js','check',path,'--policy','policies/example.json'],text=True,capture_output=True,timeout=90)
            x=json.loads(p.stdout)
            case[k]={'exit':p.returncode,'check':x['check'],'skips':x['semanticSkipped'],'operations':len(x['operations'])}
        cases.append(case)
print(json.dumps(cases,indent=2))

