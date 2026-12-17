"""Reexecuta os comandos do CI fixado em uma cópia descartável do candidato."""
import json, os, subprocess, sys, yaml
from pathlib import Path
root = Path.cwd()
dest = Path(sys.argv[1]).resolve()
dest.mkdir(parents=True,exist_ok=True)
jobs=yaml.safe_load(Path('.github/workflows/ci.yml').read_text())['jobs']
sha='7e8502ad4444b7d224086b079008f152e6aa6724'
steps=[]
for key in ['test','cbom-schema','signature-reference','pq-reference','mcp-reference','mcp-modern-reference','package-preview']:
    if sys.argv[2:] and key not in sys.argv[2:]: continue
    tmp=dest/key
    tmp.mkdir(exist_ok=True)
    env=dict(os.environ, GITHUB_SHA=sha, GITHUB_WORKSPACE=str(root),RUNNER_TEMP=str(tmp))
    for s in jobs[key]['steps']:
        name=s.get('name','')
        if 'run' not in s or not name or name.startswith('Install locked scanner'): continue
        if key=='test' and not name.startswith(('Yarn','Bun','pnpm','Strict Web','Check CLI')):continue
        if '${{' in s['run']:raise ValueError(name)
        p=subprocess.run(['bash','-euo','pipefail','-c',s['run']],cwd=root,env=env,capture_output=True,text=True,timeout=600)
        print(key,name,p.returncode,flush=True)
        steps.append(dict(job=key,step=name,exit=p.returncode,stdout=p.stdout,stderr=p.stderr[:1800]))
        (dest/'steps.json').write_text(json.dumps(steps,indent=2))

