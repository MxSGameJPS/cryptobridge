"""Valida as principais afirmações quantitativas a partir dos arquivos preservados."""
from pathlib import Path
import json, re, math, statistics, sys, collections
base=Path(__file__).resolve().parent
e=base/'evidencias'
def read(p):return json.loads((e/p).read_text())
sha='7e8502ad4444b7d224086b079008f152e6aa6724'
gh=read('github.json')
ci=read('ci-logs.json')
assert [x['run_number'] for x in gh['runs']]==[1609,1610,1611]
last=gh['runs'][-1]
assert last['head_sha']==sha and last['head_branch']=='main' and len(last['jobs'])==16
assert all(x['conclusion']=='success' for x in last['jobs'])
lanes=read('plataformas.json')
assert len(lanes)==6
for k,lines in lanes.items():
    job=next(x['name'] for x in last['jobs'] if str(x['id'])==k)
    stats={x.split()[1]:int(x.split()[2]) for x in lines if re.fullmatch(r'[ℹ#] (?:tests|pass|fail|skipped|cancelled) \d+',x)}
    assert stats['tests']==779 and stats['fail']==stats['cancelled']==0
    assert (stats['pass'],stats['skipped'])==((776,3) if '22' in job else (779,0))
p=read('pacotes.json')
assert not p['differentBlobs'] and p['trackedFiles']==651 and len(p['packages'])==2
for i,key in enumerate(['toolkit','runtime']):
    a=p['packages'][i]
    assert a['sha256']==ci['150910110769']['dados'][2*i]['archiveSha256']==read('preview/'+key+'-files.json')['archiveSha256']
    assert not a['differentFiles'] and a['sha256'] in (e/'portabilidade.log').read_text()
series={}
for k,v in ci.items():
    if v.get('p01'):series[k]=v['p01']
for k in ['p01','p01-replica']:series[k]=read(k+'.json')
assert len(series)==8
summary={}
for k,s in series.items():
    t=[];mem=[]
    for r in s['samples']:
        m=r['measurements']
        assert len(m)==6
        assert all(x['filesParsed']==x['filesRead']==2000 and x['findings']==x['operations']==4000 and x['algorithms']=={'SHA-256':2000,'MD5':2000} and not any(x[y] for y in ['truncated','skipped','semanticSkips','lexicalSkips']) for x in m)
        t.append(statistics.median(x['scanMs'] for x in m))
        mem.append(statistics.median(x['peakRSSKiB'] for x in m)/1024)
        assert math.isclose(t[-1],r['medianScanMs'])
    a,b,c=t
    assert abs(100*(c/a-1)-s['changePercentVsR3'])<0.01
    assert abs(100*(c/b-1)-s['changePercentVsR4'])<0.01
    summary[k]=dict(platform=s['platform'],revision=s['samples'][-1]['revision'],mediansMs=t,peakMedianMiB=mem,r4vsR3=100*(b/a-1),candidateVsR3=100*(c/a-1),candidateVsR4=100*(c/b-1))
for path in ['referencias.json','preview.json','wycheproof22.json']:assert all(x['exit']==0 for x in read(path))
for path in ['chromium','firefox','webkitgtk']:assert read(path+'.json')['status']=='passed'
assert read('claude/discovery-dispositions.json')['historicalTally']=={'PASS':63,'PARTIAL':2,'FAIL':6}
for mode in ['strict','investigative']:
    checks=read('claude/cli-bridge-comparisons-'+mode+'.json')['comparisons']
    assert len(checks)==23 and all(v['passed'] for v in checks)
for node in ['22','24']:
    assert read('codex'+node+'/comparison.json')['passed']==41
    assert sum(v['iguais'] for v in read('codex'+node+'/corpus.json')['cases'])==24
rows=read('matriz.json')
assert len(rows)==164
delta=[v for v in read('antes.json') if v['3dfc9fa']['exit']!=v['7e8502a']['exit']]
assert collections.Counter((v['3dfc9fa']['exit'],v['7e8502a']['exit'])for v in delta)=={(0,2):10,(2,0):2}
for v in delta:
    pair=[w for w in rows if w['fixture']=='r4/'+v['fixture']]
    assert len(pair)==2
    if v['fixture'].startswith('adv/'):
        assert all(w['check']['incomplete'] and w['exit']==2 and not w['operations'] and any(z['reason']=='crypto-acquisition-unresolved' for z in w['skips']) for w in pair)
    else:assert all(w['exit']==0 for w in pair)
d=read('adicionais.json')
assert d['scope']['nested']['diff']['exit']==0 and not d['scope']['nested']['diff']['value']['warnings']
assert d['scope']['generated']['diff']['exit']==2 and [v['exit'] for v in d['scope']['nested']['check']]==[2,2]
assert d['migration']['reordered']['verified']==4 and d['migration']['changed']['status']=='mismatch'
if (base/'parecer.md').exists():
    ids=re.findall(r'^\| ((?:CB|CX|N|R3|R4)-\d+) \|',(base/'parecer.md').read_text(),re.M)
    expected=[k+'-'+str(i).zfill(n) for k,x,n in [('CB',16,2),('CX',7,3),('N',13,2),('R3',10,2),('R4',4,2)] for i in range(1,x+1)]
    assert ids==expected
print(json.dumps(summary,indent=2))

