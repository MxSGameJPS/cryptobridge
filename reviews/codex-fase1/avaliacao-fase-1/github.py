"""Metadados públicos de Actions e estado visível do canal privado, via gh autenticado."""
import json,subprocess
def api(endpoint):
    return json.loads(subprocess.check_output(['gh','api','repos/MxSGameJPS/CryptoBridge'+endpoint]))
def keep(obj, fields):
    return {k:obj.get(k) for k in fields.split()}
result=keep(api(''),'full_name html_url')
result['runs']=[]
for number in [49058880293,49059314164,49060061430]:
    path='/actions/runs/'+str(number)
    r=keep(api(path),'run_number id head_branch head_sha conclusion created_at updated_at html_url event')
    r['jobs']=[keep(j,'name id conclusion html_url') for j in api(path+'/jobs?per_page=100')['jobs']]
    result['runs'].append(r)
result['artifacts']=[keep(a,'name id digest expired') for a in api(path+'/artifacts')['artifacts']]
try: result['privateReporting']=api('/private-vulnerability-reporting')
except subprocess.CalledProcessError:result['privateReporting']=None
print(json.dumps(result,indent=2))

