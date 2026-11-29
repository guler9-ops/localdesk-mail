from pathlib import Path
import subprocess,json,concurrent.futures,hashlib,datetime
root=Path(__file__).resolve().parent;receipt=json.loads((root/'build-receipt.json').read_text())
targets=['check-crypto.mjs','check-adversarial.mjs','check-ipc.mjs','check-limits.mjs','check-result-facts.mjs']
source_files=['cms_worker.c','CmsWorkerParent.mjs','worker-entry.mjs','approved-imports.txt']+targets+['Fixtures.mjs']
before={name:hashlib.sha256((root/name).read_bytes()).hexdigest() for name in source_files}
def run_arch(item):
 results=[]
 for name in targets:
  command=[item['binary'],str(root/name),item['arch']];p=subprocess.run(command,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True,timeout=180);log=root/(name.removesuffix('.mjs')+'-'+item['arch']+'.log');log.write_text(p.stdout)
  if p.returncode:print(p.stdout,flush=True);raise RuntimeError(f'{item["arch"]} {name}: {p.returncode}')
  result=json.loads(p.stdout.strip().splitlines()[-1]);assert result['arch']==item['arch'];results.append({'test':name,'exit':p.returncode,'result':result,'log':str(log)})
 return {'arch':item['arch'],'addonSha256':item['addonSha256'],'tests':results}
with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:results=list(pool.map(run_arch,receipt['builds']))
assert before=={name:hashlib.sha256((root/name).read_bytes()).hexdigest() for name in source_files}
report={'checkedAt':datetime.datetime.now(datetime.timezone.utc).isoformat(),'sources':before,'buildReceiptSha256':hashlib.sha256((root/'build-receipt.json').read_bytes()).hexdigest(),'actualMimeBuilderSha256':hashlib.sha256(Path('outputs/Outlook-Mail.py').read_bytes()).hexdigest(),'results':results,'scope':'Actual isolated native NAPI children on ARM macOS26.4 and Rosetta x86, ephemeral keys only; no canonical assets/UI/grants/providers/Keychain; no physical macOS12 proof.'}
(root/'gate-receipt.json').write_text(json.dumps(report,indent=2)+'\n');print('PASS '+', '.join(x['arch']+': '+str(sum(t['result']['pass'] for t in x['tests']))+' actual native/crypto/IPC cases' for x in results),flush=True)
