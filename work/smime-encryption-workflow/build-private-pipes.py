from pathlib import Path
import subprocess,json,hashlib
p=Path(__file__).resolve().parent;root=p.parents[1]
admission=json.loads((root/'work/node22-acquisition/admission.json').read_text())['candidates'];receipt=[]
for row in admission:
 output=p/'protection-native'/row['arch']/'private-protection-lanes.node';output.parent.mkdir(parents=True,exist_ok=True)
 command=['xcrun','clang','-arch',row['arch'],'-mmacosx-version-min=12.0','-DNAPI_VERSION=8','-DNODE_GYP_MODULE_NAME=private_protection_lanes','-fvisibility=hidden','-Wall','-Wextra','-Werror','-O2','-bundle','-undefined','dynamic_lookup','-I'+row['headers'],str(p/'private_protection_lanes.c'),'-o',str(output)]
 run=subprocess.run(command,capture_output=True,text=True,timeout=60);assert run.returncode==0,run.stderr
 symbols=subprocess.check_output(['nm','-u',str(output)],text=True)
 allowed={'_napi_create_object','_napi_create_function','_napi_create_int32','_napi_set_named_property','_napi_throw_error','_fcntl','_fstat','_fstat$INODE64','___stack_chk_fail','___stack_chk_guard','dyld_stub_binder'}
 actual={line.strip() for line in symbols.splitlines() if line.strip()};assert actual<=allowed,actual-allowed
 assert subprocess.check_output(['lipo','-archs',str(output)],text=True).strip()==row['arch']
 raw=hashlib.sha256(output.read_bytes()).hexdigest();subprocess.run(['codesign','--force','--sign','-',str(output)],check=True,capture_output=True);subprocess.run(['codesign','--verify','--strict',str(output)],check=True,capture_output=True)
 receipt.append({'arch':row['arch'],'sha256':hashlib.sha256(output.read_bytes()).hexdigest(),'unsignedSHA256':raw,'command':command,'imports':sorted(actual)})
(p/'private-pipes-receipt.json').write_text(json.dumps({'sourceSHA256':hashlib.sha256((p/'private_protection_lanes.c').read_bytes()).hexdigest(),'builds':receipt},indent=2)+'\n')
print('PASS both purpose-specific eight-lane addons; exact imports/arch and own ad-hoc signature')
