from pathlib import Path
import subprocess,json,hashlib,tarfile
r=Path(__file__).resolve().parent;admission=json.loads((r.parent/'node22-acquisition/admission.json').read_text())['candidates'];result=[]
for a in admission:
 assert hashlib.sha256(Path(a['binary']).read_bytes()).hexdigest()==a['binarySha256']
 headers=Path(a['headers']);archive=r.parent/'node22-acquisition'/('node-v22.23.5-darwin-'+('x64'if a['arch']=='x86_64'else a['arch'])+'.tar.xz')
 verification=json.loads((r.parent/'node22-acquisition/verification.json').read_text());assert hashlib.sha256(archive.read_bytes()).hexdigest()==verification['archives'][archive.name]['sha256']
 header_receipt={}
 with tarfile.open(archive,'r:xz')as tar:
  for member in tar.getmembers():
   if '/include/node/'in member.name and member.isfile():
    relative=member.name.split('/include/node/',1)[1];path=headers/relative;assert path.is_file()and not path.is_symlink()
    content=tar.extractfile(member).read();assert path.read_bytes()==content,relative;header_receipt[relative]=hashlib.sha256(content).hexdigest()
 assert {str(path.relative_to(headers))for path in headers.rglob('*')if path.is_file()}==set(header_receipt)
 header_digest=hashlib.sha256(json.dumps(header_receipt,sort_keys=True,separators=(',',':')).encode()).hexdigest()
 out=r/'build'/a['arch']/'cms-worker.node';out.parent.mkdir(parents=True,exist_ok=True)
 cmd=['xcrun','clang','-arch',a['arch'],'-mmacosx-version-min=12.0','-DNAPI_VERSION=8','-DNODE_GYP_MODULE_NAME=pfx_worker','-Wall','-Wextra','-Werror','-Wno-unused-function','-Wno-misleading-indentation','-O2','-fvisibility=hidden','-bundle','-undefined','dynamic_lookup','-I'+a['headers'],str(r/'legacy_worker.c'),'-o',str(out)]
 p=subprocess.run(cmd,capture_output=True,text=True);(out.parent/'compile.log').write_text(p.stdout+p.stderr)
 if p.returncode:print(p.stdout+p.stderr);raise SystemExit(p.returncode)
 imports=subprocess.check_output(['nm','-u',str(out)],text=True);(out.parent/'imports.log').write_text(imports)
 assert not any(x in imports for x in ['_PKCS12_parse\n','_PEM_write_bio_PrivateKey','_i2d_PrivateKey','_OSSL_LIB_CTX_set0_default','_PKCS12_verify_mac\n'])
 exports=subprocess.check_output(['nm','-gU',a['binary']],text=True);available={line.split()[-1]for line in exports.splitlines()if line.split()}
 system=set((r.parent/'smime-cms-worker/approved-imports.txt').read_text().splitlines())|{'_strchr','_sscanf','___strcpy_chk','_memchr','_vsnprintf'}
 actual_imports={line.strip()for line in imports.splitlines()if line.strip()};approved=set((r/'approved-imports.txt').read_text().splitlines());assert actual_imports<=approved,actual_imports-approved
 missing=actual_imports-available-system
 assert not missing,missing
 linked=subprocess.check_output(['otool','-L',str(out)],text=True);assert '/opt/homebrew'not in linked and 'libcrypto'not in linked
 load=subprocess.check_output(['otool','-l',str(out)],text=True);assert 'minos 12.0'in load
 assert subprocess.check_output(['lipo','-archs',str(out)],text=True).strip()==a['arch']
 result.append({'arch':a['arch'],'binary':a['binary'],'binarySha256':a['binarySha256'],'addon':str(out),'addonSha256':hashlib.sha256(out.read_bytes()).hexdigest(),'nodeHeaders':a['headers'],'headersTreeSha256':header_digest,'headersCount':len(header_receipt),'minimumOS':'12.0','napi':8,'command':cmd})
(r/'build-receipt.json').write_text(json.dumps({'sourceSha256':hashlib.sha256((r/'legacy_worker.c').read_bytes()).hexdigest(),'workerEntrySha256':hashlib.sha256((r/'worker-entry.mjs').read_bytes()).hexdigest(),'builds':result,'scope':'Isolated SCM2 compile only; no PFX runtime claim.'},indent=2)+'\n');print('PASS both SCM2 arch compile targets, no forbidden exports or external libcrypto')
