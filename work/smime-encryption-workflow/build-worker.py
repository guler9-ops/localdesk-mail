from pathlib import Path
import subprocess,json,hashlib,tarfile
root=Path(__file__).resolve().parent
admitted=json.loads((root.parent/'node22-acquisition/admission.json').read_text())['candidates']
results=[]
for item in admitted:
 arch=item['arch'];headers=Path(item['headers']);archive=root.parent/'node22-acquisition'/('node-v22.23.5-darwin-'+('x64' if arch=='x86_64' else arch)+'.tar.xz');header_receipt={}
 verification=json.loads((root.parent/'node22-acquisition/verification.json').read_text())
 assert hashlib.sha256(archive.read_bytes()).hexdigest()==verification['archives'][archive.name]['sha256']
 with tarfile.open(archive,'r:xz') as tar:
  for member in tar.getmembers():
   if '/include/node/' in member.name and member.isfile():
    relative=member.name.split('/include/node/',1)[1];path=headers/relative
    assert path.is_file() and not path.is_symlink()
    content=tar.extractfile(member).read();assert path.read_bytes()==content,relative
    header_receipt[relative]=hashlib.sha256(content).hexdigest()
 actual_headerfiles={str(path.relative_to(headers)) for path in headers.rglob('*') if path.is_file()}
 assert actual_headerfiles==set(header_receipt)
 header_digest=hashlib.sha256(json.dumps(header_receipt,sort_keys=True,separators=(',',':')).encode()).hexdigest()
 output=root/'build'/arch/'cms-worker.node';output.parent.mkdir(parents=True,exist_ok=True)
 command=['xcrun','clang','-arch',arch,'-mmacosx-version-min=12.0','-DNAPI_VERSION=8','-DNODE_GYP_MODULE_NAME=cms_worker','-fvisibility=hidden','-Wall','-Wextra','-Werror','-O2','-bundle','-undefined','dynamic_lookup','-I'+item['headers'],str(root/'recipient_policy.c'),'-o',str(output)]
 run=subprocess.run(command,text=True,stdout=subprocess.PIPE,stderr=subprocess.STDOUT);(output.parent/'compile.log').write_text(run.stdout)
 if run.returncode:print(run.stdout);raise SystemExit(run.returncode)
 undefined=subprocess.check_output(['nm','-u',str(output)],text=True);(output.parent/'undefined-symbols.log').write_text(undefined)
 exported=subprocess.check_output(['nm','-gU',item['binary']],text=True);available={line.split()[-1] for line in exported.splitlines() if line.split()}
 system={'___bzero','____chkstk_darwin','dyld_stub_binder','___chkstk_darwin','___stack_chk_fail','___stack_chk_guard','___error','_read','_write','_close','_memcmp','_memcpy','_memset','_snprintf','_strcmp','_strlen','_strcpy','_bzero','_memmove','_fprintf','_stderr','_strcpy','___memcpy_chk','_memchr'}
 imports={line.strip() for line in undefined.splitlines() if line.strip()}
 approved=set((root/'approved-imports.txt').read_text().splitlines())
 assert imports<=approved,imports-approved
 missing=imports-available-system
 assert not missing,missing
 linked=subprocess.check_output(['otool','-L',str(output)],text=True);assert '/opt/homebrew' not in linked and 'libcrypto' not in linked;(output.parent/'linked.log').write_text(linked)
 load=subprocess.check_output(['otool','-l',str(output)],text=True);assert 'minos 12.0' in load;(output.parent/'loadcommands.log').write_text(load)
 actual=subprocess.check_output(['lipo','-archs',str(output)],text=True).strip();assert actual==arch
 results.append({'arch':arch,'binary':item['binary'],'binarySha256':item['binarySha256'],'addon':str(output),'addonSha256':hashlib.sha256(output.read_bytes()).hexdigest(),'headers':item['headers'],'headersTreeSha256':header_digest,'headersCount':len(header_receipt),'napi':8,'minimumOS':'12.0','command':command})
receipt={'workerEntrySha256':hashlib.sha256((root/'worker-entry.mjs').read_bytes()).hexdigest(),'frameSourceSha256':hashlib.sha256((root/'recipient-frame.h').read_bytes()).hexdigest(),'compiler':subprocess.check_output(['xcrun','clang','--version'],text=True),'sdk':subprocess.check_output(['xcrun','--show-sdk-version'],text=True).strip(),'sourceSha256':hashlib.sha256((root/'recipient_policy.c').read_bytes()).hexdigest(),'builds':results}
(root/'build-receipt.json').write_text(json.dumps(receipt,indent=2)+'\n');print('PASS both arch builds and exact runtime export admission, minOS12/no external libcrypto')
