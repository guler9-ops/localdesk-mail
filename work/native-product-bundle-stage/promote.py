#!/usr/bin/env python3
"""Reviewed build/package entry; no product process launch."""
import argparse,importlib.util,json,os,shutil,stat,subprocess,zipfile,hashlib
from pathlib import Path

HERE=Path(__file__).resolve().parent
s=importlib.util.spec_from_file_location('native_bundle_stage',HERE/'stage.py');stage=importlib.util.module_from_spec(s);s.loader.exec_module(stage)

def receipt_paths(build):return Path(build)/'bundle-receipt.json',Path(build)/'packaged-inputs.json'
def prepare(args):
 build=Path(args.build).absolute();root=Path(args.root).resolve(strict=True)
 receipt,inputs=receipt_paths(build)
 if receipt.exists() or inputs.exists():raise ValueError('private packaging evidence already exists')
 source=build/'staged';source.mkdir(mode=0o700)
 staged=source/'Outlook Lokal.app'
 python=None if args.mode=='compact' else {a:root/'work/mac-runtime'/a/'python' for a in stage.p.ARCHES}
 e=stage.stage(root,args.registry,build,args.info,python,args.mail_runtime,staged)
 # Keep evidence and prior bundle in the private build directory until ZIP proof.
 receipt.write_text(json.dumps(e,sort_keys=True,indent=2)+'\n')
 inputs.write_text(json.dumps({'root':str(root),'registry':str(Path(args.registry).absolute()),'mode':args.mode,'phase':'bundle-staged-not-archive-approved'},sort_keys=True)+'\n')
 destination=Path(args.bundle).absolute();backup=build/'previous-bundle.app'
 if any(x.is_symlink() for x in [destination,*destination.parents]):raise ValueError('destination path symlink')
 moved=False
 try:
  if destination.exists():os.replace(destination,backup);moved=True
  destination.parent.mkdir(parents=True,exist_ok=True)
  shutil.copytree(staged,destination,symlinks=True)
  stage.verify_bundle(destination,e)
  subprocess.run(['/usr/bin/codesign','--verify','--strict',str(destination)],check=True,capture_output=True)
 except BaseException:
  if destination.exists() and not destination.is_symlink():shutil.rmtree(destination)
  if moved:os.replace(backup,destination)
  raise
 print(json.dumps({'bundle':str(destination),'receipt':str(receipt),'mode':args.mode,'nativeNodeAndSCM2AlwaysBundled':True}))

def evidence(args):
 build=Path(args.build);rp,ip=receipt_paths(build)
 e=json.loads(stage.p.read(rp));info=json.loads(stage.p.read(ip))
 stage.inspect_build(info['root'],info['registry'],build)
 stage.verify_bundle(args.bundle,e)
 root=Path(info['root'])
 if stage.verify_mail_runtime(root,Path(args.bundle)/'Contents/Resources/MailStorageRuntime')!=e['mailRuntimeProof']:raise ValueError('current MailStorage source changed')
 for arch in stage.p.ARCHES:
  scope='runtime/'+arch+'/python'
  if scope in e['separateRuntimes'] and stage.inventory(root/'work/mac-runtime'/arch/'python',True)!=e['separateRuntimes'][scope]:raise ValueError('current Python source changed')
 subprocess.run(['/usr/bin/codesign','--verify','--strict',str(args.bundle)],check=True,capture_output=True)
 return e,info

def entries(tree,prefix):
 tree=Path(tree)
 rows={}
 for path in tree.rglob('*'):
  name=prefix+'/'+str(path.relative_to(tree))
  if path.is_symlink():
   value=os.readlink(path).encode('utf8');rows[name]=(hashlib.sha256(value).hexdigest(),len(value),True)
  elif path.is_file():rows[name]=(stage.component_sha(path),path.stat().st_size,False)
 return rows

def expected_package(root,bundle,layout):
 root=Path(root);bundle=Path(bundle);prefix='Outlook Lokal'
 result=entries(bundle,prefix+'/'+bundle.name)
 if layout=='compact':
  names=json.loads(stage.p.read(root/'work/release-assets.json'))['assets']+['Outlook-starten.command','Outlook-API-Anleitung.md']
 else:names=['Outlook-API-Anleitung.md','Outlook im Browser starten.command']
 for name in names:
  # These fixed outer launcher/guide names are not native resource names.
  # Preserve the stricter resource-path validator for every manifest asset.
  if name not in {'Outlook-API-Anleitung.md','Outlook-starten.command','Outlook im Browser starten.command'}:stage.p.relative(name)
  source=root/'outputs'/name;result[prefix+'/'+name]=(stage.component_sha(source),source.stat().st_size,False)
 if layout=='release' and (root/'outputs/Sprachwerk-Outlook-Test.app').exists():
  app=root/'outputs/Sprachwerk-Outlook-Test.app';stage.inventory(app,True)
  result.update(entries(app,prefix+'/'+app.name))
  reader=root/'outputs/Sprachwerk-Outlook-Test-Lesen.txt'
  result[prefix+'/Sprachwerk-Outlook-Test-Lesen.txt']=(stage.component_sha(reader),reader.stat().st_size,False)
 return result

def verify_archive(archive,expected):
 with zipfile.ZipFile(archive) as z:
  names=z.namelist()
  if len(names)!=len(set(names)):raise ValueError('duplicate archive member')
  files={n for n in names if not n.endswith('/')}
  if files!=set(expected):raise ValueError('archive extra/missing files')
  for name in names:
   if name.endswith('/') and not any(x.startswith(name) for x in expected):raise ValueError('unexpected archive directory')
  for name,(digest,size,link) in expected.items():
   info=z.getinfo(name)
   if info.file_size!=size or stat.S_ISLNK(info.external_attr>>16)!=link:raise ValueError('archive bytes/type mismatch')
   h=hashlib.sha256()
   with z.open(name) as stream:
    for chunk in iter(lambda:stream.read(1048576),b''):h.update(chunk)
   if h.hexdigest()!=digest:raise ValueError('archive bytes mismatch')

def verify(args):
 e,info=evidence(args)
 if args.zip:
  if not args.layout:raise ValueError('explicit archive layout required')
  verify_archive(args.zip,expected_package(info['root'],args.bundle,args.layout))
  proof={'version':1,'phase':'archive-verified','layout':args.layout,'archiveSHA256':stage.build.support.digest_file(Path(args.zip)),'bundleReceiptSHA256':stage.sha(receipt_paths(args.build)[0])}
  (Path(args.build)/'archive-verified.json').write_text(json.dumps(proof,sort_keys=True)+'\n')
 print(json.dumps({'verified':str(args.bundle),'zip':args.zip,'buildReceiptSHA256':e['buildReceiptSHA256'],'pinnedCount':len(e['pinned'])}))

if __name__=='__main__':
 p=argparse.ArgumentParser(description=__doc__);sub=p.add_subparsers(dest='action',required=True)
 a=sub.add_parser('stage')
 for key in ['root','registry','build','info','mail-runtime','bundle']:a.add_argument('--'+key,required=True)
 a.add_argument('--mode',choices=['compact','standalone'],required=True)
 a=sub.add_parser('verify');a.add_argument('--build',required=True);a.add_argument('--bundle',required=True);a.add_argument('--zip');a.add_argument('--layout',choices=['compact','standalone','release'])
 args=p.parse_args()
 if args.action=='stage':prepare(args)
 else:verify(args)
