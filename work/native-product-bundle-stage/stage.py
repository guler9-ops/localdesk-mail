#!/usr/bin/env python3
"""Stage a private bundle from one explicit current successful native build."""
import argparse,hashlib,importlib.util,json,os,plistlib,stat,subprocess,zipfile
import re,tempfile
from pathlib import Path

HERE=Path(__file__).resolve().parent
def load(name,path):
 s=importlib.util.spec_from_file_location(name,path);m=importlib.util.module_from_spec(s);s.loader.exec_module(m);return m
build=load('multifile_build',HERE.parent/'native-multifile-build/fresh-build.py')
p=build.package
def sha(path):return hashlib.sha256(p.read(path)).hexdigest()
def component_read(path):
 path=Path(path).absolute()
 if any(x.is_symlink() for x in [path,*path.parents]):raise ValueError('component file symlink')
 fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC)
 try:
  before=os.fstat(fd)
  if not stat.S_ISREG(before.st_mode) or before.st_nlink!=1 or before.st_uid not in (0,os.getuid()) or before.st_mode&0o022 or not 0<=before.st_size<=200*1024*1024:raise ValueError('unsafe component file')
  data=bytearray()
  while len(data)<before.st_size:
   chunk=os.read(fd,min(1048576,before.st_size-len(data)))
   if not chunk:raise ValueError('short component')
   data.extend(chunk)
  stamp=lambda s:(s.st_dev,s.st_ino,s.st_mode,s.st_nlink,s.st_uid,s.st_size,s.st_mtime_ns,s.st_ctime_ns)
  if stamp(before)!=stamp(os.fstat(fd)) or stamp(before)!=stamp(path.stat(follow_symlinks=False)):raise ValueError('component changed')
  return bytes(data)
 finally:os.close(fd)
def component_sha(path):return hashlib.sha256(component_read(path)).hexdigest()
def binary(path,expected,arches):
 p.read(path,expected)
 subprocess.run(['/usr/bin/codesign','--verify','--strict',str(path)],check=True,capture_output=True)
 actual=subprocess.check_output(['/usr/bin/lipo','-archs',str(path)],text=True).split()
 if set(actual)!=set(arches):raise ValueError('native architectures differ')
def unsigned_digest(path):
 # Private comparison copies only. Never strip a build or bundle original.
 before=sha(path)
 with tempfile.TemporaryDirectory(prefix='unsigned-',dir=HERE) as tmp:
  target=Path(tmp)/'MachO';copy_file(path,target,before,0o700)
  subprocess.run(['/usr/bin/codesign','--remove-signature',str(target)],check=True,capture_output=True)
  result=sha(target)
 if sha(path)!=before:raise ValueError('launcher changed during comparison')
 return result

def inspect_build(root,registry,output):
 root,registry,output=Path(root).resolve(strict=True),Path(registry).absolute(),Path(output).absolute()
 receipt=json.loads(p.read(output/'build-result.json'))
 definition,sources=build.registry_sources(root,registry)
 profile=p.roles.registry(definition)
 if receipt.get('version')!=1 or p.roles.receipt(receipt)!=profile or receipt.get('phase') or len(receipt['multifile']['commands'])!=profile['compilerInvocations']:raise ValueError('not a successful full fresh role build')
 if receipt['multifile']['registry']!=definition:raise ValueError('source registry mismatch')
 expected=build.fence_paths(root,registry,sources)
 fenced=receipt['multifile']['inputFence']
 if set(map(str,expected))!=set(fenced):raise ValueError('source fence scope mismatch')
 for path in expected:
  if build.source_record(path)!=fenced[str(path)]:raise ValueError('current input differs: '+str(path))
 if sha(output/'main.swift')!=sha(sources[0]):raise ValueError('main copy differs')
 helper_source=root/'work/Outlook-Schluesselbund.swift'
 if sha(helper_source)!=receipt['context']['sources']['Outlook-Schluesselbund']['sha256']:raise ValueError('helper source differs')
 helper=json.loads(p.read(output/'helper-build-result.json'))
 if p.roles.receipt(helper)!=profile or not helper.get('phase') or helper['context']!=receipt['context']:raise ValueError('helper partial receipt mismatch')
 if sha(output/'helper-build-result.json')!=receipt['multifile']['helperReceiptSHA256']:raise ValueError('helper receipt bytes differ')
 resources=output/'resource-stage';e=json.loads(p.read(resources/'build-evidence.json'))
 if e!=receipt['multifile']['resourceEvidence']:raise ValueError('resource evidence mismatch')
 p.verify(resources)
 if sha(resources/'NativeResourcePins.swift')!=receipt['multifile']['generatedPins']['sha256']:raise ValueError('compiled pins differ')
 if e['helperBuildReceiptSHA256']!=sha(output/'helper-build-result.json'):raise ValueError('pins from another helper receipt')
 for role in profile['roles']:
  binary(output/role,receipt['files'][role]['sha256'],p.ARCHES)
 if e['files']['Outlook-Schluesselbund']!=receipt['files']['Outlook-Schluesselbund']['sha256']:raise ValueError('helper differs from pins')
 if p.roles.has_inspector(profile):
  if e.get('buildProfile')!=profile or e['files'].get(p.roles.INSPECTOR)!=receipt['files'][p.roles.INSPECTOR]['sha256']:raise ValueError('readonly helper differs from compiled pins')
  p.role_binary(output/p.roles.INSPECTOR,receipt['files'][p.roles.INSPECTOR],p.roles.INSPECTOR,profile)
 elif p.roles.INSPECTOR in e['files']:raise ValueError('readonly pin in legacy role profile')
 # Current named compiler/tool-byte context, not arbitrary executable paths
 # from a supplied receipt, is the authority for this build-time comparison.
 env=build.support.clean_environment();tools=build.support.discover(env)
 current={k:build.support.digest_file(v.resolve(strict=True)) for k,v in tools.items() if k not in ('sdk','toolchain')}
 if current!=receipt['context']['toolBytes'] or build.support.digest_file(tools['sdk']/'SDKSettings.json')!=receipt['context']['sdkSettings']:raise ValueError('current tool context differs')
 return receipt,e

def inventory(tree,allow_links=False):
 tree=Path(tree).absolute()
 if tree.is_symlink() or not tree.is_dir():raise ValueError('expected ordinary runtime directory')
 rows={}
 canonical=tree.resolve(strict=True)
 def link(path):
  if not allow_links:raise ValueError('runtime symlink not allowed')
  value=os.readlink(path)
  if not value or os.path.isabs(value) or not path.resolve(strict=True).is_relative_to(canonical):raise ValueError('runtime symlink escapes own component')
  return {'type':'symlink','target':value}
 for directory,dirs,files in os.walk(tree,followlinks=False):
  for name in dirs:
   child=Path(directory)/name
   if child.is_symlink():rows[str(child.relative_to(tree))]=link(child)
  for name in files:
   path=Path(directory)/name;relative=str(path.relative_to(tree));p.relative(relative)
   rows[relative]=link(path) if path.is_symlink() else {'type':'file','sha256':component_sha(path),'mode':stat.S_IMODE(path.stat().st_mode)}
 if not rows:raise ValueError('empty separate runtime')
 return rows

def copy_file(source,destination,expected,mode,component=False):
 data=component_read(source) if component else p.read(source,expected)
 if hashlib.sha256(data).hexdigest()!=expected:raise ValueError('component hash differs')
 destination.parent.mkdir(parents=True,exist_ok=True,mode=0o700)
 if destination.exists() or destination.is_symlink():raise ValueError('resource collision')
 with destination.open('xb') as out:out.write(data)
 destination.chmod(mode)
 if component:
  source_stat=Path(source).stat(follow_symlinks=False)
  os.utime(destination,ns=(source_stat.st_atime_ns,source_stat.st_mtime_ns),follow_symlinks=False)
 if (component_sha(destination) if component else sha(destination))!=expected:raise ValueError('copied bytes differ')

def verify_mail_runtime(root,tree):
 value=json.loads(p.read(Path(tree)/'manifest.json'))
 if value.get('version')!=1 or value.get('automaticActivation') is not False or not isinstance(value.get('files'),list) or not 1<=len(value['files'])<=128:raise ValueError('mail runtime manifest schema')
 seen=set()
 for row in value['files']:
  if set(row)!={'path','sha256'} or not isinstance(row['path'],str) or not (re.fullmatch(r'mail-(?:idb-repository|normal-async-drafts)/[A-Za-z0-9]+\.mjs',row['path']) or row['path'] in {'BrowserMailStorageConnection.mjs','MailStorageBrowserBootstrap.mjs','MailStorageFrontEntry.mjs','MailStorageNativeHost.mjs','MailStoragePagePrelude.mjs','NativeBuildTransitionStartup.mjs','NativeBuildTransitionTransport.mjs'}) or row['path'] in seen:raise ValueError('mail runtime source scope')
  seen.add(row['path'])
  p.read(Path(root)/'work'/row['path'],row['sha256']);p.read(Path(tree)/row['path'],row['sha256'])
 if set(inventory(tree))!=seen|{'manifest.json'}:raise ValueError('mail runtime extra/missing files')
 return {'packagerSHA256':sha(Path(root)/'work/package-mail-runtime.mjs'),'manifestSHA256':sha(Path(tree)/'manifest.json')}

def shared_mail_runtime_scopes(output, paths, inventories):
 # Only an identical complete already-pinned ordinary mail component may share
 # its second inventory proof. It never overwrites compiled resource bytes.
 shared=set()
 for scope,rows in inventories.items():
  prefix=scope+'/'
  compiled={name[len(prefix):]:digest for name,digest in paths.items() if name.startswith(prefix)}
  overlap={name for name in rows if prefix+name in paths}
  if scope!='MailStorageRuntime':
   if overlap:raise ValueError('separate runtime overwrites pin')
   continue
  if not compiled:continue
  if set(rows)!=set(compiled) or overlap!=set(rows) or any(row.get('type')!='file' for row in rows.values()):raise ValueError('mail runtime partial or nonfile compiled overlap')
  physical=inventory(Path(output)/'resource-stage/Resources'/scope)
  if physical!=rows or any(row['sha256']!=compiled[name] for name,row in rows.items()):raise ValueError('mail runtime compiled bytes or modes differ')
  shared.add(scope)
 return shared

def stage(root,registry,output,base_info,python_roots,mail_runtime,target):
 output,target=Path(output).absolute(),Path(target).absolute()
 receipt,e=inspect_build(root,registry,output)
 info_bytes=p.read(base_info);info=plistlib.loads(info_bytes)
 if info.get('CFBundleExecutable')!='Outlook-Lokal' or info.get('CFBundlePackageType')!='APPL':raise ValueError('explicit base Info.plist does not describe native launcher')
 mail_proof=verify_mail_runtime(root,mail_runtime)
 inventories={}
 if python_roots is not None:
  if set(python_roots)!=set(p.ARCHES):raise ValueError('Python pair required')
  for arch in p.ARCHES:inventories['runtime/'+arch+'/python']=inventory(python_roots[arch],True)
 inventories['MailStorageRuntime']=inventory(mail_runtime)
 paths=dict(e['files'])
 shared_runtimes=shared_mail_runtime_scopes(output,paths,inventories)
 if target.exists() or target.is_symlink():raise ValueError('stage must be new')
 target.mkdir(mode=0o700,parents=False);contents=target/'Contents';contents.mkdir(mode=0o700)
 resources=contents/'Resources';resources.mkdir(mode=0o700)
 for name,expected in sorted(paths.items()):
  source=output/'resource-stage/Resources'/name
  copy_file(source,resources/name,expected,stat.S_IMODE(source.stat().st_mode))
 for scope,rows in inventories.items():
  if scope in shared_runtimes:continue
  source=Path(mail_runtime) if scope=='MailStorageRuntime' else Path(python_roots[scope.split('/')[1]])
  for name,row in rows.items():
   if row['type']=='file':copy_file(source/name,resources/scope/name,row['sha256'],row['mode'],True)
  for name,row in rows.items():
   if row['type']=='symlink':
    destination=resources/scope/name;destination.parent.mkdir(parents=True,exist_ok=True,mode=0o700)
    if destination.exists() or destination.is_symlink():raise ValueError('runtime link collision')
    destination.symlink_to(row['target'])
 (contents/'MacOS').mkdir(mode=0o700)
 copy_file(output/'Outlook-Lokal',contents/'MacOS/Outlook-Lokal',receipt['files']['Outlook-Lokal']['sha256'],0o700)
 (contents/'Info.plist').write_bytes(info_bytes);(contents/'Info.plist').chmod(0o600)
 unsigned=unsigned_digest(output/'Outlook-Lokal')
 subprocess.run(['/usr/bin/codesign','--force','--sign','-','--timestamp=none','--identifier',str(info.get('CFBundleIdentifier','de.outlook-lokal.launcher')),str(target)],check=True,capture_output=True)
 subprocess.run(['/usr/bin/codesign','--verify','--strict',str(target)],check=True,capture_output=True)
 if unsigned_digest(contents/'MacOS/Outlook-Lokal')!=unsigned:raise ValueError('app signing changed non-signature launcher bytes')
 final_launcher=sha(contents/'MacOS/Outlook-Lokal');binary(contents/'MacOS/Outlook-Lokal',final_launcher,p.ARCHES)
 evidence={'version':1,'buildReceiptSHA256':sha(output/'build-result.json'),'registrySHA256':sha(registry),'pinned':paths,'separateRuntimes':inventories,'mailRuntimeProof':mail_proof,'launcherBuildSHA256':receipt['files']['Outlook-Lokal']['sha256'],'launcherUnsignedSHA256':unsigned,'launcherSHA256':final_launcher,'infoPlistSHA256':sha(contents/'Info.plist')}
 verify_bundle(target,evidence)
 # Recheck sources after copies/signing; do not bless a changed source/extra tree.
 inspect_build(root,registry,output)
 if verify_mail_runtime(root,mail_runtime)!=mail_proof:raise ValueError('mail runtime source/packager changed')
 for scope,rows in inventories.items():
  source=Path(mail_runtime) if scope=='MailStorageRuntime' else Path(python_roots[scope.split('/')[1]])
  if inventory(source,scope!='MailStorageRuntime')!=rows:raise ValueError('separate runtime changed during packaging')
 return evidence

def verify_bundle(target,evidence):
 target=Path(target);resources=target/'Contents/Resources'
 for name,expected in evidence['pinned'].items():p.read(resources/p.relative(name),expected)
 for scope,rows in evidence['separateRuntimes'].items():
  if inventory(resources/scope,scope!='MailStorageRuntime')!=rows:raise ValueError('separate runtime bytes/modes differ')
 p.read(target/'Contents/MacOS/Outlook-Lokal',evidence['launcherSHA256'])
 p.read(target/'Contents/Info.plist',evidence['infoPlistSHA256'])
 expected={*evidence['pinned']}
 for scope,rows in evidence['separateRuntimes'].items():expected.update(scope+'/'+n for n in rows)
 actual=set(inventory(resources,True))
 if actual!=expected:raise ValueError('unexpected/missing resource leak')
 return True

def zip_bundle(target,archive,evidence):
 verify_bundle(target,evidence);target=Path(target);archive=Path(archive)
 if archive.exists():raise ValueError('archive must be new')
 with zipfile.ZipFile(archive,'x',zipfile.ZIP_DEFLATED) as z:
  for path in sorted(target.rglob('*')):
   member=target.name+'/'+str(path.relative_to(target))
   if path.is_symlink():
    info=zipfile.ZipInfo(member);info.create_system=3;info.external_attr=(stat.S_IFLNK|0o777)<<16
    z.writestr(info,os.readlink(path).encode('utf8'))
   elif path.is_file():z.write(path,member)
 verify_zip(target,archive,evidence)

def verify_zip(target,archive,evidence):
 verify_bundle(target,evidence);target=Path(target)
 expected={target.name+'/'+str(path.relative_to(target)):((hashlib.sha256(os.readlink(path).encode('utf8')).hexdigest(),True) if path.is_symlink() else (component_sha(path),False)) for path in target.rglob('*') if path.is_file() or path.is_symlink()}
 with zipfile.ZipFile(archive) as z:
  names=z.namelist()
  if len(names)!=len(set(names)) or set(names)!=set(expected):raise ValueError('ZIP duplicate/extra/missing member')
  for name,(digest,islink) in expected.items():
   actual_link=stat.S_ISLNK(z.getinfo(name).external_attr>>16)
   if actual_link!=islink or hashlib.sha256(z.read(name)).hexdigest()!=digest:raise ValueError('ZIP bytes/type differ')
 return True

if __name__=='__main__':
 a=argparse.ArgumentParser(description=__doc__)
 for name in ['root','registry','build','info','python-arm64','python-x86_64','mail-runtime','target','receipt','zip']:a.add_argument('--'+name,required=True)
 x=a.parse_args();e=stage(x.root,x.registry,x.build,x.info,{'arm64':x.python_arm64,'x86_64':x.python_x86_64},x.mail_runtime,x.target)
 zip_bundle(x.target,x.zip,e)
 receipt=Path(x.receipt)
 if receipt.exists():raise ValueError('packaging receipt must be new')
 receipt.write_text(json.dumps(e,indent=2,sort_keys=True)+'\n');print(json.dumps({'staged':x.target,'zip':x.zip,'pinnedCount':len(e['pinned']),'noAppStart':True}))
