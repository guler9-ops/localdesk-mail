"""Fixed build-time protection assets; no product permission or runtime grants."""
from pathlib import Path
import argparse,hashlib,importlib.util,json,zipfile,stat

PREFIX='Outlook Lokal/Outlook Lokal.app/Contents/Resources/'
def digest(data):return hashlib.sha256(data).hexdigest()
def package(root):
 spec=importlib.util.spec_from_file_location('protection_release_package',Path(root)/'work/native-resource-admission/package.py')
 module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module);return module

def plan(root,assets):
 if not isinstance(assets,list) or not assets or not all(isinstance(name,str) for name in assets) or len(assets)!=len(set(assets)):raise ValueError('invalid release asset list')
 root=Path(root);p=package(root);enabled,legacy=p.protection_groups(assets)
 if not enabled:return p,{},{}
 inputs={};generated,signatures=p.new_protection_inputs(root,inputs,legacy)
 data={name:p.read(source,expected) for name,(source,expected) in inputs.items()};data.update(generated)
 if set(data)!=(p.PROTECTION_REQUIRED | (p.LEGACY_READ_WORKER if legacy else set())):raise ValueError('fixed protection asset plan mismatch')
 return p,data,signatures

def prepare(root,assets):
 root=Path(root);p,data,signatures=plan(root,assets);rows={}
 for name,content in sorted(data.items()):
  target=root/'outputs'/p.relative(name)
  if any(parent.is_symlink() for parent in [target,*target.parents]):raise ValueError('unsafe protection output path')
  if target.exists():
   if p.read(target)!=content:raise ValueError('existing protection output differs: '+name)
  else:
   target.parent.mkdir(parents=True,exist_ok=True,mode=0o700)
   with target.open('xb') as out:out.write(content)
   target.chmod(0o600)
  if p.read(target)!=content:raise ValueError('protection output changed: '+name)
  rows[name]={'rawSHA256':digest(content),'signedDuringStaging':name in signatures}
 return rows

def validate_sources(root,assets):
 root=Path(root);p,data,signatures=plan(root,assets)
 for name,content in data.items():
  if p.read(root/'outputs'/name)!=content:raise ValueError('unreviewed protection output: '+name)
 return frozenset(data)

def admitted_fresh_helper(root,assets,resources,evidence,audit,p,helper_receipt):
 name='Outlook-Schluesselbund'
 valid_hash=lambda value:isinstance(value,str) and len(value)==64 and all(c in '0123456789abcdef' for c in value)
 if not valid_hash(audit.get('helperBuildReceiptSHA256')):raise ValueError('invalid helper receipt digest')
 if not isinstance(audit.get('files'),dict) or not all(valid_hash(value) for value in audit['files'].values()):raise ValueError('invalid final resource pin map')
 if name not in assets:raise ValueError('fresh helper is not an admitted resource')
 receipt=json.loads(p.read(helper_receipt,audit['helperBuildReceiptSHA256']))
 profile=p.roles.receipt(receipt)
 expected_phase='helpers-complete-launcher-not-built' if p.roles.has_inspector(profile) else 'helper-complete-launcher-not-built'
 if receipt.get('phase')!=expected_phase or receipt.get('compilerInvocations')!=profile['helperInvocations']:raise ValueError('explicit helper partial receipt required')
 if audit.get('buildProfile')!=(profile if p.roles.has_inspector(profile) else None):raise ValueError('helper role profile differs from resource stage')
 flags=receipt['context']['flags']
 if flags.get('signature')!='adhoc-explicit-identifiers' or flags.get('target')!='ARCH-apple-macos12' or flags.get('buildProfile')!=profile['id'] or flags.get('arches')!=list(p.ARCHES) or flags.get('modules',{}).get(name)!=p.roles.role_definition(profile,name)[0]:raise ValueError('helper compiler/signature role mismatch')
 source_hash=receipt['context']['sources'][name]['sha256']
 if not valid_hash(source_hash):raise ValueError('invalid current helper source digest')
 p.read(root/'work/Outlook-Schluesselbund.swift',source_hash)
 if digest(p.read(root/'work/release-assets.json'))!=audit['assetManifestSHA256']:raise ValueError('resource manifest differs from build evidence')
 proof=receipt['files'][name];expected=audit['files'][name]
 if proof.get('arches')!=list(p.ARCHES) or proof.get('mode')!=0o755 or proof.get('sha256')!=expected or not isinstance(expected,str) or len(expected)!=64 or any(c not in '0123456789abcdef' for c in expected):raise ValueError('fresh helper final pin/proof mismatch')
 helper=resources/name;data=p.read(helper,expected)
 if type(proof.get('size')) is not int or len(data)!=proof['size'] or stat.S_IMODE(helper.stat(follow_symlinks=False).st_mode)!=0o700:raise ValueError('fresh helper size/mode mismatch')
 p.role_binary(helper,proof,name,profile)
 p.read(helper,expected)
 pins=p.read(Path(evidence).parent/'NativeResourcePins.swift',audit['swiftSHA256'])
 profile_build_id=p.mail_profile_binding(resources,audit['files'])
 reviewed=p.mail_profile_reviewed_binding(audit,profile_build_id)
 if audit.get('mailProfileBuildId')!=profile_build_id or pins!=p.swift(audit['files'],profile_build_id,reviewed).encode('utf8'):raise ValueError('compiled Swift resource mapping differs from final pin map')
 return expected

def verify_archive(root,assets,resources,evidence,archive,helper_receipt=None):
 root=Path(root);resources=Path(resources);p,data,signatures=plan(root,assets)
 audit=json.loads(p.read(evidence));fresh_helper=admitted_fresh_helper(root,assets,resources,evidence,audit,p,helper_receipt) if helper_receipt is not None else None;files=audit['files'];signed=audit.get('protection',{}).get('signedNewAddons',{})
 if set(signed)!=set(signatures):raise ValueError('partial/unexpected signed protection map')
 if digest(p.read(Path(evidence).parent/'NativeResourcePins.swift'))!=audit['swiftSHA256']:raise ValueError('compiled resource pin source changed')
 for name,(identifier,arch) in signatures.items():
  row=signed[name]
  if row!={'rawSHA256':digest(data[name]),'finalSHA256':files[name],'identifier':identifier,'architecture':arch}:raise ValueError('protection raw/final pin binding')
  if p.read(root/'outputs'/name)!=data[name]:raise ValueError('raw protection output changed')
 with zipfile.ZipFile(archive) as z:
  names=z.namelist()
  if len(names)!=len(set(names)):raise ValueError('duplicate archive members')
  for name in assets:
   p.relative(name)
   staged=p.read(resources/name,files[name])
   if name=='Outlook-Schluesselbund' and fresh_helper is not None:
    if digest(staged)!=fresh_helper:raise ValueError('fresh admitted helper/stage mismatch')
   elif name not in signatures and p.read(root/'outputs'/name)!=staged:raise ValueError('ordinary asset source/stage mismatch: '+name)
   info=z.getinfo(PREFIX+name)
   if info.file_size!=len(staged) or stat.S_ISLNK(info.external_attr>>16):raise ValueError('archive resource size/type mismatch: '+name)
   if z.read(PREFIX+name)!=staged:raise ValueError('archive resource differs from final signed stage: '+name)
 archive_digest=hashlib.sha256()
 with Path(archive).open('rb') as stream:
  for chunk in iter(lambda:stream.read(1048576),b''):archive_digest.update(chunk)
 return {'assets':len(assets),'signedNewProtectionAddons':len(signatures),'archiveSHA256':archive_digest.hexdigest()}

def main():
 parser=argparse.ArgumentParser();parser.add_argument('action',choices=['prepare','verify-archive']);parser.add_argument('--root',type=Path,required=True);parser.add_argument('--resources',type=Path);parser.add_argument('--evidence',type=Path);parser.add_argument('--archive',type=Path);parser.add_argument('--helper-receipt',type=Path);args=parser.parse_args()
 assets=json.loads((args.root/'work/release-assets.json').read_text())['assets']
 if args.action=='prepare':result=prepare(args.root,assets)
 else:
  if not all([args.resources,args.evidence,args.archive]):parser.error('verify-archive requires resources, evidence and archive')
  result=verify_archive(args.root,assets,args.resources,args.evidence,args.archive,helper_receipt=args.helper_receipt)
 print(json.dumps(result,sort_keys=True,indent=2))
if __name__=='__main__':main()
