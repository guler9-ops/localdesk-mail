"""Offline Node staging→bundle synchronization; never downloads or starts Node."""
from pathlib import Path
import argparse,hashlib,json,os,re,shutil,stat,subprocess,uuid
parser=argparse.ArgumentParser();parser.add_argument('--source',required=True);parser.add_argument('--target',required=True);args=parser.parse_args()
source=Path(args.source).resolve();target=Path(args.target).resolve()
pins={'arm64':'ff9365ccf73e95b7ac69867418124973addde63043650c0db96bd6a722c53cd8','x86_64':'25cc84c694014b6c97991915ce3916c331344d7f8f15f73544ae59c05b0778db'}
license_hash='c738ae413cf561f174e34f6961f8ca458aae2369a73640dda6234c629b98bcc4'
def sha(path):
 if path.is_symlink() or not path.is_file():raise ValueError('Expected ordinary runtime file: '+str(path))
 with path.open('rb') as handle:return hashlib.file_digest(handle,'sha256').hexdigest()
# Validate the whole pair before copying any file.
for arch,pin in pins.items():
 binary=source/arch/'node'
 if sha(binary)!=pin or sha(source/arch/'NODE-LICENSE')!=license_hash:raise ValueError('Runtime pin mismatch: '+arch)
 if subprocess.check_output(['/usr/bin/lipo','-archs',str(binary)],text=True).strip()!=arch:raise ValueError('Wrong runtime architecture')
 load=subprocess.check_output(['/usr/bin/otool','-l',str(binary)],text=True)
 minimum=re.findall(r'^\s*minos\s+([\d.]+)\s*$',load,re.M)
 if minimum!=['11.0']:raise ValueError('Unexpected runtime deployment target: '+repr(minimum))
 dependencies=subprocess.check_output(['/usr/bin/otool','-L',str(binary)],text=True).splitlines()[1:]
 if not dependencies or any(not line.strip().startswith(('/usr/lib/','/System/Library/')) for line in dependencies):raise ValueError('Non-system runtime dependency')
for arch,pin in pins.items():
 folder=target/arch
 if folder.is_symlink():raise ValueError('Symbolic runtime destination')
 folder.mkdir(parents=True,exist_ok=True)
 for name,expected,mode in [('node',pin,0o755),('NODE-LICENSE',license_hash,0o644)]:
  destination=folder/name;temporary=folder/('.'+name+'.'+uuid.uuid4().hex)
  try:
   with (source/arch/name).open('rb') as src,temporary.open('xb') as dst:
    shutil.copyfileobj(src,dst);dst.flush();os.fsync(dst.fileno())
   temporary.chmod(mode)
   if sha(temporary)!=expected:raise ValueError('Runtime changed during copy')
   os.replace(temporary,destination)
  finally:temporary.unlink(missing_ok=True)
print(json.dumps({'version':'22.23.5','binarySha256':pins,'licenseSha256':license_hash,'deploymentMinimum':'11.0','actualMac12Execution':False,'target':str(target)},sort_keys=True))
