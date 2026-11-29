#!/usr/bin/env python3
"""Build-time verification, never runtime pin authority."""
import argparse,hashlib,os,stat,subprocess,tempfile,zipfile
from pathlib import Path
PINS={'arm64':'983eaa59decbdcc5adc99f7839c3b8ef0e492f4b2039d8f9a5d237e37f55adcd','x86_64':'ba719bf90d7696080d04b64503108c987898c13c4051599ef4f6b93ff18531ad'}
def checked(path,arch):
 path=Path(path)
 if path.is_symlink():raise ValueError('symbolic native asset')
 fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
 try:
  a=os.fstat(fd)
  if not stat.S_ISREG(a.st_mode) or a.st_nlink!=1 or a.st_mode&0o022 or not 0<a.st_size<1048576:raise ValueError('unsafe native asset')
  data=b''
  while chunk:=os.read(fd,65536):data+=chunk
  b=os.fstat(fd);n=path.stat(follow_symlinks=False)
  stamp=lambda v:(v.st_dev,v.st_ino,v.st_mode,v.st_nlink,v.st_size,v.st_mtime_ns,v.st_ctime_ns)
  if stamp(a)!=stamp(b) or stamp(a)!=stamp(n) or hashlib.sha256(data).hexdigest()!=PINS[arch]:raise ValueError('native pin/change mismatch')
 finally:os.close(fd)
 subprocess.run(['/usr/bin/codesign','--verify','--strict',str(path)],check=True,capture_output=True)
 actual=subprocess.check_output(['/usr/bin/lipo','-archs',str(path)],text=True).strip()
 if actual!=arch:raise ValueError('wrong thin architecture')
 # Revalidate bytes after external tools; neither tool is allowed to mutate.
 if path.read_bytes()!=data or stamp(path.stat(follow_symlinks=False))!=stamp(a):raise ValueError('native changed during verification')
 return data

def main():
 p=argparse.ArgumentParser();p.add_argument('--source',default='outputs');p.add_argument('--resources');p.add_argument('--zip');a=p.parse_args()
 expected={arch:checked(Path(a.source)/('Outlook-KernelLease-'+arch+'.node'),arch) for arch in PINS}
 if a.resources:
  for arch,data in expected.items():
   if checked(Path(a.resources)/('Outlook-KernelLease-'+arch+'.node'),arch)!=data:raise ValueError('resource bytes differ')
 if a.zip:
  with zipfile.ZipFile(a.zip) as z:
   for arch,data in expected.items():
    suffix='/Contents/Resources/Outlook-KernelLease-'+arch+'.node'
    names=[v for v in z.namelist() if v.endswith(suffix)]
    if len(names)!=1 or z.read(names[0])!=data:raise ValueError('missing/duplicate/changed ZIP native asset')
 print('Two fixed kernel sidecars: exact signed thinArch pins'+(', resource bytes' if a.resources else '')+(', ZIP bytes' if a.zip else ''))
if __name__=='__main__':main()
