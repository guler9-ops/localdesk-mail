"""Copy/verify the two fixed NIA descriptor-only addons, never arbitrary paths."""
from pathlib import Path
import argparse, hashlib, shutil, json, zipfile

root=Path(__file__).resolve().parent.parent.parent
pins={
    'arm64':'21285734c90e679977e0d5753e118a515a70d0953c411b6dabdc33e494236ba0',
    'x86_64':'1cef25e620d50f6a27366360022b7c6198ddc83b2f97d0e2dd8441510755d3a8'
}
parser=argparse.ArgumentParser()
group=parser.add_mutually_exclusive_group(required=True)
group.add_argument('--resources',type=Path)
group.add_argument('--zip',type=Path)
args=parser.parse_args()
sources={}
for arch,pin in pins.items():
    source=root/'outputs/native'/arch/'nia-fd-seal.node'
    assert source.is_file() and not source.is_symlink()
    data=source.read_bytes()
    assert hashlib.sha256(data).hexdigest()==pin,'NIA addon differs from reviewed frozen bytes'
    sources[arch]=data
if args.resources:
    resources=args.resources.resolve(strict=True)
    target=resources/'native'
    assert not target.is_symlink()
    target.mkdir(exist_ok=True)
    for arch,data in sources.items():
        directory=target/arch
        assert not directory.is_symlink()
        directory.mkdir(exist_ok=True)
        destination=directory/'nia-fd-seal.node'
        assert not destination.is_symlink()
        shutil.copy2(root/'outputs/native'/arch/'nia-fd-seal.node',destination)
        assert destination.read_bytes()==data
else:
    with zipfile.ZipFile(args.zip) as archive:
        prefix='Outlook Lokal/Outlook Lokal.app/Contents/Resources/native/'
        for arch,data in sources.items():
            assert archive.read(prefix+arch+'/nia-fd-seal.node')==data,'Packaged NIA addon differs'
print(json.dumps({'purpose':'NIA1 descriptor-only addons','sha256':pins,'verified':True}))
