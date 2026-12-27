"""Check source distribution contents and retained notices without running product code."""
import hashlib
import json
from pathlib import Path
import re
import subprocess

root = Path(__file__).resolve().parents[1]
def require(ok, message):
    if not ok:
        raise SystemExit(message)

manifest = 'PUBLIC_SOURCE_MANIFEST.json'
files = json.loads((root / manifest).read_text())['files']
tracked = set(subprocess.check_output(['git', 'ls-files', '-z'], cwd=root).decode().split('\0')[:-1])
expected = {entry['path'] for entry in files}
require(len(expected) == len(files), 'Duplicate manifest entry')
require(expected == tracked - {manifest}, 'Tracked files differ from public manifest')
for entry in files:
    name = entry['path']
    path = root / name
    require(path.is_file() and not path.is_symlink() and path.resolve() == path, name)
    require(path.suffix.lower() not in {'.node', '.dylib', '.so', '.zip', '.dmg', '.pkg', '.sqlite', '.db', '.pem', '.key', '.eml', '.p12', '.pfx', '.mbox', '.log'}, name)
    data = path.read_bytes()
    require(len(data) == entry['bytes'] and hashlib.sha256(data).hexdigest() == entry['sha256'], 'Content mismatch: ' + name)
    require(b'\x00' not in data, 'Binary content: ' + name)
    require(not re.search(rb'-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----\s+[A-Za-z0-9+/]{32}', data), 'Private key material: ' + name)

notices = (root / 'THIRD_PARTY_NOTICES.md').read_text()
require('MIT License' in (root / 'LICENSE').read_text(), 'Missing project license')
mpl = (root / 'third_party/ical.js/LICENSE').read_bytes()
require(mpl.startswith(b'Mozilla Public License Version 2.0') and mpl == (root / 'outputs/Outlook-Calendar-Vendor-LICENSE.txt').read_bytes(), 'MPL mismatch')
calendar = {name for name in tracked if name.startswith('outputs/') and name.endswith('.mjs') and b'mozilla.org/MPL/2.0' in (root / name).read_bytes()}
require(len(calendar) == 21 and calendar == set(re.findall(r'^- `(outputs/Outlook-Calendar-.*?\.mjs)`', notices, re.M)), 'Calendar attribution mismatch')
bundle = (root / 'outputs/MailDkimVendor.mjs').read_text()
actual = re.findall(r'^(\S+) (\d+\.\d+\.\d+) (MIT|BSD-3-Clause)$', bundle, re.M)
listed = re.findall(r'^\| `([^`]+)` \| (\S+) \| (MIT|BSD-3-Clause) \|$', notices, re.M)
require(len(actual) == 16 and actual == listed and '@types/encoding-japanese' in bundle, 'DKIM notices differ')
node = (root / 'third_party/node/LICENSE').read_bytes()
copies = {name for name in tracked if name.endswith(('NODE-LICENSE', 'NODE-OPENSSL-LICENSE'))}
require(len(copies) == 9 and all(name in notices and (root / name).read_bytes() == node for name in copies), 'Node notices differ')
require('IANA tzdata' in (root / 'outputs/Outlook-Calendar-Zone-Data.mjs').read_text(), 'Missing timezone attribution')
print(f'PASS: {len(files)} manifest entries, {len(calendar)} MPL modules, {len(actual)} DKIM dependencies, {len(copies)} Node notice copies')
