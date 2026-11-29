#!/usr/bin/env python3
"""Additional readonly ZIP type gate; existing exact archive byte proof remains mandatory."""
import argparse, hashlib, json, os, stat, zipfile
from pathlib import Path

def verify(archive, bundles):
    links = {}
    for bundle in bundles:
        bundle = Path(bundle)
        if bundle.is_symlink() or not bundle.is_dir():
            raise ValueError('bundle root must be a real directory')
        for path in bundle.rglob('*'):
            if path.is_symlink():
                name = 'Outlook Lokal/' + bundle.name + '/' + path.relative_to(bundle).as_posix()
                if name in links:
                    raise ValueError('duplicate expected link')
                links[name] = os.readlink(path).encode('utf-8')
    seen_links = set()
    counts = {'regular': 0, 'directory': 0, 'symlink': 0}
    with zipfile.ZipFile(archive) as z:
        seen = set()
        for info in z.infolist():
            name = info.filename
            if name in seen:
                raise ValueError('duplicate member: ' + name)
            seen.add(name)
            if not name or name.startswith('/') or '\\' in name or any(p in ('', '.', '..') for p in name.rstrip('/').split('/')):
                raise ValueError('noncanonical member name')
            # No mode-zero relaxation: production ditto is Unix and must supply types.
            if info.create_system != 3:
                raise ValueError('non-Unix ZIP member: ' + name)
            kind = stat.S_IFMT(info.external_attr >> 16)
            if name.endswith('/'):
                if kind != stat.S_IFDIR or info.file_size != 0:
                    raise ValueError('directory type/size mismatch: ' + name)
                counts['directory'] += 1
            elif kind == stat.S_IFREG:
                if name in links:
                    raise ValueError('expected symlink became regular: ' + name)
                counts['regular'] += 1
            elif kind == stat.S_IFLNK:
                if name not in links or info.file_size != len(links[name]) or z.read(info) != links[name]:
                    raise ValueError('unproven symlink: ' + name)
                seen_links.add(name)
                counts['symlink'] += 1
            else:
                raise ValueError('forbidden member type: ' + name)
    if seen_links != set(links):
        raise ValueError('missing expected symlink')
    h = hashlib.sha256()
    with open(archive, 'rb') as stream:
        for block in iter(lambda: stream.read(1048576), b''):
            h.update(block)
    return {'verified': True, 'archiveSHA256': h.hexdigest(), 'counts': counts,
            'scope': 'additional type/link gate; requires separate exact namespace/byte/source proof'}

if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('archive')
    p.add_argument('--bundle', action='append', required=True, help='exact final app bundle already covered by existing archive proof; repeat for adjacent apps')
    a = p.parse_args()
    print(json.dumps(verify(a.archive, a.bundle), sort_keys=True))
