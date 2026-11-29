#!/usr/bin/env python3
"""Build-time only: checked resource staging and compiled Swift pins."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
import zipfile
import importlib.util

_role_spec=importlib.util.spec_from_file_location('native_fixed_roles',Path(__file__).resolve().parent.parent/'native-build-roles.py')
roles=importlib.util.module_from_spec(_role_spec);_role_spec.loader.exec_module(roles)

ARCHES = ('arm64', 'x86_64')
NODE = dict(zip(ARCHES, ('ff9365ccf73e95b7ac69867418124973addde63043650c0db96bd6a722c53cd8', '25cc84c694014b6c97991915ce3916c331344d7f8f15f73544ae59c05b0778db')))
NIA = dict(zip(ARCHES, ('21285734c90e679977e0d5753e118a515a70d0953c411b6dabdc33e494236ba0', '1cef25e620d50f6a27366360022b7c6198ddc83b2f97d0e2dd8441510755d3a8')))
ENTRY = 'fcc5eb53264357317e32c6fbf4f17f2fc7f741d0632f037176cbfc19178dc67a'
CMS = dict(zip(ARCHES, ('53c7d5233f42c9c7c61f455960fedddf46871a071d6aac0bbca183d439339e9d', '2e806ac7f0a940753af552c9572d74440c3e11c617859d7a4b9bc7505c26fa0f')))
FREEZE = '6ad1fbeed51e281c2fa1c04d11fb01825c4680d579f763d2beae1b99eb0114d0'
LICENSE = 'c738ae413cf561f174e34f6961f8ca458aae2369a73640dda6234c629b98bcc4'
KERNEL = dict(zip(ARCHES, ('983eaa59decbdcc5adc99f7839c3b8ef0e492f4b2039d8f9a5d237e37f55adcd', 'ba719bf90d7696080d04b64503108c987898c13c4051599ef4f6b93ff18531ad')))
JOINT_FREEZE = '982e8baad29289894253a348fbf7d786bc7c1ae55022d7115f6777c2c7b5fcfc'

# Fixed reviewed private entry resources. Selecting this entry in the release
# manifest is deliberate activation; partial private layouts are rejected.
SIGNING_JS = ('Outlook-Native-Signing.mjs', 'NativeSigningFDs.mjs', 'NativeSigningBootstrap.mjs', 'NativeSigningClient.mjs', 'SigningJSON.mjs')
SIGNING_LANES = dict(zip(ARCHES, ('04ca5aaba887226813bbf0ac036b256c57b9c47ff9e3d28165ec2385e352b6c7', '483e49e993e0195c8e23e9cf4d665e5595ff98ed818c4671be4f8c52e1ecde03')))
VERIFY_FREEZE = '5acfab5cf2d15c1cc6ec4cbe5d29b25286bce54cb052889112870d05397d9271'
VERIFY_ENTRY = 'e5b2f07953a155d9c70ad3a564285bf73bc304fdbbc42ea0544376a49c484018'
VERIFY_ADDON = dict(zip(ARCHES, ('67418556c216387962e99b6526eecd3a95b4cfd72a17bcac597b4ca3eb24a97c', '9431e3e35515bc39e54972ced612f9688f74ea1f4195bdde405b750060f579e9')))
def signing_layout(names):
    required = set(SIGNING_JS) | {'private-native/'+arch+'/private-signing-lanes.node' for arch in ARCHES}
    present = required & set(names)
    if present and present != required:
        raise ValueError('partial private signing resource layout')
    return bool(present)

# Deliberate build-time capability only. The readonly inspector alone keeps the
# old role profile neutral; every write-runtime module is explicitly enumerated.
STORAGE_JS = ('FastmailFolderTree.mjs', 'MailStorageApp.mjs', 'MailStorageBootstrap.mjs', 'MailStorageConfiguration.mjs', 'MailStorageFolderJournal.mjs', 'MailStorageInspection.mjs', 'MailStorageJointContext.mjs', 'MailStorageLegacySchema.mjs', 'MailStorageMigration.mjs', 'MailStorageRoutes.mjs', 'MailStorageTransferJournal.mjs', 'MailStorageTransferSchema.mjs', 'MailStorageTreeRowSchema.mjs', 'NativeStorageBootstrap.mjs', 'NativeStorageChannel.mjs', 'NativeStorageOwner.mjs')
def storage_layout(files):
    required = set(STORAGE_JS)
    present = required & set(files)
    if not present:
        return False
    if present != required:
        raise ValueError('partial native storage resource layout')
    if 'Outlook-Storage-Inspector' not in files:
        raise ValueError('missing native storage inspector role')
    if not signing_layout(files):
        raise ValueError('native storage requires complete private signing layout')
    worker = {'SMIMEPrivate/worker-entry.mjs', *('SMIMEPrivate/build/'+arch+'/cms-worker.node' for arch in ARCHES)}
    if not worker <= set(files):
        raise ValueError('native storage requires complete private signing worker')
    verifier = {'SMIMEVerify/worker-entry.mjs', *('SMIMEVerify/build/'+arch+'/cms-worker.node' for arch in ARCHES)}
    if not verifier <= set(files):
        raise ValueError('native storage requires independent signing verifier')
    return True

# Reviewed source activation groups. These are BUILD markers, never runtime
# permission. Complete maps become compiled flags only after physical staging.
PROTECTION_FREEZE = 'c494a1cce315aa99727fb9882c71ecfbd5e25f1882a02ddfca4233d9659b8b85'
LEGACY_READ_FREEZE = '4c15c12b32977bc81a79bf8fde090c086776c0a75c667a0f2a2c2681114cf5f7'
PROTECTION_JS = ('NativeProtectionFDs.mjs', 'NativeProtectionClient.mjs', 'NativeProtectionBootstrap.mjs', 'Outlook-Native-Protection.mjs', 'SmimeProtectedMime.mjs', 'SmimeProtectionService.mjs', 'SmimeProtectionRoutes.mjs', 'LegacyCbcMime.mjs')
def worker_names(prefix):
    return {prefix+'/worker-entry.mjs', prefix+'/NODE-OPENSSL-LICENSE', prefix+'/LICENSE-MAP.json', *(prefix+'/build/'+arch+'/cms-worker.node' for arch in ARCHES)}
PROTECTION_WORKER = worker_names('SMIMERecipientPolicy')
LEGACY_READ_WORKER = worker_names('SMIMELegacyRead')
PROTECTION_SEALERS = {'protection-native/'+arch+'/private-protection-lanes.node' for arch in ARCHES}
PROTECTION_REQUIRED = set(PROTECTION_JS) | PROTECTION_WORKER | PROTECTION_SEALERS

def protection_groups(files):
    names=set(files)
    for prefix,allowed in [('protection-native/',PROTECTION_SEALERS),('SMIMERecipientPolicy/',PROTECTION_WORKER),('SMIMELegacyRead/',LEGACY_READ_WORKER)]:
        if any(name.startswith(prefix) and name not in allowed for name in names):
            raise ValueError('unreviewed protection resource name')
    present=names & PROTECTION_REQUIRED
    legacy=names & LEGACY_READ_WORKER
    if present and present != PROTECTION_REQUIRED:
        raise ValueError('partial native protection resource layout')
    if legacy and legacy != LEGACY_READ_WORKER:
        raise ValueError('partial historical read resource layout')
    if legacy and not present:
        raise ValueError('historical read requires native protection')
    if present and not signing_layout(files):
        raise ValueError('native protection requires complete signing layout')
    return bool(present),bool(legacy)

def protection_layout(files):
    protection,legacy=protection_groups(files)
    if protection:
        for prefix in ['SMIMEPrivate','SMIMEVerify']:
            if not {prefix+'/worker-entry.mjs', *(prefix+'/build/'+arch+'/cms-worker.node' for arch in ARCHES)} <= set(files):
                raise ValueError('native protection requires existing private worker and independent verifier')
    return protection,legacy

def checked_crypto_freeze(root,folder,expected):
    frozen=root/'work'/folder
    proof=json.loads(read(frozen/'FREEZE.json',expected))
    if not isinstance(proof.get('files'),dict) or not proof['files']:
        raise ValueError('crypto frozen source map')
    for name,value in proof['files'].items():
        read(frozen/relative(name),value)
    return frozen,proof['files']

def new_protection_inputs(root,inputs,legacy):
    encryption,enc=checked_crypto_freeze(root,'smime-encryption-workflow',PROTECTION_FREEZE)
    historical,cbc=checked_crypto_freeze(root,'smime-legacy-cbc-read',LEGACY_READ_FREEZE)
    # Current combined JS must match the reviewed frozen source; never silently
    # replace a newer local JS change by an old frozen file.
    changed={'NativeProtectionClient.mjs','NativeProtectionBootstrap.mjs','SmimeProtectionService.mjs'}
    for name in PROTECTION_JS:
        expected=cbc['candidate/outputs/'+name] if name in changed else cbc['LegacyCbcMime.mjs'] if name=='LegacyCbcMime.mjs' else enc[name]
        inputs[name]=(root/'outputs'/name,expected)
    signatures={};generated={}
    for prefix,folder,proof,tag in [('SMIMERecipientPolicy',encryption,enc,'RCP1'),*([('SMIMELegacyRead',historical,cbc,'LDC1')] if legacy else [])]:
        inputs[prefix+'/worker-entry.mjs']=(folder/'worker-entry.mjs',proof['worker-entry.mjs'])
        inputs[prefix+'/NODE-OPENSSL-LICENSE']=(root/'work/mac-runtime/arm64/NODE-LICENSE',LICENSE)
        inputs.pop(prefix+'/LICENSE-MAP.json',None)
        generated[prefix+'/LICENSE-MAP.json']=(json.dumps({'version':1,'runtime':'Node 22.23.5','worker':tag,'dependencies':{'Node/OpenSSL':'NODE-OPENSSL-LICENSE'},'localSourceLicense':'not asserted by this build tool'},sort_keys=True)+'\n').encode()
        for arch in ARCHES:
            name=prefix+'/build/'+arch+'/cms-worker.node';inputs[name]=(folder/'build'/arch/'cms-worker.node',proof['build/'+arch+'/cms-worker.node'])
            signatures[name]=('de.outlook-lokal.'+('smime-recipient-policy' if tag=='RCP1' else 'smime-legacy-read')+'.'+arch,arch)
    for arch in ARCHES:
        name='protection-native/'+arch+'/private-protection-lanes.node';inputs[name]=(encryption/name,enc[name]);signatures[name]=('de.outlook-lokal.private-protection-lanes.'+arch,arch)
    return generated,signatures

def sign_new_protection_resource(path,identifier,arch):
    # Deliberately limited to NEW reviewed add-ons. Existing Node/SCM1/SCM2 and
    # old signing lane bytes are NEVER re-signed by this extension.
    subprocess.run(['/usr/bin/codesign','--force','--sign','-','--timestamp=none','--identifier',identifier,str(path)],check=True,capture_output=True)
    subprocess.run(['/usr/bin/codesign','--verify','--strict',str(path)],check=True,capture_output=True)
    if subprocess.check_output(['/usr/bin/lipo','-archs',str(path)],text=True).split()!=[arch]:
        raise ValueError('new protection add-on architecture')
    report=subprocess.run(['/usr/bin/codesign','-d','--verbose=4',str(path)],check=True,capture_output=True,text=True).stderr
    if 'Identifier='+identifier+'\n' not in report:
        raise ValueError('new protection signature identifier')

def digest(data):
    return hashlib.sha256(data).hexdigest()

def read(path, expected=None):
    path = Path(os.path.abspath(path))
    for parent in (*reversed(path.parents), path):
        if parent.is_symlink():
            raise ValueError('symlink input: ' + str(parent))
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        before = os.fstat(fd)
        if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1 or before.st_uid not in (0, os.getuid()) or before.st_mode & 0o022 or not 0 < before.st_size <= 200*1024*1024:
            raise ValueError('unsafe input: ' + str(path))
        chunks = []
        remaining = before.st_size
        while remaining:
            chunk = os.read(fd, min(1024*1024, remaining))
            if not chunk:
                raise ValueError('short input')
            chunks.append(chunk)
            remaining -= len(chunk)
        data = b''.join(chunks)
        after, named = os.fstat(fd), path.stat(follow_symlinks=False)
        stamp = lambda row: (row.st_dev, row.st_ino, row.st_size, row.st_mtime_ns, row.st_ctime_ns, row.st_mode, row.st_nlink)
        if stamp(before) != stamp(after) or stamp(before) != stamp(named) or expected and digest(data) != expected:
            raise ValueError('changed/hash mismatch: ' + str(path))
        return data
    finally:
        os.close(fd)

def relative(name):
    if not isinstance(name, str) or not name or any(part in ('', '.', '..') for part in name.split('/')) or name.startswith('/') or any(not (c.isascii() and (c.isalnum() or c in '-_./')) for c in name):
        raise ValueError('invalid resource name')
    return name

# Explicit build-time source allowlist, never a runtime sidecar approval.
MAIL_PROFILE_REVIEWED_PREDECESSORS=frozenset({'0af3bed4179e14312498f57945193008c027819f791aeb6a0d793415cdaa4532','1a4c09999c2fd308b9b2fa8fd953bd4480635582d2134fd583c913e8326c7283','2b892df03ed59d56990462ae0743f52b2174a8061e0f1b06d773fad597551681','2daa99496abfc025fb7172abb70411aa6cd1705a41930285b137134eb6904f6c','4ae71f8bb5ce2fc01d27e2231293f54537dc1f70f337dfd35356f8c1ee303acc','4c8469c87d76ee91f1bee17e05a8537e1dfdf29154a5638676af8a1ab286f0dd','50ade4bf1d8eeb092687eb8931a787c385517f4d719bde4cd2353c76e98ff193','64b8ad8f895c5af83d8243504c5b0ffb4f7972d3cecc86c8608664d9ea5dd359','7dcf0b805a8c61f07c74270e83320ce217abc2f70dc9f6dc2ae552c2cce7cf6f','a0cecb2827ec64b755dc69289792402813046359a6fa6609011fb704a6a2896f','af16631c32e7008d91fa1e76b117aa9599bc99e89f0cdb2da1a1ee6868baa8c7','c456d09f511784d98370a0a3c23694fe956abd0d11a26c3e4033e37e73a820bf'})

def checked_mail_profile_reviewed_build_ids(value, current):
    if value is None:return None
    import re
    if not isinstance(current,str) or not re.fullmatch(r'[a-f0-9]{64}',current) or type(value) is not list or len(value)>16 or any(not isinstance(v,str) or not re.fullmatch(r'[a-f0-9]{64}',v) for v in value) or len(set(value))!=len(value) or current in value or not set(value)<=MAIL_PROFILE_REVIEWED_PREDECESSORS:
        raise ValueError('explicit compiled reviewed predecessor policy differs')
    return sorted(value)

def mail_profile_reviewed_binding(audit, current):
    if 'mailProfileReviewedBuildIds' not in audit:return None
    if type(audit['mailProfileReviewedBuildIds']) is not list:raise ValueError('invalid compiled predecessor inventory')
    return checked_mail_profile_reviewed_build_ids(audit['mailProfileReviewedBuildIds'],current)

def swift(files, mail_profile_build_id=None, mail_profile_reviewed_build_ids=None):
    reviewed=checked_mail_profile_reviewed_build_ids(mail_profile_reviewed_build_ids,mail_profile_build_id)
    signing = signing_layout(files)
    storage = storage_layout(files)
    protection,legacy_read = protection_layout(files)
    if signing and not {'SMIMEVerify/worker-entry.mjs', *('SMIMEVerify/build/'+arch+'/cms-worker.node' for arch in ARCHES)} <= set(files):
        raise ValueError('missing independent signing verifier')
    rows = '\n'.join('        '+json.dumps(k)+': '+json.dumps(v)+',' for k, v in sorted(files.items()))
    result = '''// Generated deterministically. Compile into the launcher; do not load pin JSON.
import Foundation
enum NativeResourcePins {
    static let files: [String: String] = [
'''+rows+'''
    ]
    static func architecture() -> String {
        #if arch(arm64)
        return "arm64"
        #elseif arch(x86_64)
        return "x86_64"
        #else
        return "unsupported"
        #endif
    }
    static func launch(resources: URL) -> NativeIdentityLaunchSpecification {
        let arch = architecture()
        return NativeIdentityLaunchSpecification(resources: resources, architecture: arch,
            nodeSHA256: files["runtime/\\(arch)/node"] ?? "", files: files'''+(', signing: true' if signing else '')+(', storage: true' if storage else '')+(', protection: true' if protection else '')+(', legacyRead: true' if legacy_read else '')+''')
    }
    static func smime(resources: URL) -> NativeCmsRuntime {
        let arch = architecture()
        let node = "runtime/\\(arch)/node"
        let entry = "SMIMEPrivate/worker-entry.mjs"
        let addon = "SMIMEPrivate/build/\\(arch)/cms-worker.node"
        return NativeCmsRuntime(nodePath: resources.appendingPathComponent(node).path,
            nodeSHA256: files[node] ?? "", entryPath: resources.appendingPathComponent(entry).path,
            entrySHA256: files[entry] ?? "", addonPath: resources.appendingPathComponent(addon).path,
            addonSHA256: files[addon] ?? "", architecture: arch)
    }
'''+('''    static func smimeVerify(resources: URL) -> NativeCmsRuntime {
        let arch = architecture()
        let node = "runtime/\\(arch)/node"
        let entry = "SMIMEVerify/worker-entry.mjs"
        let addon = "SMIMEVerify/build/\\(arch)/cms-worker.node"
        return NativeCmsRuntime(nodePath: resources.appendingPathComponent(node).path,
            nodeSHA256: files[node] ?? "", entryPath: resources.appendingPathComponent(entry).path,
            entrySHA256: files[entry] ?? "", addonPath: resources.appendingPathComponent(addon).path,
            addonSHA256: files[addon] ?? "", architecture: arch)
    }
''' if signing else '')+'''}
'''
    if mail_profile_build_id is not None:
        needle='    static func smime(resources: URL) -> NativeCmsRuntime {'
        if result.count(needle)!=1:raise ValueError('native profile Swift insertion')
        result=result.replace(needle,mail_profile_swift(mail_profile_build_id,reviewed)+needle,1)
    return result

def mail_profile_binding(resources, files):
    """Build-time byte verification only; never a Native/App runtime admission."""
    required={'Outlook-Native-MailProfile.mjs','NativeMailProfileBuild.mjs','NativeMailProfileDocument.mjs','NativeMailApiOwnerFDs.mjs','NativeMailApiBootstrap.mjs','NativeMailApiOwner.mjs','NativeMailApiControl.mjs','MailApiOwnerJournal.mjs','MailStorageAssetRoute.mjs',*('native/'+arch+'/mail-api-owner-fd-seal.node' for arch in ARCHES)}
    if not required.intersection(files):return None
    if not required<=set(files) or not signing_layout(files) or not storage_layout(files) or not protection_layout(files)[0]:raise ValueError('partial native mail profile layout')
    resources=Path(resources)
    def checked(name):
        if name not in files:raise ValueError('missing native profile resource: '+name)
        return read(resources/relative(name),files[name])
    build=checked('NativeMailProfileBuild.mjs').decode('utf8');lines=[line.strip()for line in build.splitlines()if line.strip()and not line.strip().startswith('//')]
    import re
    if len(lines)!=2:raise ValueError('native profile build constants')
    main=re.fullmatch(r"export const nativeMailMainBuildId='([a-f0-9]{64})';",lines[0]);html_hash=re.fullmatch(r"export const nativeMailHtmlSHA256='([a-f0-9]{64})';",lines[1])
    if not main or not html_hash:raise ValueError('native profile build syntax')
    raw=checked('Outlook-Web-Demo.html');html=raw.decode('utf8');prefix='<template id="outlook-main-program"><script>';suffix='</script></template>'
    if digest(raw)!=html_hash.group(1) or html.count(prefix)!=1:raise ValueError('native profile HTML identity')
    start=html.index(prefix)+len(prefix);end=html.find(suffix,start)
    if end<0 or digest(html[start:end].encode())!=main.group(1):raise ValueError('native profile Main identity')
    route=checked('MailStorageAssetRoute.mjs').decode('utf8');prefix='const manifest=';suffix=';\nconst keys='
    if route.count(prefix)!=1:raise ValueError('native profile route manifest')
    start=route.index(prefix)+len(prefix);end=route.find(suffix,start)
    if end<0:raise ValueError('native profile route boundary')
    manifest=json.loads(route[start:end])
    if not isinstance(manifest,dict) or not 37<=len(manifest)<=128:raise ValueError('native profile runtime count')
    required_front={'MailStorageFrontEntry.mjs','MailStorageNativeHost.mjs','MailStoragePagePrelude.mjs','BrowserMailStorageConnection.mjs','MailStorageBrowserBootstrap.mjs'}
    if not required_front<=set(manifest):raise ValueError('native profile frontend closure')
    for name,row in manifest.items():
        if not isinstance(row,dict)or set(row)!={'sha256','bytes'}or not isinstance(name,str)or not name.endswith('.mjs'):raise ValueError('native profile runtime row')
        path='MailStorageRuntime/'+relative(name);data=checked(path)
        if type(row['bytes'])is not int or row['bytes']!=len(data) or row['sha256']!=files[path]:raise ValueError('native profile runtime bytes')
    runtime=json.loads(checked('MailStorageRuntime/manifest.json'))
    if runtime.get('version')!=1 or runtime.get('automaticActivation')is not False or not isinstance(runtime.get('files'),list):raise ValueError('native profile runtime inventory')
    runtime_rows=runtime['files']
    if any(not isinstance(row,dict)or set(row)!={'path','sha256'}for row in runtime_rows)or len(runtime_rows)!=len(manifest)or len({row['path']for row in runtime_rows})!=len(runtime_rows):raise ValueError('native profile runtime inventory rows')
    if {row['path']:row['sha256']for row in runtime_rows}!={name:row['sha256']for name,row in manifest.items()}:raise ValueError('native profile runtime manifest differs')
    return main.group(1)

def mail_profile_swift(build_id, reviewed_build_ids=None):
    reviewed=checked_mail_profile_reviewed_build_ids(reviewed_build_ids,build_id)
    import re
    if not re.fullmatch(r'[a-f0-9]{64}',build_id):raise ValueError('native profile reviewed Main id')
    return '''    // Compiled reviewed Native profile inventory; UI preference grants no authority.
    static func mailProfileLaunch(resources: URL) -> NativeIdentityLaunchSpecification? {
        guard #available(macOS 14.0, *), ["arm64", "x86_64"].contains(architecture()) else { return nil }
        let arch = architecture()
        let candidate = NativeIdentityLaunchSpecification(resources: resources, architecture: arch,
            nodeSHA256: files["runtime/\\(arch)/node"] ?? "", files: files,
            signing: true, storage: true, protection: true, legacyRead: true,
            mailProfileBuildId: "'''+build_id+'"'+(', mailProfileReviewedBuildIds: '+json.dumps(reviewed,separators=(',',':')) if reviewed is not None else '')+''' )
        guard NativeMailProfileHostResources.complete(candidate) else { return nil }
        return candidate
    }
'''


def inspector_sources(root,profile=None):
    definition=roles.inspector_definition(profile if profile is not None else roles.profile(roles.READONLY))
    root=Path(root);freeze=json.loads(read(root/definition['freezePath'],definition['freezeSHA256']));rows={row['path']:row['sha256'] for row in freeze['files']}
    selected=[]
    for name,expected in definition['sources'].items():
        if rows.get(definition['frozenSources'][name])!=expected:raise ValueError('readonly frozen source mismatch')
        read(root/name,expected);selected.append(root/name)
    return selected

def role_binary(path,proof,role,profile=None):
    if set(proof['arches'])!=set(ARCHES):raise ValueError('native role proof architecture pair')
    read(path,proof['sha256'])
    subprocess.run(['/usr/bin/codesign','--verify','--strict',str(path)],check=True,capture_output=True)
    if set(subprocess.check_output(['/usr/bin/lipo','-archs',str(path)],text=True).split())!=set(ARCHES):raise ValueError('helper architecture pair')
    for arch in ARCHES:
        info=subprocess.check_output(['/usr/bin/vtool','-arch',arch,'-show-build',str(path)],text=True)
        import re
        if re.findall(r'\bplatform\s+(\w+)',info)!=['MACOS'] or re.findall(r'\bminos\s+(\S+)',info)!=['12.0']:raise ValueError('native role minimum target')
    signature=subprocess.run(['/usr/bin/codesign','-d','--verbose=4',str(path)],check=True,capture_output=True,text=True).stderr
    if 'Identifier='+roles.role_definition(profile if profile is not None else roles.profile(roles.READONLY),role)[1]+'\n' not in signature:raise ValueError('native role signature identifier mismatch')

def build(root, helper, build_receipt, target, kernel_sidecars=False, inspector=None, mail_profile_reviewed_build_ids=None):
    root, target = Path(root).absolute(), Path(target).absolute()
    manifest = json.loads(read(root/'work/release-assets.json'))
    assets = manifest['assets']
    if manifest['version'] != 1 or not assets or len(set(assets)) != len(assets):
        raise ValueError('invalid asset manifest')
    receipt = json.loads(read(build_receipt))
    profile=roles.receipt(receipt)
    wants=roles.has_inspector(profile)
    if (roles.INSPECTOR in assets)!=wants or bool(inspector)!=wants:raise ValueError('explicit readonly profile/asset/binary mismatch')
    proof = receipt['files']['Outlook-Schluesselbund']
    if receipt['mode'] != 'always-compile' or set(proof['arches']) != set(ARCHES):
        raise ValueError('not an explicit universal fresh build')
    read(root/'work/Outlook-Schluesselbund.swift', receipt['context']['sources']['Outlook-Schluesselbund']['sha256'])
    read(helper, proof['sha256'])
    subprocess.run(['/usr/bin/codesign', '--verify', '--strict', str(helper)], check=True, capture_output=True)
    arches = subprocess.check_output(['/usr/bin/lipo', '-archs', str(helper)], text=True).split()
    if set(arches) != set(ARCHES):
        raise ValueError('helper binary is not universal')
    inputs = {relative(a): (root/'outputs'/a, None) for a in assets}
    protection,legacy_read=protection_groups(assets)
    generated_protection,protection_signatures=new_protection_inputs(root,inputs,legacy_read) if protection else ({},{})
    sidecars = {'Outlook-KernelLease-'+arch+'.node': arch for arch in ARCHES}
    if set(assets) & set(sidecars) and (not kernel_sidecars or not set(sidecars) <= set(assets)):
        raise ValueError('Kernel sidecars require explicit paired fixed-pin preparation')
    if kernel_sidecars:
        joint = root/'work/google-split-joint'
        joint_proof = json.loads(read(joint/'freeze-hashes.json', JOINT_FREEZE))
        for name, arch in sidecars.items():
            if joint_proof.get('candidate/outputs/'+name) != KERNEL[arch]:
                raise ValueError('Kernel joint freeze mismatch')
            inputs[name] = (joint/'candidate/outputs'/name, KERNEL[arch])
    inputs['Outlook-Schluesselbund'] = (Path(helper), proof['sha256'])
    if wants:
        selected=inspector_sources(root,profile)
        context=receipt['context']['sources'].get(roles.INSPECTOR)
        if context!={'freezeSHA256':roles.inspector_definition(profile)['freezeSHA256'],'sources':{str(p.relative_to(root)):digest(read(p)) for p in selected}}:raise ValueError('readonly source receipt mismatch')
        iproof=receipt['files'][roles.INSPECTOR];role_binary(inspector,iproof,roles.INSPECTOR,profile)
        inputs[roles.INSPECTOR]=(Path(inspector),iproof['sha256'])
    frozen = root/'work/smime-pfx-worker'
    freeze = json.loads(read(frozen/'freeze-manifest.json', FREEZE))
    for name, expected in freeze['files'].items():
        read(frozen/relative(name), expected)
    for arch in ARCHES:
        inputs['runtime/'+arch+'/node'] = (root/'work/mac-runtime'/arch/'node', NODE[arch])
        inputs['runtime/'+arch+'/NODE-LICENSE'] = (root/'work/mac-runtime'/arch/'NODE-LICENSE', LICENSE)
        inputs['native/'+arch+'/nia-fd-seal.node'] = (root/'outputs/native'/arch/'nia-fd-seal.node', NIA[arch])
        inputs['SMIMEPrivate/build/'+arch+'/cms-worker.node'] = (frozen/'build'/arch/'cms-worker.node', CMS[arch])
    inputs['SMIMEPrivate/worker-entry.mjs'] = (frozen/'worker-entry.mjs', ENTRY)
    inputs['SMIMEPrivate/NODE-OPENSSL-LICENSE'] = (root/'work/mac-runtime/arm64/NODE-LICENSE', LICENSE)
    if signing_layout(assets):
        verifier = root/'work/smime-cms-worker'
        verifier_proof = json.loads(read(verifier/'freeze-manifest.json', VERIFY_FREEZE))
        for name, expected in verifier_proof['files'].items():
            read(verifier/relative(name), expected)
        # These are exact final-signed output bytes, not raw compiler artifacts.
        staged = root/'work/smime-signing-product/private-resource-stage/Resources'
        inputs['SMIMEVerify/worker-entry.mjs'] = (staged/'SMIMEVerify/worker-entry.mjs', VERIFY_ENTRY)
        inputs['SMIMEVerify/NODE-OPENSSL-LICENSE'] = (staged/'SMIMEVerify/NODE-OPENSSL-LICENSE', LICENSE)
        inputs['SMIMEVerify/LICENSE-MAP.json'] = (staged/'SMIMEVerify/LICENSE-MAP.json', '73e3f6d8090388b4303eccb5e695c4b34ec1b67ae0989cc1e4dac28b1c53922a')
        for arch in ARCHES:
            name = 'SMIMEVerify/build/'+arch+'/cms-worker.node'
            inputs[name] = (staged/name, VERIFY_ADDON[arch])
            name = 'private-native/'+arch+'/private-signing-lanes.node'
            inputs[name] = (root/'outputs'/name, SIGNING_LANES[arch])
            for source in (staged/('SMIMEVerify/build/'+arch+'/cms-worker.node'), root/'outputs'/name):
                subprocess.run(['/usr/bin/codesign','--verify','--strict',str(source)], check=True, capture_output=True)
                if subprocess.check_output(['/usr/bin/lipo','-archs',str(source)], text=True).split() != [arch]:
                    raise ValueError('private signing native resource architecture')
    # Validate every input before creating the output tree.
    data = {name: read(path, expected) for name, (path, expected) in inputs.items()}
    data['SMIMEPrivate/LICENSE-MAP.json'] = (json.dumps({'version': 1, 'runtime': 'Node 22.23.5', 'worker': 'SCM2', 'dependencies': {'Node/OpenSSL': 'NODE-OPENSSL-LICENSE'}, 'localSourceLicense': 'not asserted by this build tool'}, sort_keys=True)+'\n').encode()
    data.update(generated_protection)
    protection_layout(data)
    if mail_profile_reviewed_build_ids is not None:
        import re
        constants=data.get('NativeMailProfileBuild.mjs',b'').decode('utf8')
        matches=re.findall(r"^export const nativeMailMainBuildId='([a-f0-9]{64})';$",constants,re.MULTILINE)
        if len(matches)!=1:raise ValueError('compiled predecessor policy requires exact native profile build source')
        checked_mail_profile_reviewed_build_ids(mail_profile_reviewed_build_ids,matches[0])
    input_hashes={name:digest(content) for name,content in data.items()}
    target.mkdir(mode=0o700)
    resources = target/'Resources'
    resources.mkdir(mode=0o700)
    hashes = {}
    for name, content in sorted(data.items()):
        path = resources/name
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        path.write_bytes(content)
        path.chmod(0o700 if name.endswith('/node') or name in {'Outlook-Schluesselbund',roles.INSPECTOR} else 0o600)
        hashes[name] = digest(content)
        read(path, hashes[name])
    signed_protection={}
    for name,(identifier,arch) in sorted(protection_signatures.items()):
        sign_new_protection_resource(resources/name,identifier,arch)
        hashes[name]=digest(read(resources/name))
        signed_protection[name]={'rawSHA256':input_hashes[name],'finalSHA256':hashes[name],'identifier':identifier,'architecture':arch}
    for name, (path, _) in inputs.items():
        read(path, input_hashes[name])
    if json.loads(read(root/'work/release-assets.json')) != manifest or json.loads(read(build_receipt)) != receipt:
        raise ValueError('build inputs changed during staging')
    if len(hashes) > 512:
        raise ValueError('native pin scope exceeds host limit')
    profile_build_id=mail_profile_binding(resources,hashes)
    reviewed=checked_mail_profile_reviewed_build_ids(mail_profile_reviewed_build_ids,profile_build_id)
    (target/'NativeResourcePins.swift').write_text(swift(hashes,profile_build_id,reviewed))
    audit = {'version': 1, 'files': hashes, 'assetManifestSHA256': digest(read(root/'work/release-assets.json')), 'helperBuildReceiptSHA256': digest(read(build_receipt)), 'swiftSHA256': digest(read(target/'NativeResourcePins.swift'))}
    if profile_build_id is not None:audit['mailProfileBuildId']=profile_build_id
    if reviewed is not None:audit['mailProfileReviewedBuildIds']=reviewed
    if wants:audit['buildProfile']=profile
    if protection:audit['protection']={'legacyRead':legacy_read,'signedNewAddons':signed_protection,'sourceFreezes':{'encryption':PROTECTION_FREEZE,'historicalRead':LEGACY_READ_FREEZE}}
    (target/'build-evidence.json').write_text(json.dumps(audit, sort_keys=True, indent=2)+'\n')
    return audit

def verify(target, archive=None, prefix=''):
    target = Path(target)
    audit = json.loads(read(target/'build-evidence.json'))
    for name, expected in audit['files'].items():
        read(target/'Resources'/relative(name), expected)
    read(target/'NativeResourcePins.swift', audit['swiftSHA256'])
    profile_build_id=mail_profile_binding(target/'Resources',audit['files'])
    reviewed=mail_profile_reviewed_binding(audit,profile_build_id)
    if audit.get('mailProfileBuildId')!=profile_build_id or read(target/'NativeResourcePins.swift')!=swift(audit['files'],profile_build_id,reviewed).encode():raise ValueError('native profile compiled inventory differs')
    if archive:
        with zipfile.ZipFile(archive) as z:
            for name, expected in audit['files'].items():
                member = prefix+'Resources/'+name
                if z.namelist().count(member) != 1 or digest(z.read(member)) != expected:
                    raise ValueError('ZIP bytes mismatch: '+member)
    return len(audit['files'])

if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--root', default='.')
    p.add_argument('--helper')
    p.add_argument('--inspector')
    p.add_argument('--build-receipt')
    p.add_argument('--target', required=True)
    p.add_argument('--verify', action='store_true')
    p.add_argument('--zip')
    p.add_argument('--zip-prefix', default='')
    p.add_argument('--kernel-sidecars', action='store_true', help='Explicit fixed two-sidecar preparation only; no V3 activation')
    p.add_argument('--mail-profile-reviewed-build-id', action='append', default=None, help='Explicit compiled reviewed predecessor; source allowlist applies; never runtime approval')
    a = p.parse_args()
    if a.verify:
        if a.mail_profile_reviewed_build_id is not None:p.error('predecessor option is staging-only; verify reconstructs compiled inventory')
        print(verify(a.target, a.zip, a.zip_prefix))
    else:
        if not a.helper or not a.build_receipt:
            p.error('explicit signed helper and build receipt required')
        print(json.dumps(build(a.root, a.helper, a.build_receipt, a.target, a.kernel_sidecars, a.inspector, a.mail_profile_reviewed_build_id), sort_keys=True))
