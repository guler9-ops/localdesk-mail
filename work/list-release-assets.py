"""Shared, fail-closed runtime inventory for both macOS build entry points."""
import json
from pathlib import Path
import re
import argparse,importlib.util

parser=argparse.ArgumentParser();parser.add_argument('--build',type=Path);args=parser.parse_args()

root = Path(__file__).resolve().parent.parent
manifest = json.loads((root / 'work' / 'release-assets.json').read_text())
if set(manifest) != {'version', 'assets'} or manifest['version'] != 1:
    raise SystemExit('Invalid runtime asset manifest')
assets = manifest['assets']
if not isinstance(assets, list) or not assets or len(assets) != len(set(assets)):
    raise SystemExit('Empty or duplicate runtime assets')
private_lanes = frozenset({'private-native/arm64/private-signing-lanes.node',
                           'private-native/x86_64/private-signing-lanes.node'})
inspector='Outlook-Storage-Inspector'
fresh_inspector=None
if inspector in assets:
    if args.build is None:raise SystemExit('Explicit fresh three-role build required for readonly inventory')
    spec=importlib.util.spec_from_file_location('readonly_resource_admission',root/'work/native-resource-admission/package.py');p=importlib.util.module_from_spec(spec);spec.loader.exec_module(p)
    selected=p.roles.registry(json.loads(p.read(root/'work/native-product-build-registry.json')))
    receipt=json.loads(p.read(args.build/'build-result.json'))
    if not p.roles.has_inspector(selected) or p.roles.receipt(receipt)!=selected or receipt.get('phase'):raise SystemExit('Readonly inventory profile mismatch')
    sources=p.inspector_sources(root,selected)
    expected={'freezeSHA256':p.roles.inspector_definition(selected)['freezeSHA256'],'sources':{str(path.relative_to(root)):p.digest(p.read(path)) for path in sources}}
    if receipt['context']['sources'].get(inspector)!=expected:raise SystemExit('Readonly inventory sources mismatch')
    fresh_inspector=args.build/inspector;p.role_binary(fresh_inspector,receipt['files'][inspector],inspector,selected)
if (set(assets) & private_lanes) and not private_lanes <= set(assets):
    raise SystemExit('Incomplete private signing runtime assets')
# Only a complete fixed source-verified crypto group may add nested names.
crypto_names=frozenset()
if any(name in {'NativeProtectionFDs.mjs','NativeProtectionClient.mjs','NativeProtectionBootstrap.mjs','Outlook-Native-Protection.mjs','SmimeProtectedMime.mjs','SmimeProtectionService.mjs','SmimeProtectionRoutes.mjs','LegacyCbcMime.mjs'} or name.startswith(('protection-native/','SMIMERecipientPolicy/','SMIMELegacyRead/')) for name in assets if isinstance(name,str)):
    cs=importlib.util.spec_from_file_location('fixed_protection_release_assets',root/'work/native-protection-release/assets.py')
    crypto=importlib.util.module_from_spec(cs);cs.loader.exec_module(crypto)
    crypto_names=crypto.validate_sources(root,assets)
def _mail_storage_runtime_assets(root, assets):
    """Build inventory validation only; no runtime/profile permission is granted."""
    import hashlib
    modules = ('BrowserMailStorageConnection.mjs', 'MailStorageBrowserBootstrap.mjs', 'MailStorageFrontEntry.mjs', 'MailStorageNativeHost.mjs', 'MailStoragePagePrelude.mjs', 'NativeBuildTransitionStartup.mjs', 'NativeBuildTransitionTransport.mjs', 'mail-idb-repository/AccountWorkflowRunner.mjs', 'mail-idb-repository/AvailabilityApiWorkflow.mjs', 'mail-idb-repository/BrowserSourceCensus.mjs', 'mail-idb-repository/CalDavCreateReceipt.mjs', 'mail-idb-repository/CalDavEditReceipt.mjs', 'mail-idb-repository/CalDavEventCreateWorkflow.mjs', 'mail-idb-repository/CalDavSingleEditProtocol.mjs', 'mail-idb-repository/CalDavSingleEditWorkflow.mjs', 'mail-idb-repository/CalendarAvailabilityWorkflow.mjs', 'mail-idb-repository/CalendarMailFiling.mjs', 'mail-idb-repository/CalendarTargetsReadWorkflow.mjs', 'mail-idb-repository/ChunkImport.mjs', 'mail-idb-repository/ChunkImportProgress.mjs', 'mail-idb-repository/CoordinatedDriverBinding.mjs', 'mail-idb-repository/FastmailReconciliation.mjs', 'mail-idb-repository/FastmailSharedFollowup.mjs', 'mail-idb-repository/FolderRegistry.mjs', 'mail-idb-repository/GoogleCalendarReadWorkflow.mjs', 'mail-idb-repository/GoogleCreateReceiptLedger.mjs', 'mail-idb-repository/GoogleEditReceiptLedger.mjs', 'mail-idb-repository/GoogleEventCreateWorkflow.mjs', 'mail-idb-repository/GoogleSingleEditWorkflow.mjs', 'mail-idb-repository/JmapReconciliationCore.mjs', 'mail-idb-repository/LegacyComposerQuiescence.mjs', 'mail-idb-repository/LegacyMailStorageRuntime.mjs', 'mail-idb-repository/LegacyQuiescer.mjs', 'mail-idb-repository/LegacySnapshotReader.mjs', 'mail-idb-repository/LegacyWriterBarrier.mjs', 'mail-idb-repository/MailActiveApiWorkflow.mjs', 'mail-idb-repository/MailApiMetadataState.mjs', 'mail-idb-repository/MailApiWorkflowRunner.mjs', 'mail-idb-repository/MailCategoryRename.mjs', 'mail-idb-repository/MailFlagRuntime.mjs', 'mail-idb-repository/MailProviderRuntimeBinding.mjs', 'mail-idb-repository/MailProviderWriteRuntime.mjs', 'mail-idb-repository/MailReceiveBatch.mjs', 'mail-idb-repository/MailReceiveWriteRuntime.mjs', 'mail-idb-repository/MailRepository.mjs', 'mail-idb-repository/MailRulesRuntime.mjs', 'mail-idb-repository/MailScheduleRuntime.mjs', 'mail-idb-repository/MailSendState.mjs', 'mail-idb-repository/MailStatusSyncRunner.mjs', 'mail-idb-repository/MailStorageCoordinator.mjs', 'mail-idb-repository/MailSummaryRead.mjs', 'mail-idb-repository/NativeBuildTransitionFacade.mjs', 'mail-idb-repository/OAuthPendingSession.mjs', 'mail-idb-repository/OriginSourceLease.mjs', 'mail-idb-repository/SenderSweepState.mjs', 'mail-idb-repository/SourceBuildTransition.mjs', 'mail-idb-repository/SourceLeaseJournal.mjs', 'mail-idb-repository/SourceParticipant.mjs', 'mail-idb-repository/UnifiedChunkImport.mjs', 'mail-idb-repository/UnifiedPagedSnapshot.mjs', 'mail-idb-repository/UnifiedSnapshot.mjs', 'mail-idb-repository/UnifiedStartupCoordinator.mjs', 'mail-idb-repository/WorkspaceRestore.mjs', 'mail-normal-async-drafts/NormalDraftDriver.mjs')
    addons = {'native/arm64/mail-api-owner-fd-seal.node': '17b007e9630783d4425ab44bc5593ee8aa0aadcd3dbc81454b658a696f2df44c', 'native/x86_64/mail-api-owner-fd-seal.node': '26f81a22be16706f360cbf0e9371081facf5fe81cd2ace811bc28748c7f4454a'}
    allowed = frozenset({'MailStorageRuntime/'+name for name in modules} | {'MailStorageRuntime/manifest.json'} | set(addons))
    if not set(assets).intersection(allowed):return frozenset()
    if not allowed <= set(assets) or 'MailStorageAssetRoute.mjs' not in assets:raise ValueError('Incomplete fixed mail storage runtime assets')
    spec=importlib.util.spec_from_file_location('fixed_mail_storage_resource_reader',Path(root)/'work/native-resource-admission/package.py')
    package=importlib.util.module_from_spec(spec);spec.loader.exec_module(package)
    def checked(name):return package.read(Path(root)/'outputs'/name)
    def unique(pairs):
        result={}
        for key,value in pairs:
            if key in result:raise ValueError('Duplicate mail runtime JSON key')
            result[key]=value
        return result
    def parsed(raw):return json.loads(raw,object_pairs_hook=unique)
    route=checked('MailStorageAssetRoute.mjs').decode('utf8');prefix='const manifest=';suffix=';\nconst keys='
    if route.count(prefix)!=1:raise ValueError('Mail runtime route inventory unavailable')
    start=route.index(prefix)+len(prefix);end=route.find(suffix,start)
    if end<0:raise ValueError('Mail runtime route boundary unavailable')
    route_rows=parsed(route[start:end])
    if not isinstance(route_rows,dict) or set(route_rows)!=set(modules):raise ValueError('Mail runtime route inventory differs')
    runtime=parsed(checked('MailStorageRuntime/manifest.json'))
    if not isinstance(runtime,dict) or type(runtime.get('version'))is not int or runtime['version']!=1 or runtime.get('automaticActivation')is not False or not isinstance(runtime.get('files'),list):raise ValueError('Mail runtime manifest schema')
    if 'nativeRequired' in runtime and runtime['nativeRequired']is not True or 'frontendEntry' in runtime and runtime['frontendEntry']!='MailStorageFrontEntry.mjs':raise ValueError('Mail runtime frontend declaration differs')
    rows=runtime['files']
    if len(rows)!=len(modules) or any(not isinstance(row,dict) or set(row)!={'path','sha256'} or not isinstance(row['path'],str) for row in rows) or len({row['path']for row in rows})!=len(rows) or {row['path']for row in rows}!=set(modules):raise ValueError('Mail runtime manifest inventory differs')
    expected={row['path']:row['sha256']for row in rows}
    for name in modules:
        row=route_rows[name];data=checked('MailStorageRuntime/'+name);digest=hashlib.sha256(data).hexdigest()
        if not isinstance(row,dict) or set(row)!={'sha256','bytes'} or type(row['bytes'])is not int or row['bytes']!=len(data) or row['sha256']!=digest or expected[name]!=digest:raise ValueError('Mail runtime source bytes differ: '+name)
    for name,digest in addons.items():
        if hashlib.sha256(checked(name)).hexdigest()!=digest:raise ValueError('Mail runtime descriptor addon differs: '+name)
    return allowed

mail_storage_names = _mail_storage_runtime_assets(root, assets)

for name in assets:
    if not isinstance(name, str):
        raise SystemExit('Unsafe runtime asset name')
    if name not in private_lanes and name not in crypto_names and name not in mail_storage_names and (not re.fullmatch(r'[A-Za-z0-9._-]+', name)
            or name in {'.', '..'}
            or not (name.endswith(('.mjs', '.py', '.html')) or name in {'Outlook-Schluesselbund',inspector, 'Outlook-KernelLease-arm64.node', 'Outlook-KernelLease-x86_64.node'})):
        raise SystemExit('Unsafe runtime asset name')
    source = fresh_inspector if name==inspector else root / 'outputs' / name
    if not source.is_file() or source.is_symlink() or any(parent.is_symlink() for parent in source.parents):
        raise SystemExit('Missing or symbolic runtime asset: ' + name)
print('\n'.join(assets))
