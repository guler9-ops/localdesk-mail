"""Build-time fixed role profiles; never runtime pin/issuer authority."""
LEGACY='launcher-keychain-v1'
READONLY='launcher-keychain-storage-inspector-v1'
ADOPTION='launcher-keychain-storage-inspector-adoption-v1'
INSPECTOR='Outlook-Storage-Inspector'
ROLES={'Outlook-Lokal':(None,'de.outlook-lokal.launcher'),
       'Outlook-Schluesselbund':('OutlookSchluesselbund','Outlook-Schluesselbund'),
       INSPECTOR:('OutlookStorageInspector','de.outlook-lokal.storage-inspector')}
FIRST_FREEZE='b2a59bb686df24e0f755b1455730eb85468face34eb37a2bf242abb331b7a4e1'
FIRST_PATH='work/mail-storage-firstcontainer/FREEZE.json'
READONLY_SOURCES={
 'work/mail-storage-firstcontainer/native/ReadOnlyInspectionCore.swift':'39a8c42acafb3f590466c62824c14051507a97b9194e705183cd80ab4ac12fb2',
 'work/mail-storage-firstcontainer/native/StorageInspectorMain.swift':'3eb7b8a02f86852b4aa566892cd5e05dcb8770105d89314fc39a60c4f86f7958',
 'work/mail-storage-firstcontainer/native/FirstContainerInspection.swift':'572e8222ff7099743b855fe293d239f97fb5ac26ebaa602d1bfeef340b1a90ae'}
ADOPTION_FREEZE='70f0dcf8fe8e38a1b0c6d14823540554f1c546e61a528a37c89c774d7d435508'
ADOPTION_PATH='work/storage-native-legacy-adoption/FREEZE.json'
ADOPTION_CORE=frozenset(('work/native-launcher-integration/core/NativeStorageLegacyBackend.swift','work/native-launcher-integration/core/NativeStorageLegacySchema.swift'))
ADOPTION_SOURCES={
 'work/native-storage-inspector-adoption/ReadOnlyInspectionCore.swift':'39a8c42acafb3f590466c62824c14051507a97b9194e705183cd80ab4ac12fb2',
 'work/native-storage-inspector-adoption/StorageInspectorMain.swift':'3eb7b8a02f86852b4aa566892cd5e05dcb8770105d89314fc39a60c4f86f7958',
 'work/native-storage-inspector-adoption/FirstContainerInspection.swift':'f6501f266af12630451cb5c35557d9d7dc1a5c6ae10cb83a2c4cc72ab2fc7609'}
def has_inspector(selected):return selected['id'] in (READONLY,ADOPTION)
def role_definition(selected,role):
 if role not in selected['roles']:raise ValueError('role outside selected profile')
 if selected['id']==ADOPTION and role==INSPECTOR:return ('OutlookStorageInspectorAdoption','de.outlook-lokal.storage-inspector-adoption-v1')
 return ROLES[role]
def inspector_definition(selected):
 if selected['id']==READONLY:return {'freezePath':FIRST_PATH,'freezeSHA256':FIRST_FREEZE,'sources':READONLY_SOURCES,'frozenSources':{name:name[len('work/mail-storage-firstcontainer/'):]for name in READONLY_SOURCES}}
 if selected['id']==ADOPTION:return {'freezePath':ADOPTION_PATH,'freezeSHA256':ADOPTION_FREEZE,'sources':ADOPTION_SOURCES,'frozenSources':{name:'inspector/candidate/'+name.rsplit('/',1)[1]for name in ADOPTION_SOURCES}}
 raise ValueError('profile has no fixed readonly helper')
def profile(name):
 if name not in (LEGACY,READONLY,ADOPTION):raise ValueError('unknown native role profile')
 selected=['Outlook-Lokal','Outlook-Schluesselbund']+([INSPECTOR] if name in (READONLY,ADOPTION) else [])
 return {'id':name,'roles':selected,'compilerInvocations':2*len(selected),'helperInvocations':2*(len(selected)-1)}
def registry(value):
 if not isinstance(value,dict) or type(value.get('version')) is not int:raise ValueError('registry version')
 if value['version']==1:
  if set(value)!={'version','main','core','support'}:raise ValueError('legacy registry schema')
  return profile(LEGACY)
 if value['version']==3:
  if set(value)!={'version','main','core','support','buildProfile','readonly'} or value['buildProfile']!=ADOPTION or value['readonly']!={'role':INSPECTOR,'sources':list(ADOPTION_SOURCES),'freezeSHA256':ADOPTION_FREEZE}:raise ValueError('fixed adoption readonly source registry mismatch')
  return profile(ADOPTION)
 if value['version']!=2 or set(value)!={'version','main','core','support','buildProfile','readonly'} or value['buildProfile']!=READONLY:raise ValueError('explicit readonly registry profile required')
 if value['readonly']!={'role':INSPECTOR,'sources':list(READONLY_SOURCES),'freezeSHA256':FIRST_FREEZE}:raise ValueError('fixed readonly source registry mismatch')
 return profile(READONLY)
def receipt(value):
 selected=profile(value.get('buildProfile',LEGACY));partial=value.get('phase')
 expected=selected['helperInvocations'] if partial else selected['compilerInvocations']
 phase='helper-complete-launcher-not-built' if selected['id']==LEGACY else 'helpers-complete-launcher-not-built'
 if value.get('mode')!='always-compile' or value.get('compilerInvocations')!=expected or (partial and partial!=phase):raise ValueError('native role receipt phase/count')
 roles=selected['roles'][1:] if partial else selected['roles']
 names={role+suffix for role in roles for suffix in ('','-arm64','-x86_64')}
 if set(value.get('files',{}))!=names:raise ValueError('partial/mixed native role artifacts')
 if has_inspector(selected) and value.get('roleProfile')!=selected:raise ValueError('explicit readonly role metadata required')
 return selected
