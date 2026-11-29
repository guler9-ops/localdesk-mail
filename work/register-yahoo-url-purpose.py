"""Offline plist update only; does not register or launch an application."""
import plistlib,sys
from pathlib import Path

def update(value):
    scheme='de.outlook-lokal.yahoo'
    name='de.outlook-lokal.launcher.yahoo-oauth'
    items=value.get('CFBundleURLTypes',[])
    if not isinstance(items,list) or any(not isinstance(item,dict) for item in items):
        raise ValueError('invalid URL types')
    found=[item for item in items if scheme in item.get('CFBundleURLSchemes',[])]
    if found:
        if len(found)!=1 or found[0].get('CFBundleURLName')!=name or found[0].get('CFBundleURLSchemes')!=[scheme]:
            raise ValueError('conflicting Yahoo URL purpose')
    else:
        value['CFBundleURLTypes']=[*items,{'CFBundleTypeRole':'Viewer','CFBundleURLName':name,'CFBundleURLSchemes':[scheme]}]
    # macOS14+ ATS IP policy: allow only the existing fixed local HTTP bridge.
    # No arbitrary-load or remote-host exception is introduced.
    ats=value.get('NSAppTransportSecurity',{})
    if not isinstance(ats,dict):raise ValueError('invalid ATS configuration')
    domains=ats.get('NSExceptionDomains',{})
    if not isinstance(domains,dict):raise ValueError('invalid ATS domains')
    local=domains.get('127.0.0.1',{})
    if not isinstance(local,dict) or local.get('NSExceptionAllowsInsecureHTTPLoads',True) is not True:
        raise ValueError('conflicting loopback ATS policy')
    value['NSAppTransportSecurity']={**ats,'NSExceptionDomains':{**domains,'127.0.0.1':{**local,'NSExceptionAllowsInsecureHTTPLoads':True,'NSIncludesSubdomains':False}}}
    return value

if __name__=='__main__':
    path=Path(sys.argv[1]);original=path.read_bytes();value=update(plistlib.loads(original));result=plistlib.dumps(value)
    if result!=original:path.write_bytes(result)
