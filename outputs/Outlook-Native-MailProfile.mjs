// Fixed admitted native entry. Both descriptor-only sealers run before any
// journal/bootstrap/API import. An environment flag or browser cannot arm this.
import {sealNativeProtectionLaneFDs} from './NativeProtectionFDs.mjs';
import {sealNativeMailApiOwnerFDs} from './NativeMailApiOwnerFDs.mjs';
sealNativeProtectionLaneFDs();
sealNativeMailApiOwnerFDs();
let attachment;
try{
 if(process.argv.length!==2||process.platform!=='darwin'||process.version!=='v22.23.5'||process.versions.openssl!=='3.5.9')throw Error('Native mail runtime unavailable');
 const [{readFile},{createHash},{homedir},{join},{nativeMailMainBuildId,nativeMailHtmlSHA256},{prepareNativeMailApiBootstrap}]=await Promise.all([
  import('node:fs/promises'),import('node:crypto'),import('node:os'),import('node:path'),import('./NativeMailProfileBuild.mjs'),import('./NativeMailApiBootstrap.mjs')
 ]);
 const port=Number(process.env.OUTLOOK_API_PORT||8765);
 if(!Number.isInteger(port)||port<1024||port>65535)throw Error('Native mail port unavailable');
 const bytes=await readFile(new URL('./Outlook-Web-Demo.html',import.meta.url));
 if(bytes.length>64*1024*1024||createHash('sha256').update(bytes).digest('hex')!==nativeMailHtmlSHA256)throw Error('Native mail application unavailable');
 const text=bytes.toString('utf8'),prefix='<template id="outlook-main-program"><script>',suffix='</script></template>';
 const start=text.indexOf(prefix),end=text.indexOf(suffix,start+prefix.length);
 if(start<0||end<0||text.indexOf(prefix,start+prefix.length)!==-1||!Buffer.from(text,'utf8').equals(bytes))throw Error('Native mail program unavailable');
 const source=text.slice(start+prefix.length,end);
 if(createHash('sha256').update(source,'utf8').digest('hex')!==nativeMailMainBuildId)throw Error('Native mail build unavailable');
 const {installNativeMailProfileDocument}=await import('./NativeMailProfileDocument.mjs');
 installNativeMailProfileDocument({bytes,htmlSHA256:nativeMailHtmlSHA256,buildId:nativeMailMainBuildId});
 attachment=await prepareNativeMailApiBootstrap({directory:join(homedir(),'Library','Application Support','Outlook Lokal','Mail API Owner',String(port)),origin:'http://127.0.0.1:'+port,buildId:nativeMailMainBuildId});
 // Preserve genuine protection/signing/NIA/storage/server lifecycle ownership.
 // The existing API consumer drains/retires the newly admitted mail owner too.
 await import('./Outlook-Native-Protection.mjs');
}catch{
 await attachment?.retire().catch(()=>{});
 await attachment?.drain().catch(()=>{});
 process.stderr.write('Der native Mail-Speicher konnte nicht gestartet werden. Öffne Outlook Lokal erneut.\n');
 process.exitCode=1;
 const force=setTimeout(()=>process.exit(1),1000);force.unref();
}
