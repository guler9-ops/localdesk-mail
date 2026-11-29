// Admitted native-parent entry. Only the FD-only prelude is statically imported:
// all production modules load after the real private descriptors are CLOEXEC.
import {sealNativeIdentityFDs} from './NativeIdentityFDs.mjs';

let attachment,storage,api;
try{
 if(process.argv.length!==2||process.platform!=='darwin'||process.version!=='v22.23.5'||process.versions.openssl!=='3.5.9')throw Error('Native runtime unavailable');
 sealNativeIdentityFDs();
 const {prepareNativeIdentityBootstrap}=await import('./NativeIdentityBootstrap.mjs');
 attachment=prepareNativeIdentityBootstrap();
 const {prepareNativeStorageBootstrap}=await import('./NativeStorageBootstrap.mjs');
 storage=prepareNativeStorageBootstrap();
 api=await import('./Outlook-API.mjs');
 if(typeof api.startLocalServer!=='function'||typeof api.stopLocalServer!=='function')throw Error('Native lifecycle unavailable');
 attachment.assertBound();
 api.startLocalServer();
 attachment.finished.then(()=>api.stopLocalServer());
}catch{
 api?.stopLocalServer?.();
 storage?.retire();storage?.drain().catch(()=>{process.exitCode=1});
 attachment?.close();
 process.stderr.write('Die native Kontenanbindung konnte nicht gestartet werden. Starte Outlook Lokal erneut.\n');
 process.exitCode=1;
 // A failed production import may already own the reminder stdin interface.
 // Do not leave that failed startup alive merely because its parent is alive.
 const force=setTimeout(()=>process.exit(1),1000);force.unref();
}
