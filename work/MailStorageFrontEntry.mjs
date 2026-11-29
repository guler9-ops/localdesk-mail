import{createMailStoragePagePrelude}from'./MailStoragePagePrelude.mjs';
const template=document.getElementById('outlook-main-program'),source=template?.content?.querySelector('script')?.textContent;
if(typeof source!=='string'||!source)throw Error('Original Outlook source unavailable');
const nativeOwned=!!globalThis.webkit?.messageHandlers?.outlookMailStorageSource,previous=document.documentElement.inert;
document.documentElement.inert=true;
try{
 let nativeConnection=null;
 if(nativeOwned){const bytes=new TextEncoder().encode(source),hash=await crypto.subtle.digest('SHA-256',bytes),buildId=Array.from(new Uint8Array(hash),n=>n.toString(16).padStart(2,'0')).join('');const provider=await import('./MailStorageNativeHost.mjs');nativeConnection=await provider.connectNativeMailStorageHost({origin:location.origin,buildId});if(!nativeConnection)throw Error('Actual Native owner unavailable')}
 const prelude=createMailStoragePagePrelude({nativeConnection,storage:globalThis.localStorage,fetch:(...args)=>globalThis.fetch(...args),indexedDB:globalThis.indexedDB,locks:globalThis.navigator?.locks,crypto:globalThis.crypto,channelFactory:name=>new BroadcastChannel(name)});
 Object.defineProperty(globalThis,'outlookMailStoragePrelude',{value:prelude,writable:false,configurable:false});
 await prelude.prepareBuild?.();
 const app=document.createElement('script');app.textContent=source;document.body.append(app);
 if(typeof globalThis.outlookMailStorageEarlyReady?.then!=='function')throw Error('Original early bootstrap callback missing');await globalThis.outlookMailStorageEarlyReady;
 globalThis.addEventListener?.('pagehide',()=>{void prelude.close().catch(()=>{})},{once:true});
 if(!prelude.isClosing?.())document.documentElement.inert=previous;
}catch(error){document.documentElement.inert=true;const message=document.createElement('p');message.setAttribute('role','alert');message.textContent='Outlook konnte den Mail-Speicher nicht starten. Bitte schließe die App und öffne sie erneut. Bei erneutem Fehler muss die Datenübernahme geprüft werden. / Outlook could not start mail storage. Close and reopen the app; if this recurs, review data recovery.';document.body.append(message);throw error}
