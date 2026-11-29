// Additive immutable original-byte archive. Not a mail metadata authority or host seal.
export function createMailOriginalStore({indexedDB=globalThis.indexedDB,crypto=globalThis.crypto,databaseName='outlook-mail-originals',maxBytes=256_000_000,maxObjects=10000}={}){
 let opening;
 const fail=(code,message)=>Object.assign(new Error(message),{code});
 if(typeof databaseName!=='string'||!/^[a-zA-Z0-9._-]{1,80}$/.test(databaseName)||!Number.isSafeInteger(maxBytes)||maxBytes<1||maxBytes>256_000_000||!Number.isSafeInteger(maxObjects)||maxObjects<1||maxObjects>10000)throw fail('validation','Ungültige Grenzen des Originalspeichers.');
 const digest=async bytes=>[...new Uint8Array(await crypto.subtle.digest('SHA-256',bytes))].map(n=>n.toString(16).padStart(2,'0')).join('');
 const ref=value=>value&&value.version===1&&typeof value.digest==='string'&&/^[a-f0-9]{64}$/.test(value.digest)&&Number.isSafeInteger(value.size)&&value.size>0&&value.size<=20_000_000;
 const copy=value=>{if(!(value instanceof Uint8Array)&&Object.prototype.toString.call(value)!=='[object Uint8Array]')throw fail('validation','Originalbytes fehlen.');if(!value.byteLength||value.byteLength>20_000_000)throw fail('limit','Ein Original darf höchstens 20 MB groß sein.');return new Uint8Array(value)};
 function database(){return opening??=new Promise((resolve,reject)=>{
  if(!indexedDB?.open){opening=undefined;reject(fail('unavailable','Der Speicher für E-Mail-Originale ist nicht verfügbar.'));return}
  const request=indexedDB.open(databaseName,1);let blocked=false;
  request.onupgradeneeded=()=>{for(const name of ['objects','meta'])if(!request.result.objectStoreNames.contains(name))request.result.createObjectStore(name,{keyPath:'id'});};
  request.onblocked=()=>{blocked=true;opening=undefined;reject(fail('blocked','Schließen Sie andere Fenster, damit der Originalspeicher geöffnet werden kann.'));};
  request.onerror=()=>{opening=undefined;reject(fail('storage','Der Originalspeicher konnte nicht geöffnet werden.'));};
  request.onsuccess=()=>{if(blocked){request.result.close();return}const db=request.result;db.onversionchange=()=>{db.close();opening=undefined};resolve(db)};
 });}
 async function transaction(mode,body){const db=await database();return new Promise((resolve,reject)=>{
  let tx;try{tx=db.transaction(['objects','meta'],mode,{durability:'strict'})}catch(error){if(error.name!=='TypeError'){reject(error);return}tx=db.transaction(['objects','meta'],mode)}
  let result,failed;const abort=error=>{failed=error;try{tx.abort()}catch{}};
  tx.onabort=()=>reject(failed||fail(tx.error?.name==='QuotaExceededError'?'quota':'storage','Die E-Mail-Originale konnten nicht sicher gespeichert werden.'));
  tx.onerror=()=>{};tx.oncomplete=()=>resolve(result);
  const get=(store,id,next)=>{const r=tx.objectStore(store).get(id);r.onsuccess=()=>{try{next(r.result)}catch(error){abort(error)}}};
  try{body({tx,get,set:value=>result=value,abort})}catch(error){abort(error)}
 });}
 const usage=value=>{if(!value)return {id:'usage',size:0,count:0};if(value.id!=='usage'||!Number.isSafeInteger(value.size)||value.size<0||value.size>maxBytes||!Number.isSafeInteger(value.count)||value.count<0||value.count>maxObjects)throw fail('corrupt','Der Originalspeicher ist beschädigt.');return value};
 return Object.freeze({
  async put(value){const bytes=copy(value),id=await digest(bytes);await transaction('readwrite',({tx,get,set})=>get('meta','usage',record=>{const state=usage(record);get('objects',id,existing=>{
   if(existing){const previous=new Uint8Array(existing.bytes||0);if(!record||existing.id!==id||existing.size!==bytes.length||Object.prototype.toString.call(existing.bytes)!=='[object ArrayBuffer]'||existing.bytes.byteLength!==bytes.length||!bytes.every((n,i)=>previous[i]===n))throw fail('corrupt','Ein gespeichertes Original ist beschädigt.');set(true);return}
   if(state.size+bytes.length>maxBytes||state.count+1>maxObjects)throw fail('quota','Der Speicher für Originale ist voll. Exportieren und sichern Sie Ihre Daten.');
   tx.objectStore('objects').put({id,size:bytes.length,bytes:bytes.buffer});tx.objectStore('meta').put({id:'usage',size:state.size+bytes.length,count:state.count+1});set(true);
  })}));return Object.freeze({version:1,digest:id,size:bytes.length});},
  async get(value){if(!ref(value))throw fail('validation','Der Verweis auf das Original ist ungültig.');const record=await transaction('readonly',({get,set})=>get('objects',value.digest,set));if(!record)throw fail('missing','Das gespeicherte E-Mail-Original fehlt. Es wird nicht durch eine neu erzeugte Nachricht ersetzt.');if(record.id!==value.digest||record.size!==value.size||Object.prototype.toString.call(record.bytes)!=='[object ArrayBuffer]'||record.bytes.byteLength!==value.size)throw fail('corrupt','Das gespeicherte Original ist beschädigt.');const bytes=new Uint8Array(record.bytes.slice(0));if(await digest(bytes)!==value.digest)throw fail('corrupt','Die Prüfsumme des gespeicherten Originals stimmt nicht.');return bytes;},
  async stats(){return transaction('readonly',({get,set})=>get('meta','usage',value=>{const state=usage(value);set({bytes:state.size,objects:state.count,maxBytes,maxObjects})}));}
 });
}
