import {canonicalJSON} from './UnifiedSnapshot.mjs';
const fail=(code,message)=>Object.assign(new Error(message),{code});
const enc=new TextEncoder(),copy=value=>JSON.parse(JSON.stringify(value));
const sha=async(crypto,value)=>Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256',enc.encode(value))),b=>b.toString(16).padStart(2,'0')).join('');
export const chunkImportDefaults=Object.freeze({maxRecords:10000,maxBytes:32000000,maxPageRecords:500,maxPageBytes:2000000});
const emptyDigest='0'.repeat(64);
function policy(value={}){const p={...chunkImportDefaults,...value};if(Object.keys(p).some(k=>!Object.hasOwn(chunkImportDefaults,k))||Object.values(p).some(v=>!Number.isSafeInteger(v)||v<1)||p.maxRecords>1000000||p.maxBytes>2000000000||p.maxPageRecords>500||p.maxPageBytes>2000000)throw fail('validation','Invalid chunk import limits');return Object.freeze(p)}
export function normalizeChunkManifest(value){
 const v=copy(value),keys=['version','sourceId','expectedCount','expectedBytes','expectedPages','expectedDigest'];
 if(!v||Object.keys(v).length!==keys.length||Object.keys(v).some(k=>!keys.includes(k))||v.version!==2||typeof v.sourceId!=='string'||!v.sourceId||v.sourceId.length>200||!Number.isSafeInteger(v.expectedCount)||v.expectedCount<0||!Number.isSafeInteger(v.expectedBytes)||v.expectedBytes<0||!Number.isSafeInteger(v.expectedPages)||v.expectedPages<0||v.expectedPages>1000000||!/^[a-f0-9]{64}$/.test(v.expectedDigest)||((v.expectedCount===0)!==(v.expectedPages===0))||(!v.expectedCount&&(v.expectedBytes!==0||v.expectedDigest!==emptyDigest)))throw fail('validation','Invalid version 2 import manifest');
 return v;
}
// Pure bounded page planner. The caller retains source data; repository requests one page at a time.
export async function planLegacyImport({sourceId,records,crypto=globalThis.crypto,limits}={}){
 const p=policy(limits),pages=[];let page=[],pageBytes=2,total=0,digest=emptyDigest,count=0;
 const flush=async()=>{if(!page.length)return;const body=canonicalJSON(page),pageDigest=await sha(crypto,body);digest=await sha(crypto,digest+':'+pageDigest);pages.push(page);page=[];pageBytes=2};
 for await(const original of records){const value=copy(original),bytes=enc.encode(canonicalJSON(value)).length;if(bytes+2>p.maxPageBytes)throw fail('limit','One message exceeds the import page byte limit');if(page.length&&(page.length>=p.maxPageRecords||pageBytes+bytes+1>p.maxPageBytes))await flush();pageBytes+=bytes+(page.length?1:0);page.push(value);total+=bytes;count++;if(count>p.maxRecords||total>p.maxBytes)throw fail('quota','Configured import quota exceeded')}
 await flush();return {manifest:normalizeChunkManifest({version:2,sourceId,expectedCount:count,expectedBytes:total,expectedPages:pages.length,expectedDigest:digest}),pages};
}
// Two-pass source contract: describe bounded pages without retaining the entire mailbox.
// The same immutable page source must be available to importLegacyPages; changed bytes fail the final manifest check.
export async function describeLegacyImport({sourceId,readPage,crypto=globalThis.crypto,limits,signal}={}){
 const p=policy(limits);if(typeof readPage!=='function')throw fail('validation','Paged legacy reader required');let count=0,bytes=0,pages=0,digest=emptyDigest;
 for(;;){signal?.throwIfAborted();const page=copy(await readPage(pages));signal?.throwIfAborted();if(page===null)break;if(!Array.isArray(page)||!page.length||page.length>p.maxPageRecords)throw fail('validation','Invalid legacy source page');const serialized=canonicalJSON(page);if(enc.encode(serialized).length>p.maxPageBytes)throw fail('limit','Legacy source page exceeds byte limit');count+=page.length;for(const value of page)bytes+=enc.encode(canonicalJSON(value)).length;if(count>p.maxRecords||bytes>p.maxBytes)throw fail('quota','Configured import quota exceeded');digest=await sha(crypto,digest+':'+await sha(crypto,serialized));pages++;if(pages>1000000)throw fail('limit','Too many import pages')}
 return normalizeChunkManifest({version:2,sourceId,expectedCount:count,expectedBytes:bytes,expectedPages:pages,expectedDigest:digest});
}
export function createChunkImporter({transaction,prepare,crypto,limits}){
 const p=policy(limits),key=(id,n)=>JSON.stringify([id,n]);
 const publicProgress=row=>({version:2,id:row.id,sourceId:row.manifest.sourceId,state:row.state,nextPage:row.nextPage,importedCount:row.count,importedBytes:row.bytes,expectedCount:row.manifest.expectedCount,expectedBytes:row.manifest.expectedBytes,expectedPages:row.manifest.expectedPages,percent:row.manifest.expectedCount?Math.floor(row.count*100/row.manifest.expectedCount):100,...(row.head===undefined?{}:{head:row.head})});
 const admitted=row=>{if(!row)throw fail('missing','Import not found');if(row.manifest.expectedCount>p.maxRecords||row.manifest.expectedBytes>p.maxBytes)throw fail('quota','Configured import quota exceeded');return row};
 async function beginChunkImport(input){const manifest=normalizeChunkManifest(input);if(manifest.expectedCount>p.maxRecords||manifest.expectedBytes>p.maxBytes)throw fail('quota','Configured import quota exceeded');const id=await sha(crypto,canonicalJSON(manifest));return transaction(['chunkImports','meta'],'readwrite',ctx=>ctx.get('chunkImports',id,old=>{if(old){ctx.set(publicProgress(admitted(old)));return}ctx.get('meta','head',head=>{if((head?.revision||0)!==0)throw fail('conflict','Import requires an empty unchanged repository');const row={id,manifest,state:'receiving',baseHead:0,nextPage:0,count:0,bytes:0,digest:emptyDigest};ctx.tx.objectStore('chunkImports').put(row);ctx.set(publicProgress(row))})}))}
 async function chunkImportProgress(id){return transaction(['chunkImports'],'readonly',ctx=>ctx.get('chunkImports',id,row=>ctx.set(publicProgress(admitted(row))))) }
 async function setState(id,state){return transaction(['chunkImports'],'readwrite',ctx=>ctx.get('chunkImports',id,row=>{admitted(row);if(row.state==='active')throw fail('conflict','Activated import cannot be paused');const next={...row,state};ctx.tx.objectStore('chunkImports').put(next);ctx.set(publicProgress(next))}))}
 async function appendChunkImport({id,page,records}){
  const values=copy(records);if(!Number.isSafeInteger(page)||page<0||!Array.isArray(values)||!values.length||values.length>p.maxPageRecords)throw fail('validation','Invalid import page');const serialized=canonicalJSON(values);if(enc.encode(serialized).length>p.maxPageBytes)throw fail('limit','Import page exceeds byte limit');
  if(new Set(values.map(m=>m?.id)).size!==values.length)throw fail('validation','Duplicate message IDs in page');
  const prepared=[];let bytes=0;for(const value of values){if(!value||typeof value!=='object'||Array.isArray(value))throw fail('validation','Invalid message');if((value.attachments||[]).some(a=>a.repositoryBlob))throw fail('validation','Legacy attachments require inline bytes');prepared.push(await prepare(value));bytes+=enc.encode(canonicalJSON(value)).length}const digest=await sha(crypto,serialized);
  // Compute the next digest before entering IDB, then compare the exact current prefix inside the transaction.
  const observed=await transaction(['chunkImports'],'readonly',ctx=>ctx.get('chunkImports',id,row=>ctx.set(admitted(row))));const nextDigest=await sha(crypto,observed.digest+':'+digest);
  return transaction(['chunkImports','chunkImportPages','chunkImportRows','meta'],'readwrite',ctx=>ctx.get('chunkImports',id,row=>{
   admitted(row);ctx.get('chunkImportPages',key(id,page),previous=>{if(previous){if(previous.digest!==digest)throw fail('conflict','Page retry differs from stored bytes');ctx.set({...publicProgress(row),replayed:true});return}
    if(row.state!=='receiving'||row.nextPage!==page||row.digest!==observed.digest||page>=row.manifest.expectedPages)throw fail('conflict','Import page is paused, changed or out of order');
    if(row.count+values.length>row.manifest.expectedCount||row.bytes+bytes>row.manifest.expectedBytes)throw fail('quota','Import exceeds declared totals');
    let remaining=prepared.length;for(const item of prepared)ctx.get('chunkImportRows',key(id,item.value.id),old=>{if(old)throw fail('conflict','Message ID appeared on an earlier import page');if(--remaining)return;
     for(const part of prepared)ctx.tx.objectStore('chunkImportRows').put({id:key(id,part.value.id),importId:id,page,...part});
     const next={...row,nextPage:page+1,count:row.count+values.length,bytes:row.bytes+bytes,digest:nextDigest};ctx.tx.objectStore('chunkImportPages').put({id:key(id,page),importId:id,page,digest,count:values.length,bytes});ctx.tx.objectStore('chunkImports').put(next);ctx.set(publicProgress(next));
    });
   });
  }));
 }
 async function activateChunkImport(id){return transaction(['chunkImports','chunkImportRows','records','blobs','migrations','meta','folderRegistry'],'readwrite',ctx=>ctx.get('chunkImports',id,row=>{
  admitted(row);if(row.state==='active'){ctx.set({...publicProgress(row),replayed:true});return}if(row.state!=='receiving'||row.count!==row.manifest.expectedCount||row.bytes!==row.manifest.expectedBytes||row.nextPage!==row.manifest.expectedPages||row.digest!==row.manifest.expectedDigest)throw fail('conflict','Import is incomplete or does not match its manifest');
  ctx.get('folderRegistry','active',registry=>{if(registry)throw fail('conflict','Chunk legacy import requires a pristine unconfigured target');});
  ctx.get('meta','head',head=>{if((head?.revision||0)!==row.baseHead||row.baseHead!==0)throw fail('conflict','Repository changed before import activation');
   const request=ctx.tx.objectStore('records').openCursor();request.onsuccess=()=>{try{if(request.result)throw fail('conflict','Repository contains mail');const scan=ctx.tx.objectStore('chunkImportRows').openCursor();let count=0;
    scan.onsuccess=()=>{try{const cursor=scan.result;if(cursor){const part=cursor.value;if(part.importId===id){for(const blob of part.blobs)ctx.tx.objectStore('blobs').put(blob);ctx.putRecord({id:part.value.id,revision:1,value:part.value});count++}cursor.continue();return}
     if(count!==row.count)throw fail('corrupt','Prepared import rows are incomplete');const next={...row,state:'active',head:1};ctx.tx.objectStore('meta').put({id:'head',revision:1});ctx.tx.objectStore('chunkImports').put(next);ctx.tx.objectStore('migrations').put({id,state:'active',version:2,count,activatedHead:1});ctx.set(publicProgress(next));
    }catch(e){ctx.fail(e)}};
   }catch(e){ctx.fail(e)}};
  });
 }))}
 return {beginChunkImport,appendChunkImport,chunkImportProgress,pauseChunkImport:id=>setState(id,'paused'),resumeChunkImport:id=>setState(id,'receiving'),activateChunkImport};
}
