import{googleCreateReceiptKey,assertGoogleCreateReceiptIdle}from'./GoogleCreateReceiptLedger.mjs';
import{calDavCreateReceiptKey,assertCalDavCreateIdle}from'./CalDavCreateReceipt.mjs';
import{categoryRenameKey,categoryRenameCompleteKey,assertCategoryRenameIdle}from'./MailCategoryRename.mjs';
import{sourceLeaseKey,validateSourceLease}from'./SourceLeaseJournal.mjs';
import{workspaceRestoreKey,assertWorkspaceRestoreIdle}from'./WorkspaceRestore.mjs';
import{canonicalJSON}from'./UnifiedSnapshot.mjs';
import{validateRegistry,assertMailFolders}from'./FolderRegistry.mjs';
const fail=(code,message)=>Object.assign(Error(message),{code}),encoder=new TextEncoder();
const scalarFields=['subject','sender','from','email','to','cc','bcc','folder','createdAt','deletedFrom','accountId','draftAccount','draftAccountSource','draftSenderChoicePending','remoteAccount','remoteAccountSource','remoteSource','remoteFolderKey','remoteSize','sentAccount','sentAccountSource','scheduledAccount','scheduledRejected','sendAt','undoSend','sendUnconfirmed','remoteAccountId','remoteUid','remoteFolder','conversationId','threadId','messageId','importance','sensitivity','mailReport','unread','pinned','flag','flagDone','flagDue','flagMyDay','snoozedUntil','recoverableAt','localTest','sentAt','scheduledAt'];
// This DTO deliberately contains no message body, HTML, blob refs or authority grant.
function project(row,config,budget){
 if(!row||typeof row.id!=='string'||!row.id||row.id.length>600||row.value?.id!==row.id||!Number.isSafeInteger(row.revision)||row.revision<1)throw fail('corrupt','Invalid summary record');
 const value=row.value;assertMailFolders(value,config);const out={};
 for(const key of scalarFields)if(Object.hasOwn(value,key)){const v=value[key];if(v!==null&&!['string','boolean','number'].includes(typeof v)||typeof v==='number'&&!Number.isFinite(v))throw fail('corrupt','Invalid summary scalar');if(typeof v==='string'&&v.length>budget)throw fail('summary-limit','Summary scalar exceeds page budget');out[key]=v;}
 if(value.categories!==undefined){if(!Array.isArray(value.categories)||value.categories.length>1000||value.categories.some(v=>typeof v!=='string'||v.length>budget))throw fail('corrupt','Invalid summary categories');out.categories=[...value.categories];}
 const files=value.attachments??[];if(!Array.isArray(files)||files.length>100)throw fail('corrupt','Invalid summary attachments');
 out.attachments=files.map(a=>{if(!a||typeof a.name!=='string'||a.name.length>budget)throw fail('corrupt','Invalid summary attachment');const size=a.size??a.repositoryBlob?.size??0;if(!Number.isSafeInteger(size)||size<0)throw fail('corrupt','Invalid summary attachment size');const file={name:a.name,size};
  // Read only a bounded media-type prefix; never retain inline base64 or blob id.
  const prefix=typeof a.repositoryBlob?.prefix==='string'?a.repositoryBlob.prefix:typeof a.data==='string'?a.data.slice(0,256):'';file.contentType=/^data:([\w.+-]+\/[\w.+-]+)(?=[;,])/.exec(prefix)?.[1]||'application/octet-stream';
  if(a.cid!==undefined){if(typeof a.cid!=='string'||a.cid.length>budget)throw fail('corrupt','Invalid summary CID');file.cid=a.cid;}if(typeof a.inline==='boolean')file.inline=a.inline;return file;});
 out.hasAttachments=files.length>0;return {recordId:row.id,revision:row.revision,metadata:out};
}
export function createMailSummaryRead({transaction,keyRange=globalThis.IDBKeyRange,hydrateRecord}){
 const tokens=new WeakMap();let generation=0,messageReadBusy=false;
 const check=signal=>{if(signal?.aborted)throw fail('aborted','Summary read aborted');};
 function snapshot(ctx,signal,done){
  check(signal);ctx.get('meta',calDavCreateReceiptKey,davReceipt=>{check(signal);assertCalDavCreateIdle(davReceipt);ctx.get('meta',googleCreateReceiptKey,receipt=>{check(signal);assertGoogleCreateReceiptIdle(receipt);ctx.get('meta',categoryRenameKey,pending=>{check(signal);assertCategoryRenameIdle(pending);ctx.get('meta',workspaceRestoreKey,intent=>{check(signal);assertWorkspaceRestoreIdle(intent);
   const data={googleCreateReceipt:receipt??null,calDavCreateReceipt:davReceipt??null};let pending=7;const ready=()=>{check(signal);if(--pending)return;
    if(data.authority?.state!=='active'||data.authority.version!==1||!/^[a-f0-9]{64}$/.test(data.authority.sourceHash)||!data.registry||!Number.isSafeInteger(data.registry.revision)||data.registry.revision<1||!Number.isSafeInteger(data.head?.revision)||data.head.revision<1||!Number.isSafeInteger(data.journal?.epoch)||data.journal.epoch<1)throw fail('authority','Complete summary authority unavailable');
    validateRegistry(data.registry.config);validateSourceLease(data.source);if(data.source.mode!=='idb'||data.source.exclusive)throw fail('source-conflict','Stable IDB source required for summary');
    ctx.get('unifiedStages',data.authority.stageId,stage=>{check(signal);if(!stage||stage.state!=='active'||stage.sourceHash!==data.authority.sourceHash)throw fail('authority','Summary stage unavailable');data.stage={id:stage.id,state:stage.state,sourceHash:stage.sourceHash};done(data);});
   };
   for(const[name,store,id]of [['head','meta','head'],['journal','meta','journalEpoch'],['registry','folderRegistry','active'],['authority','unifiedAuthority','active'],['source','meta',sourceLeaseKey],['restoreComplete','meta','workspace-restore-complete-v1'],['categoryComplete','meta',categoryRenameCompleteKey]])ctx.get(store,id,row=>{data[name]=row??null;ready();});
  });});});});
 }
 const stores=['meta','folderRegistry','unifiedAuthority','unifiedStages'];
 const read=signal=>transaction(stores,'readonly',ctx=>snapshot(ctx,signal,data=>ctx.set(data)));
 const canonical=data=>canonicalJSON(data);
 async function readSummaryFence({signal}={}){check(signal);const ownGeneration=generation,data=await read(signal),text=canonical(data);check(signal);if(ownGeneration!==generation||canonical(await read(signal))!==text)throw fail('conflict','Summary fence changed');check(signal);if(ownGeneration!==generation)throw fail('conflict','Summary connection closed');const token=Object.freeze({kind:'mail-summary-fence-v1',head:data.head.revision,journalEpoch:data.journal.epoch,registryRevision:data.registry.revision,activationId:data.authority.stageId});tokens.set(token,{generation,text});return token;}
 async function readSummaryPage({expectedFence,afterId=null,limit=64,maxBytes=262144,signal}={}){
  check(signal);const owned=expectedFence&&tokens.get(expectedFence);if(!owned||owned.generation!==generation)throw fail('conflict','An original current summary fence is required');
  if(!Number.isSafeInteger(limit)||limit<1||limit>64||!Number.isSafeInteger(maxBytes)||maxBytes<4096||maxBytes>262144||afterId!==null&&(typeof afterId!=='string'||!afterId||afterId.length>600))throw fail('validation','Invalid summary page bounds');
  if(!keyRange||typeof keyRange.lowerBound!=='function')throw fail('unsupported','Primary-key range support required');
  const current=()=>{check(signal);if(owned.generation!==generation)throw fail('conflict','Summary connection closed');};
  const compare=data=>{current();if(canonical(data)!==owned.text)throw fail('conflict','Summary source or data changed');};
  compare(await read(signal));
  const result=await transaction([...stores,'records'],'readonly',ctx=>snapshot(ctx,signal,data=>{
   compare(data);const config=validateRegistry(data.registry.config),page={kind:'mail-summary-page-v2',expectedFence,rows:[],nextAfterId:null,bytes:0};
   // Budget includes exact JSON of kind/rows/cursor, but not the separate fence object.
   const bytes=()=>encoder.encode(JSON.stringify({kind:page.kind,rows:page.rows,nextAfterId:page.nextAfterId})).length;
   page.bytes=bytes();const request=ctx.tx.objectStore('records').openCursor(afterId===null?undefined:keyRange.lowerBound(afterId,true),'next');let last=afterId,pending=null;
   request.onsuccess=()=>{try{current();const cursor=request.result;
    if(cursor&&(typeof cursor.key!=='string'||cursor.key!==cursor.value?.id||last!==null&&cursor.key<=last))throw fail('corrupt','Invalid summary primary-key ordering');
    // One cursor lookahead determines the actual escaped continuation or null.
    if(pending){const candidate={kind:page.kind,rows:[...page.rows,pending],nextAfterId:cursor?pending.recordId:null},size=encoder.encode(JSON.stringify(candidate)).length;
     if(size>maxBytes){if(!page.rows.length)throw fail('summary-limit','One summary exceeds page budget');page.nextAfterId=page.rows.at(-1).recordId;page.bytes=bytes();if(page.bytes>maxBytes)throw fail('summary-limit','Summary page exceeds budget');ctx.set(page);return;}
     page.rows.push(pending);page.nextAfterId=candidate.nextAfterId;page.bytes=size;pending=null;
     if(!cursor||page.rows.length===limit){ctx.set(page);return;}
    }
    if(!cursor){page.nextAfterId=null;page.bytes=bytes();ctx.set(page);return;}
    pending=project(cursor.value,config,maxBytes);last=cursor.key;cursor.continue();
   }catch(error){ctx.fail(error)}};
  }));
  compare(await read(signal));current();result.expectedFence=expectedFence;return result;
 }
 async function readSummaryMessage({expectedFence,recordId,expectedRevision,maxBytes=67108864,signal}={}){
  check(signal);const owned=expectedFence&&tokens.get(expectedFence);
  if(!owned||owned.generation!==generation)throw fail('conflict','An original current summary fence is required');
  if(typeof recordId!=='string'||!recordId||recordId.length>600||!Number.isSafeInteger(expectedRevision)||expectedRevision<1||!Number.isSafeInteger(maxBytes)||maxBytes<4096||maxBytes>67108864)throw fail('validation','Invalid selected message bounds');
  if(typeof hydrateRecord!=='function')throw fail('unsupported','Selected message hydration unavailable');
  if(messageReadBusy)throw fail('summary-busy','A selected message read is already pending');
  const current=()=>{check(signal);if(owned.generation!==generation)throw fail('conflict','Summary connection closed');};
  const compare=data=>{current();if(canonical(data)!==owned.text)throw fail('conflict','Summary source or data changed');};
  const envelope=message=>({kind:'mail-hydrated-record-v1',recordId,revision:expectedRevision,message});
  messageReadBusy=true;
  try{
   compare(await read(signal));
   const selected=await transaction([...stores,'records','blobs'],'readonly',ctx=>snapshot(ctx,signal,data=>{
    compare(data);ctx.get('records',recordId,row=>{
     current();if(!row||row.id!==recordId||row.value?.id!==recordId||row.revision!==expectedRevision)throw fail('conflict','Selected message changed');
     assertMailFolders(row.value,validateRegistry(data.registry.config));
     const files=row.value.attachments??[];if(!Array.isArray(files)||files.length>100)throw fail('corrupt','Invalid selected attachments');
     const blobs=Object.create(null),requested=new Set();let estimated=encoder.encode(JSON.stringify(envelope(row.value))).length;
     // Overestimate output expansion before requesting any blob. Count repeated
     // attachment payloads repeatedly even when their storage blob is shared.
     for(const attachment of files){
      current();const ref=attachment.repositoryBlob;if(!ref)continue;
      if(typeof ref.id!=='string'||!/^[a-f0-9]{64}$/.test(ref.id)||!Number.isSafeInteger(ref.size)||ref.size<0||typeof ref.prefix!=='string')throw fail('corrupt','Invalid selected blob reference');
      estimated+=4*Math.ceil(ref.size/3)+encoder.encode(JSON.stringify(ref.prefix)).length+16;
      if(estimated>maxBytes)throw fail('summary-limit','Selected message exceeds output budget');
     }
     if(estimated>maxBytes)throw fail('summary-limit','Selected message exceeds output budget');
     ctx.set({row,blobs});
     for(const attachment of files){const ref=attachment.repositoryBlob;if(!ref||requested.has(ref.id))continue;current();requested.add(ref.id);ctx.get('blobs',ref.id,blob=>{current();blobs[ref.id]=blob;});}
    });
   }));
   current();const message=await hydrateRecord(selected,current);current();
   const result=envelope(message);
   if(encoder.encode(JSON.stringify(result)).length>maxBytes)throw fail('summary-limit','Selected message exceeds output budget');
   compare(await read(signal));current();return result;
  }finally{messageReadBusy=false;}
 }
 return{readSummaryFence,readSummaryPage,readSummaryMessage,invalidateSummaryReads(){generation++;}};
}
