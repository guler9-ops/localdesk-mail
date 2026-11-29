import{createCalDavEditReceiptStore}from'./CalDavEditReceipt.mjs';
import{createCalDavCreateReceiptStore}from'./CalDavCreateReceipt.mjs';
import{createGoogleEditReceiptStore}from'./GoogleEditReceiptLedger.mjs';
import{createMailCategoryRename,categoryRenameKey,assertCategoryRenameIdle}from'./MailCategoryRename.mjs';
import{createMailSummaryRead}from'./MailSummaryRead.mjs';
import{createGoogleCreateReceiptStore}from'./GoogleCreateReceiptLedger.mjs';
import{createWorkspaceRestore,workspaceRestoreKey,assertWorkspaceRestoreIdle}from'./WorkspaceRestore.mjs';
import{createCalendarMailFiling}from'./CalendarMailFiling.mjs';
import{createMailApiMetadataState}from'./MailApiMetadataState.mjs';
import{createMailReceiveBatch}from'./MailReceiveBatch.mjs';
import{createFastmailSharedFollowup}from'./FastmailSharedFollowup.mjs';
import {createMailSendState} from './MailSendState.mjs';
import {createUnifiedChunkImporter} from './UnifiedChunkImport.mjs';
import {fingerprintUnifiedPagedSnapshot} from './UnifiedPagedSnapshot.mjs';
import {createFastmailReconciler} from './FastmailReconciliation.mjs';
import {createChunkImporter} from './ChunkImport.mjs';
import {validateSenderSweepState} from './SenderSweepState.mjs';
import {createSourceLeaseJournal,sourceLeaseKey,validateSourceLease,assertSourceFence,assertSourceWriter} from './SourceLeaseJournal.mjs';
import {builtinFolders,validateRegistry,assertMailFolders,changeRegistry} from './FolderRegistry.mjs';
import {decodeUnifiedSnapshot,canonicalJSON} from './UnifiedSnapshot.mjs';
// Isolated adapter: no localStorage access, automatic migration, sending or deletion.
export function createMailRepository({indexedDB=globalThis.indexedDB, crypto=globalThis.crypto, databaseName='outlook-mail-repository-prototype',sourceLeaseAuthority,chunkImportLimits,unifiedChunkLimits}={}) {
  let opened;
  const observers=new Set();
  const error=(code,message)=>Object.assign(new Error(message),{code});
  const clone=value=>JSON.parse(JSON.stringify(value));
  const hash=async bytes=>Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256',bytes)),n=>n.toString(16).padStart(2,'0')).join('');
  const encode=new TextEncoder();
  async function prepare(message){
    const value=clone(message), blobs=[];
    if(!value || typeof value.id!=='string'||!value.id||value.id.length>600)throw error('validation','Invalid message id');
    for(const key of ['password','smtpPassword','refresh_token','access_token','googleKey','googleGrant'])if(key in value)throw error('validation','Credentials are not mail data');
    if(value.attachments && !Array.isArray(value.attachments))throw error('validation','Invalid attachments');
    if((value.attachments||[]).length>100)throw error('limit','Too many attachments');
    for(const attachment of value.attachments||[]){
      if(typeof attachment.data==='string'){
        const match=/^(data:[^,\r\n]*;base64,)([A-Za-z0-9+/]*={0,2})$/.exec(attachment.data);
        if(!match||match[2].length>28000000)throw error('validation','Invalid attachment encoding');
        let decoded;try{decoded=atob(match[2]);}catch{throw error('validation','Invalid base64');}
        if(btoa(decoded)!==match[2])throw error('validation','Noncanonical base64');
        const bytes=Uint8Array.from(decoded,c=>c.charCodeAt(0));
        if(bytes.length>20*1024*1024)throw error('limit','Attachment exceeds 20 MiB');
        const id=await hash(bytes);blobs.push({id,bytes});
        delete attachment.data;attachment.repositoryBlob={id,size:bytes.length,prefix:match[1]};
      }else if(attachment.repositoryBlob){
        const ref=attachment.repositoryBlob;
        if(!/^[a-f0-9]{64}$/.test(ref.id)||!Number.isSafeInteger(ref.size)||ref.size<0||ref.size>20*1024*1024||!/^data:[^,\r\n]*;base64,$/.test(ref.prefix))throw error('validation','Invalid blob reference');
      }
    }
    const text=JSON.stringify(value);if(encode.encode(text).length>32000000)throw error('limit','Message exceeds limit');
    return {value,blobs,digest:await hash(encode.encode(text))};
  }
  function db(){return opened||=new Promise((resolve,reject)=>{
    const request=indexedDB.open(databaseName,11);let blocked=false;
    request.onupgradeneeded=()=>{for(const name of ['records','blobs','attempts','migrations','meta','recovery','draftTrash','draftTrashOps','metadataOps','transferOps','folderRegistry','folderStages','folderOps','unifiedStages','unifiedAuthority','chunkImports','chunkImportPages','chunkImportRows','senderSweeps','fastmailReconciliations','fastmailFollowups','unifiedChunkImports','unifiedChunkPages','unifiedChunkRows'])if(!request.result.objectStoreNames.contains(name))request.result.createObjectStore(name,{keyPath:'id'});};
    request.onblocked=()=>{blocked=true;opened=undefined;reject(error('blocked','Close another mail repository window'));};
    request.onerror=()=>{opened=undefined;reject(request.error);};
    request.onsuccess=()=>{if(blocked){request.result.close();return;}const connection=request.result;connection.onversionchange=()=>{connection.close();opened=undefined;};resolve(connection);};
  });}
  async function transaction(names,mode,body,{allowRolledBack=false,requireActivationBinding=false,expectedActivationId,sourceLeaseInternal=false,sourceLeaseFence,workspaceRestoreInternal=false,categoryRenameInternal=false,suppressNotification=false}={}){
    if(mode==='readwrite')names=[...new Set([...names,'meta'])];
    if(mode==='readwrite'&&!allowRolledBack)names=[...new Set([...names,'unifiedAuthority'])];
    const connection=await db();return new Promise((resolve,reject)=>{
      let tx;try{tx=connection.transaction(names,mode,{durability:'strict'});}catch(e){if(e.name!=='TypeError')return reject(e);tx=connection.transaction(names,mode);}
      let result,failure;
      const fail=e=>{failure=e;try{tx.abort();}catch{}};
      const get=(store,id,callback)=>{const r=tx.objectStore(store).get(id);r.onsuccess=()=>{try{callback(r.result);}catch(e){fail(e);}};};
      tx.oncomplete=()=>{resolve(result);if(mode==='readwrite'&&!suppressNotification)for(const observer of observers)try{observer();}catch{}};tx.onabort=()=>reject(failure||error(tx.error?.name==='QuotaExceededError'?'quota':'storage',tx.error?.message||'Transaction aborted'));
      const context={tx,get,putRecord:row=>tx.objectStore('records').put(row),deleteRecord:id=>tx.objectStore('records').delete(id),set:value=>{result=value;},fail};
      const execute=()=>{
        if(mode!=='readwrite'||sourceLeaseInternal){body(context);return;}
        get('meta',sourceLeaseKey,row=>{
          if(row){
            validateSourceLease(row);context.sourceLease=row;
            if(sourceLeaseFence){
              if(sourceLeaseAuthority?.assertExclusiveLive?.(sourceLeaseFence)!==true)throw error('source-lease-required','A live native exclusive owner is required');
              assertSourceFence(row,sourceLeaseFence);
            }else{
              const fence=sourceLeaseAuthority?.writerFence?.();
              if(row.mode!=='idb'||!fence)throw error('source-lease-required','A fresh authoritative writer admission is required');
              assertSourceWriter(row,fence);
            }
          }else if(sourceLeaseFence)throw error('source-conflict','Source lease marker is missing');
          const proceed=()=>{if(workspaceRestoreInternal)body(context);else get('meta',workspaceRestoreKey,intent=>{assertWorkspaceRestoreIdle(intent);body(context)})};if(categoryRenameInternal)proceed();else get('meta',categoryRenameKey,intent=>{assertCategoryRenameIdle(intent);proceed()});
        });
      };
      try{
        if(mode==='readwrite'&&!allowRolledBack)get('unifiedAuthority','active',authority=>{if(authority?.state==='rolledback')throw error('authority','Writes are blocked after rollback until explicit unified reactivation');if(authority?.state==='active'&&requireActivationBinding&&authority.stageId!==expectedActivationId)throw error('conflict','Migration activation changed before write');execute();});
        else execute();
      }catch(e){fail(e);}
    });
  }
  const summaryRead=createMailSummaryRead({transaction,hydrateRecord:hydrateSummaryRecord});
  const googleCreateReceipts=createGoogleCreateReceiptStore({transaction,assertWriterRow:row=>{if(row?.mode!=='idb'||typeof sourceLeaseAuthority?.writerFence!=='function')throw error('source-lease-required','An epoch-bound IDB source repository is required');const fence=sourceLeaseAuthority.writerFence();assertSourceWriter(row,fence);return fence},sourceLeaseKey,workspaceRestoreKey,assertWorkspaceRestoreIdle});
  const googleEditReceipts=createGoogleEditReceiptStore({transaction,assertWriterRow:row=>{if(row?.mode!=='idb'||typeof sourceLeaseAuthority?.writerFence!=='function')throw error('source-lease-required','An epoch-bound IDB source repository is required');const fence=sourceLeaseAuthority.writerFence();assertSourceWriter(row,fence);return fence},sourceLeaseKey,workspaceRestoreKey,assertWorkspaceRestoreIdle});
  const receiveBatch=createMailReceiveBatch({transaction,prepare,writePrepared,checkRevision,assertMailFolders,bump});
  const sourceLease=createSourceLeaseJournal({transaction,assertAdmin:(operation,input)=>{if(sourceLeaseAuthority?.assertAdministrative?.(operation,input)!==true)throw error('source-lease-required','Administrative native source ownership required');}});
  function checkRevision(row,revision){if(!Number.isSafeInteger(revision)||revision<0||(row?.revision||0)!==revision)throw error('conflict','Message changed');}
  function writePrepared(ctx,prepared,callback){
    const refs=(prepared.value.attachments||[]).map(a=>a.repositoryBlob).filter(Boolean), fresh=new Map(prepared.blobs.map(b=>[b.id,b]));
    let remaining=refs.length;
    if(!remaining)return callback();
    for(const ref of refs){const blob=fresh.get(ref.id);if(blob){ctx.tx.objectStore('blobs').put(blob);if(!--remaining)callback();}else ctx.get('blobs',ref.id,existing=>{if(!existing||existing.bytes.length!==ref.size)throw error('corrupt','Attachment missing');if(!--remaining)callback();});}
  }
  function bump(ctx,callback){ctx.get('meta','head',head=>{const revision=(head?.revision||0)+1;ctx.tx.objectStore('meta').put({id:'head',revision});callback(revision);});}
  function bumpJournal(ctx,callback){ctx.get('meta','journalEpoch',row=>{const epoch=(row?.epoch||0)+1;ctx.tx.objectStore('meta').put({id:'journalEpoch',epoch});callback(epoch);});}
  async function get(id,{hydrate=true}={}){
    const snapshot=await transaction(['records','blobs'],'readonly',ctx=>ctx.get('records',id,row=>{
      if(!row){ctx.set(null);return;}const blobs={};ctx.set({row,blobs});for(const a of row.value.attachments||[])if(a.repositoryBlob)ctx.get('blobs',a.repositoryBlob.id,b=>{blobs[a.repositoryBlob.id]=b;});
    }));
    if(!snapshot)return null;const message=clone(snapshot.row.value);
    if(hydrate)for(const a of message.attachments||[])if(a.repositoryBlob){const ref=a.repositoryBlob,b=snapshot.blobs[ref.id];if(!b||b.bytes.length!==ref.size||await hash(b.bytes)!==ref.id)throw error('corrupt','Attachment missing or damaged');let binary='';for(const byte of b.bytes)binary+=String.fromCharCode(byte);a.data=ref.prefix+btoa(binary);delete a.repositoryBlob;}
    return {revision:snapshot.row.revision,message};
  }
  async function hydrateSummaryRecord(snapshot,assertCurrent){
    assertCurrent();const message=clone(snapshot.row.value),decoded=new Map();
    for(const attachment of message.attachments||[]){
      assertCurrent();if(!attachment.repositoryBlob)continue;
      const ref=attachment.repositoryBlob,blob=snapshot.blobs[ref.id];
      if(!blob||blob.bytes.length!==ref.size)throw error('corrupt','Attachment missing or damaged');
      if(!decoded.has(ref.id)){
        if(await hash(blob.bytes)!==ref.id)throw error('corrupt','Attachment missing or damaged');
        assertCurrent();let binary='';for(const byte of blob.bytes)binary+=String.fromCharCode(byte);
        decoded.set(ref.id,btoa(binary));
      }
      attachment.data=ref.prefix+decoded.get(ref.id);delete attachment.repositoryBlob;
    }
    assertCurrent();return message;
  }
  function retireIn(ctx,{id,throughGeneration},done){
    if(typeof id!=='string'||!id||!Number.isSafeInteger(throughGeneration)||throughGeneration<0)throw error('validation','Invalid recovery generation');
    ctx.get('recovery',id,old=>{
      const retired=Math.max(old?.retired||0,throughGeneration);
      ctx.tx.objectStore('recovery').put({id,generation:old?.generation||0,retired,...(old?.generation>retired?{message:old.message}:{})});bumpJournal(ctx,done);
    });
  }
  async function commit({message,expectedRevision,recovery,expectedActivationId,assertCurrent}){const check=()=>{if(assertCurrent!==undefined&&(typeof assertCurrent!=='function'||assertCurrent()!==true))throw error('conflict','API draft context changed');};check();const prepared=await prepare(message);check();return transaction(['records','blobs','attempts','meta','recovery','folderRegistry'],'readwrite',ctx=>ctx.get('records',prepared.value.id,row=>{
    check();checkRevision(row,expectedRevision);const proceed=()=>ctx.get('folderRegistry','active',registry=>{check();if(registry)assertMailFolders(prepared.value,registry.config);writePrepared(ctx,prepared,()=>{const write=()=>{check();const revision=expectedRevision+1;ctx.putRecord({id:prepared.value.id,revision,value:prepared.value});bump(ctx,head=>ctx.set({revision,head}));};if(recovery)retireIn(ctx,recovery,write);else write();});});
    if(row?.attemptId)ctx.get('attempts',row.attemptId,a=>{if(a?.state==='unconfirmed')throw error('unconfirmed','Resolve delivery before editing');proceed();});else proceed();
  }),{requireActivationBinding:true,expectedActivationId});}
  async function claim({message,expectedRevision,attemptId,expectedActivationId}){
    if(typeof attemptId!=='string'||!attemptId||attemptId.length>200)throw error('validation','Invalid attempt id');
    const prepared=await prepare(message);return transaction(['records','blobs','attempts','meta'],'readwrite',ctx=>ctx.get('attempts',attemptId,old=>{
      if(old){if(old.messageId!==prepared.value.id||old.digest!==prepared.digest)throw error('conflict','Attempt belongs to another message');ctx.set({...old,sendAllowed:false});return;}
      ctx.get('records',prepared.value.id,row=>{checkRevision(row,expectedRevision);const proceed=()=>writePrepared(ctx,prepared,()=>{
        const revision=expectedRevision+1,value={...prepared.value,folder:'Postausgang',sendAt:null,scheduledError:'Versandstatus ungeklärt – nicht automatisch erneut senden.'};
        const attempt={id:attemptId,messageId:prepared.value.id,digest:prepared.digest,state:'unconfirmed',revision};
        ctx.putRecord({id:prepared.value.id,revision,value,attemptId});ctx.tx.objectStore('attempts').put(attempt);bump(ctx,head=>ctx.set({...attempt,head,sendAllowed:true}));
      });if(row?.attemptId)ctx.get('attempts',row.attemptId,a=>{if(a?.state==='unconfirmed')throw error('unconfirmed','Another delivery is unresolved');proceed();});else proceed();});
    }),{requireActivationBinding:true,expectedActivationId});
  }
  async function resolve({attemptId,expectedRevision,state,reason='',expectedActivationId}){
    if(!['accepted','rejected'].includes(state))throw error('validation','Invalid resolution');
    return transaction(['records','attempts','meta'],'readwrite',ctx=>ctx.get('attempts',attemptId,attempt=>{
      if(!attempt)throw error('missing','Attempt not found');
      if(attempt.state!=='unconfirmed'){if(attempt.state!==state)throw error('conflict','Delivery already resolved');ctx.set({...attempt,replayed:true});return;}
      ctx.get('records',attempt.messageId,row=>{checkRevision(row,expectedRevision);if(row.attemptId!==attemptId)throw error('conflict','Claim replaced');const value=clone(row.value);value.folder=state==='accepted'?'Gesendete Elemente':'Postausgang';value.sendAt=null;
        if(state==='accepted'){for(const key of ['scheduledError','scheduledAccount','draftAccount','draftAccountSource','undoSend'])delete value[key];}else{value.scheduledRejected=true;value.scheduledError=String(reason).slice(0,2000);}
        const revision=row.revision+1;ctx.putRecord({...row,revision,value});const receipt={...attempt,state,revision};ctx.tx.objectStore('attempts').put(receipt);bump(ctx,head=>ctx.set({...receipt,head}));
      });
    }),{requireActivationBinding:true,expectedActivationId});
  }
  async function stageMigration(raw){
    if(typeof raw!=='string'||encode.encode(raw).length>32000000)throw error('limit','Invalid legacy snapshot size');
    let messages;try{messages=JSON.parse(raw);}catch{throw error('validation','Invalid legacy JSON');}
    if(!Array.isArray(messages)||messages.length>10000||new Set(messages.map(m=>m?.id)).size!==messages.length)throw error('validation','Invalid or duplicate legacy records');
    // A legacy snapshot must carry its bytes; references only make sense inside this DB.
    if(messages.some(m=>(m.attachments||[]).some(a=>a.repositoryBlob)))throw error('validation','Legacy attachments require inline data');
    const prepared=[];for(const message of messages)prepared.push(await prepare(message));const id=await hash(encode.encode(raw));
    return transaction(['migrations','blobs','meta'],'readwrite',ctx=>ctx.get('meta','head',head=>{
      ctx.get('migrations',id,existing=>{if(existing){ctx.set({id,state:existing.state,count:existing.records.length});return;}
        for(const p of prepared)for(const blob of p.blobs)ctx.tx.objectStore('blobs').put(blob);
        ctx.tx.objectStore('migrations').put({id,raw,baseHead:head?.revision||0,state:'prepared',records:prepared.map(p=>p.value)});ctx.set({id,state:'prepared',count:prepared.length});
      });
    }));
  }
  async function activateMigration(id){return transaction(['migrations','records','meta'],'readwrite',ctx=>ctx.get('migrations',id,m=>{
    if(!m||m.state!=='prepared')throw error('conflict','Migration is not prepared');ctx.get('meta','head',head=>{
      if(m.baseHead!==0||(head?.revision||0)!==0)throw error('conflict','Target is not pristine');const request=ctx.tx.objectStore('records').getAll();request.onsuccess=()=>{try{if(request.result.length)throw error('conflict','Target contains mail');for(const value of m.records)ctx.putRecord({id:value.id,revision:1,value});ctx.tx.objectStore('meta').put({id:'head',revision:1});ctx.tx.objectStore('migrations').put({...m,state:'active',activatedHead:1});ctx.set({id,head:1,count:m.records.length});}catch(e){ctx.fail(e);}};
    });
  }));}
  async function rollbackMigration(id){return transaction(['migrations','records','meta'],'readwrite',ctx=>ctx.get('migrations',id,m=>{
    if(m?.version===2)throw error('unsupported','Chunk import activation has no legacy whole-snapshot rollback; export or restore the original source instead');if(!m||m.state!=='active')throw error('conflict','Migration is not active');ctx.get('meta','head',head=>{
      if(head?.revision!==m.activatedHead)throw error('conflict','Mail changed since migration');for(const value of m.records)ctx.deleteRecord(value.id);ctx.tx.objectStore('meta').put({id:'head',revision:head.revision+1});ctx.tx.objectStore('migrations').put({...m,state:'rolledback'});ctx.set({raw:m.raw});
    });
  }));}
  async function list({after=null,limit=100,expectedHead}={}){
    if(!Number.isInteger(limit)||limit<1||limit>500||after!==null&&typeof after!=='string')throw error('validation','Invalid page');
    return transaction(['records','meta'],'readonly',ctx=>ctx.get('meta','head',head=>{
      const revision=head?.revision||0;if(expectedHead!==undefined&&expectedHead!==revision)throw error('conflict','Snapshot changed');
      const page=[],request=ctx.tx.objectStore('records').openCursor();request.onsuccess=()=>{try{
        const cursor=request.result;
        if(!cursor){ctx.set({head:revision,items:page,next:null});return;}
        if(after!==null&&cursor.key<=after){cursor.continue();return;}
        if(page.length===limit){ctx.set({head:revision,items:page,next:page[page.length-1].message.id});return;}
        page.push({revision:cursor.value.revision,message:clone(cursor.value.value)});cursor.continue();
      }catch(e){ctx.fail(e);}};
    }));
  }
  async function remove({id,expectedRevision,expectedActivationId}){return transaction(['records','attempts','meta'],'readwrite',ctx=>ctx.get('records',id,row=>{
    checkRevision(row,expectedRevision);if(!row){ctx.set({removed:false});return;}
    const proceed=()=>{ctx.deleteRecord(id);bump(ctx,head=>ctx.set({removed:true,head}));};
    if(row.attemptId)ctx.get('attempts',row.attemptId,attempt=>{if(attempt?.state==='unconfirmed')throw error('unconfirmed','Delivery unresolved');proceed();});else proceed();
  }),{requireActivationBinding:true,expectedActivationId});}
  async function collectBlobs(){return transaction(['records','migrations','blobs','unifiedStages'],'readwrite',ctx=>{
    const rows={},names=['records','migrations','blobs','unifiedStages'];let pending=names.length;
    for(const name of names){const request=ctx.tx.objectStore(name).getAll();request.onsuccess=()=>{try{rows[name]=request.result;if(--pending)return;
      const used=new Set(),retain=value=>{for(const a of value.attachments||[])if(a.repositoryBlob)used.add(a.repositoryBlob.id);};
      rows.records.forEach(row=>retain(row.value));for(const m of rows.migrations)if(m.state!=='rolledback'&&m.version!==2)m.records.forEach(retain);
      for(const stage of rows.unifiedStages)if(stage.state!=='rolledback')stage.records.forEach(retain);
      let removed=0;for(const blob of rows.blobs)if(!used.has(blob.id)){ctx.tx.objectStore('blobs').delete(blob.id);removed++;}ctx.set({removed});
    }catch(e){ctx.fail(e);}};}
  });}
  async function status(){return transaction(['meta','migrations'],'readonly',ctx=>ctx.get('meta','head',head=>{
    const request=ctx.tx.objectStore('migrations').getAll();request.onsuccess=()=>ctx.set({head:head?.revision||0,migrations:request.result.map(m=>({id:m.id,state:m.state,count:m.version===2?m.count:m.records.length}))});
  }));}
  async function putRecovery({message,generation,expectedActivationId}){
    const frozen=clone(message);await prepare(frozen);
    if(frozen.folder!=='Entwürfe')throw error('validation','Recovery journal requires draft records');
    if((frozen.attachments||[]).some(a=>a.repositoryBlob))throw error('validation','Recovery requires hydrated attachment bytes');
    if(encode.encode(JSON.stringify(frozen)).length>32000000)throw error('limit','Recovery exceeds limit');
    if(!Number.isSafeInteger(generation)||generation<1)throw error('validation','Invalid recovery generation');
    return transaction(['recovery','meta'],'readwrite',ctx=>ctx.get('recovery',frozen.id,old=>{
      if(generation<=(old?.retired||0)||generation<=(old?.generation||0)){ctx.set({stored:false});return;}
      ctx.tx.objectStore('recovery').put({id:frozen.id,generation,retired:old?.retired||0,message:frozen});bumpJournal(ctx,()=>ctx.set({stored:true,generation}));
    }),{requireActivationBinding:true,expectedActivationId});
  }
  async function retireRecovery(input){return transaction(['recovery','meta'],'readwrite',ctx=>retireIn(ctx,input,()=>ctx.set({retired:true})),{requireActivationBinding:true,expectedActivationId:input.expectedActivationId});}
  async function listRecovery(){return transaction(['recovery'],'readonly',ctx=>{const request=ctx.tx.objectStore('recovery').getAll();request.onsuccess=()=>ctx.set(request.result.filter(r=>r.message&&r.generation>r.retired).map(r=>({generation:r.generation,message:r.message})));});}
  async function getDraftTombstone(id){return transaction(['draftTrash'],'readonly',ctx=>ctx.get('draftTrash',id,row=>ctx.set(row||null)));}
  async function deleteDraft({id,expectedRevision,expectedHead,operationId,assertCurrent}){
    const check=()=>{if(assertCurrent!==undefined&&(typeof assertCurrent!=='function'||assertCurrent()!==true))throw error('conflict','API draft deletion context changed');};check();
    if(typeof operationId!=='string'||!operationId||operationId.length>200)throw error('validation','Invalid deletion id');
    return transaction(['records','draftTrash','draftTrashOps','attempts','meta'],'readwrite',ctx=>ctx.get('meta','head',head=>{
      if(head?.revision!==expectedHead)throw error('conflict','Mailbox changed');ctx.get('records',id,row=>{
        checkRevision(row,expectedRevision);if(!row||row.value.folder!=='Entwürfe'||row.value.recoverableAt!=null)throw error('unsupported','Only active drafts can be deleted');
        const write=()=>ctx.get('draftTrashOps',operationId,previous=>{
          if(previous)throw error('conflict','Deletion id already used');
          check();const revision=row.revision+1,value={...row.value,folder:'Gelöschte Elemente',deletedFrom:'Entwürfe'};
          ctx.putRecord({...row,revision,value});
          const tombstone={id,operationId,original:row.value,deletedRevision:revision,state:'deleted'};
          ctx.tx.objectStore('draftTrash').put(tombstone);bump(ctx,newHead=>ctx.set({operationId,revision,head:newHead}));
          ctx.tx.objectStore('draftTrashOps').put({id:operationId,messageId:id});
        });
        if(row.attemptId)ctx.get('attempts',row.attemptId,a=>{if(a?.state==='unconfirmed')throw error('unconfirmed','Delivery unresolved');write();});else write();
      });
    }));
  }
  async function restoreDraft({id,operationId,expectedHead,assertCurrent,allowImported=false,expectedRevision}){const check=()=>{if(assertCurrent!==undefined&&(typeof assertCurrent!=='function'||assertCurrent()!==true))throw error('conflict','API draft restoration context changed');};check();return transaction(['records','draftTrash','meta','folderRegistry','attempts'],'readwrite',ctx=>ctx.get('meta','head',head=>{
    if(head?.revision!==expectedHead)throw error('conflict','Mailbox changed');ctx.get('draftTrash',id,tombstone=>{
      if(!tombstone&&allowImported===true){
        if(!Number.isSafeInteger(expectedRevision)||expectedRevision<1)throw error('validation','Imported draft revision required');
        ctx.get('records',id,row=>{checkRevision(row,expectedRevision);if(!row||row.value.folder!=='Gelöschte Elemente'||row.value.deletedFrom!=='Entwürfe'||row.value.recoverableAt!=null)throw error('conflict','Imported deleted draft changed');
          const proceed=()=>ctx.get('folderRegistry','active',registry=>{const value={...row.value,folder:'Entwürfe',deletedFrom:null};if(registry)assertMailFolders(value,registry.config);check();const revision=row.revision+1;ctx.putRecord({...row,revision,value});bump(ctx,head=>ctx.set({revision,head,imported:true}));});
          if(row.attemptId)ctx.get('attempts',row.attemptId,a=>{if(a?.state==='unconfirmed')throw error('unconfirmed','Delivery unresolved');proceed()});else proceed();
        });return;
      }
      if(!tombstone||tombstone.operationId!==operationId||tombstone.state!=='deleted')throw error('conflict','Deletion is no longer current');
      ctx.get('records',id,row=>{
        if(!row||row.revision!==tombstone.deletedRevision||row.value.folder!=='Gelöschte Elemente'||row.value.recoverableAt!=null)throw error('conflict','Deleted draft changed');
        ctx.get('folderRegistry','active',registry=>{if(registry)assertMailFolders(tombstone.original,registry.config);check();const revision=row.revision+1;ctx.putRecord({id,revision,value:tombstone.original});ctx.tx.objectStore('draftTrash').put({...tombstone,state:'restored',restoredRevision:revision});bump(ctx,newHead=>ctx.set({revision,head:newHead}));});
      });
    });
  }));}
  function validMetadataPatch(patch){
    const keys=Object.keys(patch||{});if(!keys.length||keys.some(key=>!['unread','pinned','flag','flagDone','flagDue'].includes(key)))throw error('validation','Invalid metadata fields');
    for(const key of keys){const value=patch[key];if(key==='flagDue'){
      const date=typeof value==='string'&&value?new Date(value+'T00:00:00Z'):null;
      if(typeof value!=='string'||value!==''&&(!/^\d{4}-\d{2}-\d{2}$/.test(value)||!Number.isFinite(date.getTime())||date.toISOString().slice(0,10)!==value))throw error('validation','Invalid follow-up date');
    }else if(typeof value!=='boolean')throw error('validation','Invalid metadata value');}
  }
  async function patchMetadata({operationId,expectedHead,changes,assertCurrent}){
    const check=()=>{if(assertCurrent!==undefined&&(typeof assertCurrent!=='function'||assertCurrent()!==true))throw error('conflict','API metadata context changed');};check();
    if(typeof operationId!=='string'||!operationId||operationId.length>200||!Array.isArray(changes)||!changes.length||changes.length>500||changes.some(c=>!c||typeof c.id!=='string'||!c.id)||new Set(changes.map(c=>c.id)).size!==changes.length)throw error('validation','Invalid metadata command');
    const frozen=clone(changes);for(const c of frozen)validMetadataPatch(c.patch);
    return transaction(['records','attempts','metadataOps','meta'],'readwrite',ctx=>ctx.get('meta','head',head=>{
      if(head?.revision!==expectedHead)throw error('conflict','Mailbox changed');ctx.get('metadataOps',operationId,old=>{
        if(old)throw error('conflict','Metadata operation already exists');let pending=frozen.length;const writes=[];
        const finished=()=>{if(--pending)return;check();for(const row of writes)ctx.putRecord(row.after);bump(ctx,newHead=>{
          ctx.tx.objectStore('metadataOps').put({id:operationId,state:'applied',rows:writes.map(r=>({id:r.after.id,revision:r.after.revision,before:r.before}))});ctx.set({operationId,head:newHead});
        });};
        for(const change of frozen)ctx.get('records',change.id,row=>{
          checkRevision(row,change.expectedRevision);if(!row||row.value.recoverableAt!=null)throw error('unsupported','Not an active message');
          const proceed=()=>{const before={};for(const key of Object.keys(change.patch))before[key]=Object.hasOwn(row.value,key)?{present:true,value:row.value[key]}:{present:false};writes.push({before,after:{...row,revision:row.revision+1,value:{...row.value,...change.patch}}});finished();};
          if(row.attemptId)ctx.get('attempts',row.attemptId,a=>{if(a?.state==='unconfirmed')throw error('unconfirmed','Delivery unresolved');proceed();});else proceed();
        });
      });
    }));
  }
  async function undoMetadata({operationId,expectedHead,assertCurrent}){const check=()=>{if(assertCurrent!==undefined&&(typeof assertCurrent!=='function'||assertCurrent()!==true))throw error('conflict','API metadata Undo context changed');};check();return transaction(['records','metadataOps','meta'],'readwrite',ctx=>ctx.get('meta','head',head=>{
    if(head?.revision!==expectedHead)throw error('conflict','Mailbox changed');ctx.get('metadataOps',operationId,operation=>{
      if(!operation||operation.state!=='applied')throw error('conflict','Metadata undo no longer available');let pending=operation.rows.length;const writes=[];
      for(const original of operation.rows)ctx.get('records',original.id,row=>{
        checkRevision(row,original.revision);if(!row||row.value.recoverableAt!=null)throw error('conflict','Message changed');const value=clone(row.value);
        for(const [key,before]of Object.entries(original.before)){if(before.present)value[key]=before.value;else delete value[key];}writes.push({...row,revision:row.revision+1,value});
        if(--pending)return;check();for(const write of writes)ctx.putRecord(write);ctx.tx.objectStore('metadataOps').put({...operation,state:'undone'});bump(ctx,newHead=>ctx.set({head:newHead}));
      });
    });
  }));}
  async function transferLocal({operationId,expectedHead,expectedRegistryRevision,changes,assertCurrent}){const check=()=>{if(assertCurrent!==undefined&&(typeof assertCurrent!=='function'||assertCurrent()!==true))throw error('conflict','API transfer context changed');};check();
    if(typeof operationId!=='string'||!operationId||operationId.length>200||!Array.isArray(changes)||!changes.length||changes.length>500||changes.some(c=>!c||typeof c.id!=='string'||!c.id||typeof c.target!=='string'||!c.target||c.target.length>120||/[\x00-\x1f\x7f]/.test(c.target)||['Entwürfe','Postausgang','Zurückgestellt'].includes(c.target))||new Set(changes.map(c=>c.id)).size!==changes.length)throw error('validation','Invalid local transfer');
    const frozen=clone(changes),copies=frozen.filter(c=>c.copyId!==undefined);
    if(copies.some(c=>typeof c.copyId!=='string'||!c.copyId||c.copyId.length>600)||new Set(copies.map(c=>c.copyId)).size!==copies.length||copies.some(c=>frozen.some(source=>source.id===c.copyId)))throw error('validation','Invalid copy id');
    return transaction(['records','attempts','transferOps','meta','folderRegistry'],'readwrite',ctx=>{
      let registry;ctx.get('folderRegistry','active',value=>{if(!value||value.revision!==expectedRegistryRevision)throw error('conflict','Folder registry is not initialized or changed');registry=value;});
      ctx.get('meta','head',head=>{
      if(head?.revision!==expectedHead)throw error('conflict','Mailbox changed');ctx.get('transferOps',operationId,old=>{
        if(old)throw error('conflict','Transfer operation already exists');let pending=frozen.length;const writes=[];
        const done=()=>{if(--pending)return;check();for(const write of writes)ctx.putRecord(write.row);
          ctx.tx.objectStore('transferOps').put({id:operationId,state:'applied',registryRevision:registry.revision,rows:writes.map(w=>({id:w.row.id,revision:w.row.revision,...(w.original?{original:w.original}:{copy:true})}))});bump(ctx,newHead=>ctx.set({operationId,head:newHead,ids:writes.map(w=>w.row.id)}));};
        for(const change of frozen)ctx.get('records',change.id,row=>{
          if(![...builtinFolders,...registry.config.customFolders].includes(change.target)||registry.config.lockedFolders.includes(change.target))throw error('unsupported','Local target folder is unavailable');
          checkRevision(row,change.expectedRevision);if(!row||row.value.recoverableAt!=null||['Entwürfe','Postausgang'].includes(row.value.folder)||row.value.folder==='Gelöschte Elemente'&&row.value.deletedFrom==='Entwürfe')throw error('unsupported','Draft trash and recovery require their own command');
          const write=()=>{
            if(change.copyId!==undefined){
              if(row.value.remoteSize||row.value.folder==='Zurückgestellt')throw error('unsupported','Copy requires a complete active local message');
              ctx.get('records',change.copyId,existing=>{if(existing)throw error('conflict','Copy id already exists');const value={...row.value,id:change.copyId,folder:change.target,deletedFrom:change.target==='Gelöschte Elemente'?row.value.folder:null};
                for(const key of ['remoteSource','remoteFolderKey','remoteAccountSource','remoteUid','awaitingRemoteUid','previousMailIds','flagMyDay','sendAt','scheduledAccount','scheduledError','scheduledRejected','calendarInvitationFrom','calendarReplyFrom'])delete value[key];
                writes.push({row:{id:change.copyId,revision:1,value}});done();
              });
            }else{
              if(change.target===row.value.folder)throw error('validation','Move has no destination change');const value={...row.value,folder:change.target,deletedFrom:change.target==='Gelöschte Elemente'?row.value.folder:null};if(row.value.folder==='Gelöschte Elemente')delete value.ignoredConversation;
              writes.push({row:{...row,revision:row.revision+1,value},original:row.value});done();
            }
          };
          if(row.attemptId)ctx.get('attempts',row.attemptId,a=>{if(a?.state==='unconfirmed')throw error('unconfirmed','Delivery unresolved');write();});else write();
        });
      });
    });});
  }
  async function undoLocalTransfer({operationId,expectedHead,expectedRegistryRevision,assertCurrent}){const check=()=>{if(assertCurrent!==undefined&&(typeof assertCurrent!=='function'||assertCurrent()!==true))throw error('conflict','API transfer Undo context changed');};check();return transaction(['records','transferOps','meta','folderRegistry'],'readwrite',ctx=>{
    let registry;ctx.get('folderRegistry','active',value=>{if(!value||value.revision!==expectedRegistryRevision)throw error('conflict','Folder registry changed');registry=value;});ctx.get('meta','head',head=>{
    if(head?.revision!==expectedHead)throw error('conflict','Mailbox changed');ctx.get('transferOps',operationId,operation=>{
      if(!operation||operation.state!=='applied'||operation.registryRevision!==registry.revision)throw error('conflict','Transfer undo no longer available');let pending=operation.rows.length;const writes=[];
      for(const original of operation.rows)ctx.get('records',original.id,row=>{
        checkRevision(row,original.revision);if(!row||row.value.recoverableAt!=null)throw error('conflict','Transferred mail changed');writes.push({row,original});if(--pending)return;
        check();for(const {row,original}of writes){if(original.copy)ctx.deleteRecord(row.id);else ctx.putRecord({...row,revision:row.revision+1,value:original.original});}
        ctx.tx.objectStore('transferOps').put({...operation,state:'undone'});bump(ctx,newHead=>ctx.set({head:newHead}));
      });
    });
  });});}
  function checkedSenderSweeps(row){
    if(!row||row.id!=='state'||!Number.isSafeInteger(row.revision)||row.revision<1)throw error('not-ready','Sender cleanup rules must be initialized');
    return {...row,state:validateSenderSweepState(row.state)};
  }
  async function readSenderSweeps(){return transaction(['senderSweeps'],'readonly',ctx=>ctx.get('senderSweeps','state',row=>{
    if(!row){ctx.set(null);return;}const state=checkedSenderSweeps(row);
    ctx.get('senderSweeps','lastRun',run=>ctx.set({...state,undo:run?.state==='applied'&&run.rows?.length?{operationId:run.operationId,policyId:run.policyId,name:run.name}:null}));
  }));}
  async function initializeSenderSweeps({state,expectedHead,expectedRegistryRevision,expectedActivationId}){
    const frozen=validateSenderSweepState(state);
    return transaction(['senderSweeps','folderRegistry','meta'],'readwrite',ctx=>ctx.get('folderRegistry','active',registry=>{
      if(!registry||registry.revision!==expectedRegistryRevision)throw error('conflict','Folder registry changed');ctx.get('meta','head',head=>{
        if(head?.revision!==expectedHead)throw error('conflict','Mailbox changed');ctx.get('senderSweeps','state',old=>{
          if(old)throw error('conflict','Sender cleanup rules already initialized');ctx.tx.objectStore('senderSweeps').put({id:'state',revision:1,state:frozen});bump(ctx,next=>ctx.set({head:next,revision:1}));
        });
      });
    }),{requireActivationBinding:true,expectedActivationId});
  }
  async function changeSenderSweeps({state,expectedRevision,expectedHead,expectedRegistryRevision,expectedActivationId}){
    const frozen=validateSenderSweepState(state);
    return transaction(['senderSweeps','folderRegistry','meta'],'readwrite',ctx=>ctx.get('folderRegistry','active',registry=>{
      if(!registry||registry.revision!==expectedRegistryRevision)throw error('conflict','Folder registry changed');ctx.get('meta','head',head=>{
        if(head?.revision!==expectedHead)throw error('conflict','Mailbox changed');ctx.get('senderSweeps','state',raw=>{
          const old=checkedSenderSweeps(raw);if(old.revision!==expectedRevision)throw error('conflict','Sender cleanup rule changed');const revision=old.revision+1;
          ctx.tx.objectStore('senderSweeps').put({id:'state',revision,state:frozen});bump(ctx,next=>ctx.set({head:next,revision}));
        });
      });
    }),{requireActivationBinding:true,expectedActivationId});
  }
  async function runSenderSweep({operationId,policyId,policy,now,automatic=false,expectedRevision,expectedHead,expectedRegistryRevision,expectedActivationId,changes}){
    if(typeof operationId!=='string'||!operationId||operationId.length>200||!Number.isSafeInteger(now)||now<0||!Array.isArray(changes)||changes.length>50000||new Set(changes.map(c=>c?.id)).size!==changes.length)throw error('validation','Invalid sender cleanup operation');
    const frozen=clone(changes),expectedPolicy=clone(policy);
    return transaction(['senderSweeps','records','attempts','folderRegistry','meta'],'readwrite',ctx=>ctx.get('folderRegistry','active',registry=>{
      if(!registry||registry.revision!==expectedRegistryRevision)throw error('conflict','Folder registry changed');ctx.get('meta','head',head=>{
        if(head?.revision!==expectedHead)throw error('conflict','Mailbox changed');ctx.get('senderSweeps','state',raw=>{
          const old=checkedSenderSweeps(raw),current=old.state.policies.find(p=>p.id===policyId);if(old.revision!==expectedRevision||!current||JSON.stringify(current)!==JSON.stringify(expectedPolicy))throw error('conflict','Sender cleanup rule changed');
          if(automatic&&(!current.enabled||current.lastRunAt!=null&&now<current.lastRunAt+86400000))throw error('conflict','Sender cleanup is not due');
          const known=[...builtinFolders,...registry.config.customFolders];if(!known.includes(current.sourceFolder)||!known.includes(current.targetFolder)||registry.config.lockedFolders.includes(current.targetFolder)||['Entwürfe','Postausgang','Gesendete Elemente','Zurückgestellt','Junk-E-Mail','Gelöschte Elemente'].includes(current.sourceFolder)||['Entwürfe','Postausgang','Gesendete Elemente','Zurückgestellt'].includes(current.targetFolder))throw error('unsupported','Sender cleanup folders are unavailable');
          const writes=[];let pending=frozen.length;
          const finish=()=>{
            for(const w of writes)ctx.putRecord(w.after);
            const revision=old.revision+1,state={version:1,policies:old.state.policies.map(p=>p.id===policyId?{...p,lastRunAt:now,lastCount:writes.length}:p)};
            ctx.tx.objectStore('senderSweeps').put({id:'state',revision,state});
            if(writes.length)ctx.tx.objectStore('senderSweeps').put({id:'lastRun',operationId,state:'applied',policyId,name:current.name,registryRevision:registry.revision,rows:writes.map(w=>({id:w.before.id,original:w.before.value,revision:w.after.revision}))});
            bump(ctx,next=>ctx.set({operationId,head:next,revision,changed:writes.length}));
          };
          if(!pending){finish();return;}
          for(const change of frozen)ctx.get('records',change.id,row=>{
            checkRevision(row,change.expectedRevision);if(!row||row.value.recoverableAt!=null||row.value.folder!==current.sourceFolder||Object.hasOwn(row.value,'jmapViewOrigin'))throw error('conflict','Sender cleanup message changed');
            const write=()=>{const value={...row.value,folder:current.targetFolder,deletedFrom:current.targetFolder==='Gelöschte Elemente'?row.value.folder:null};assertMailFolders(value,registry.config);writes.push({before:row,after:{...row,revision:row.revision+1,value}});if(!--pending)finish();};
            if(row.attemptId)ctx.get('attempts',row.attemptId,a=>{if(a?.state==='unconfirmed')throw error('unconfirmed','Delivery unresolved');write();});else write();
          });
        });
      });
    }),{requireActivationBinding:true,expectedActivationId});
  }
  async function undoSenderSweep({operationId,expectedHead,expectedRegistryRevision,expectedActivationId}){
    return transaction(['senderSweeps','records','folderRegistry','meta'],'readwrite',ctx=>ctx.get('folderRegistry','active',registry=>{
      if(!registry||registry.revision!==expectedRegistryRevision)throw error('conflict','Folder registry changed');ctx.get('meta','head',head=>{
        if(head?.revision!==expectedHead)throw error('conflict','Mailbox changed');ctx.get('senderSweeps','lastRun',run=>{
          if(!run||run.operationId!==operationId||run.state!=='applied'||run.registryRevision!==registry.revision||!run.rows?.length)throw error('conflict','Sender cleanup undo is no longer available');
          const writes=[];let pending=run.rows.length;for(const original of run.rows)ctx.get('records',original.id,row=>{
            checkRevision(row,original.revision);if(!row||row.value.recoverableAt!=null)throw error('conflict','Cleaned message changed');assertMailFolders(original.original,registry.config);writes.push({...row,revision:row.revision+1,value:clone(original.original)});
            if(--pending)return;for(const value of writes)ctx.putRecord(value);ctx.tx.objectStore('senderSweeps').put({...run,state:'undone'});bump(ctx,next=>ctx.set({head:next,changed:writes.length}));
          });
        });
      });
    }),{requireActivationBinding:true,expectedActivationId});
  }

  async function getFolderRegistry(){return transaction(['folderRegistry'],'readonly',ctx=>ctx.get('folderRegistry','active',row=>{
    if(!row){ctx.set(null);return;}if(!Number.isSafeInteger(row.revision)||row.revision<1)throw error('corrupt','Folder registry revision damaged');
    try{ctx.set({...row,config:validateRegistry(row.config)});}catch{throw error('corrupt','Folder registry configuration damaged');}
  }));}
  async function stageFolderRegistry(input){const config=validateRegistry(input),digest=await hash(encode.encode(JSON.stringify(config)));return transaction(['meta','folderStages'],'readwrite',ctx=>ctx.get('meta','head',head=>{
    const baseHead=head?.revision||0,id=digest+'-'+baseHead;ctx.tx.objectStore('folderStages').put({id,baseHead,config});ctx.set({id,baseHead});
  }));}
  async function activateFolderRegistry({id,expectedHead}){return transaction(['folderRegistry','folderStages','records','meta'],'readwrite',ctx=>ctx.get('folderRegistry','active',current=>{
    if(current)throw error('conflict','Folder registry already initialized');ctx.get('folderStages',id,stage=>{
      if(!stage)throw error('missing','Folder registry stage missing');const config=validateRegistry(stage.config);ctx.get('meta','head',head=>{
        if((head?.revision||0)!==stage.baseHead||stage.baseHead!==expectedHead)throw error('conflict','Mailbox changed during registry preparation');
        const request=ctx.tx.objectStore('records').getAll();request.onsuccess=()=>{try{for(const row of request.result)assertMailFolders(row.value,config);ctx.tx.objectStore('folderRegistry').put({id:'active',revision:1,config});bump(ctx,newHead=>ctx.set({revision:1,head:newHead}));}catch(e){ctx.fail(e);}};
      });
    });
  }));}
  async function changeFolderRegistry({operationId,expectedHead,expectedRegistryRevision,command,assertCurrent}){const check=()=>{if(assertCurrent!==undefined&&(typeof assertCurrent!=='function'||assertCurrent()!==true))throw error('conflict','Original folder API context changed');};check();
    if(typeof operationId!=='string'||!operationId||operationId.length>200)throw error('validation','Invalid folder operation');const frozen=clone(command);
    return transaction(['folderRegistry','folderOps','records','attempts','meta'],'readwrite',ctx=>ctx.get('folderRegistry','active',registry=>{
      if(!registry||registry.revision!==expectedRegistryRevision)throw error('conflict','Folder registry changed');const config=changeRegistry(registry.config,frozen);
      ctx.get('meta','head',head=>{if(head?.revision!==expectedHead)throw error('conflict','Mailbox changed');ctx.get('folderOps',operationId,old=>{
        if(old)throw error('conflict','Folder operation already used');let pending=2,rows,attempts;const finish=()=>{
          if(--pending)return;if(rows.length>50000)throw error('limit','Folder operation exceeds record limit');const writes=[];
          for(const row of rows){const value=clone(row.value);let changed=false;
            if(frozen.action==='rename'){
              if(value.folder===frozen.name){value.folder=frozen.replacement;changed=true;}if(value.deletedFrom===frozen.name){value.deletedFrom=frozen.replacement;changed=true;}
            }else if(frozen.action==='delete'){
              if(value.folder===frozen.name){value.folder='Gelöschte Elemente';value.deletedFrom=null;changed=true;}if(value.deletedFrom===frozen.name){value.deletedFrom=null;changed=true;}
            }
            assertMailFolders(value,config);if(changed){if(attempts.some(a=>a.id===row.attemptId&&a.state==='unconfirmed'))throw error('unconfirmed','Folder has unresolved delivery references');writes.push({before:row,after:{...row,revision:row.revision+1,value}});}
          }
          check();for(const write of writes)ctx.putRecord(write.after);
          const revision=registry.revision+1;ctx.tx.objectStore('folderRegistry').put({id:'active',revision,config});ctx.tx.objectStore('folderOps').put({id:operationId,state:'applied',registryRevision:revision,beforeConfig:registry.config,rows:writes.map(w=>({id:w.before.id,before:w.before,revision:w.after.revision}))});bump(ctx,newHead=>ctx.set({operationId,revision,head:newHead}));
        };
        for(const name of ['records','attempts']){const request=ctx.tx.objectStore(name).getAll();request.onsuccess=()=>{try{if(name==='records')rows=request.result;else attempts=request.result;finish();}catch(e){ctx.fail(e);}};}
      });});
    }));
  }
  async function undoFolderRegistry({operationId,expectedHead,expectedRegistryRevision}){return transaction(['folderRegistry','folderOps','records','meta'],'readwrite',ctx=>ctx.get('folderRegistry','active',registry=>{
    if(!registry||registry.revision!==expectedRegistryRevision)throw error('conflict','Folder registry changed');ctx.get('meta','head',head=>{
      if(head?.revision!==expectedHead)throw error('conflict','Mailbox changed');ctx.get('folderOps',operationId,operation=>{
        if(!operation||operation.state!=='applied'||operation.registryRevision!==registry.revision)throw error('conflict','Folder undo no longer available');
        const request=ctx.tx.objectStore('records').getAll();request.onsuccess=()=>{try{
          const map=new Map(request.result.map(row=>[row.id,row]));for(const original of operation.rows){const row=map.get(original.id);checkRevision(row,original.revision);map.set(original.id,{...original.before,revision:row.revision+1});}
          for(const row of map.values())assertMailFolders(row.value,operation.beforeConfig);
          for(const original of operation.rows)ctx.putRecord(map.get(original.id));const revision=registry.revision+1;ctx.tx.objectStore('folderRegistry').put({id:'active',revision,config:operation.beforeConfig});ctx.tx.objectStore('folderOps').put({...operation,state:'undone'});bump(ctx,newHead=>ctx.set({revision,head:newHead}));
        }catch(e){ctx.fail(e);}};
      });
    });
  }));}
  async function fingerprintUnifiedSnapshot(input){const {snapshot}=decodeUnifiedSnapshot(input);return hash(encode.encode(canonicalJSON(snapshot)));}
  async function stageUnifiedBundle(input,{sourceLeaseFence}={}){
    const decoded=decodeUnifiedSnapshot(input),sourceHash=await hash(encode.encode(canonicalJSON(decoded.snapshot))),prepared=[];
    for(const message of decoded.records)prepared.push(await prepare(message));
    for(const message of decoded.recoveries)await prepare(message);
    const blobs=new Map(prepared.flatMap(p=>p.blobs).map(blob=>[blob.id,blob]));if(blobs.size>10000)throw error('limit','Too many unique attachment blobs');
    return transaction(['unifiedStages','blobs','meta'],'readwrite',ctx=>ctx.get('meta','head',head=>ctx.get('meta','journalEpoch',journal=>{
      if(ctx.sourceLease&&(ctx.sourceLease.mode!=='legacy'||ctx.sourceLease.exclusive.purpose!=='migration'))throw error('source-conflict','Only a legacy migration lease can stage source');
      const baseHead=head?.revision||0,baseJournalEpoch=journal?.epoch||0,id=sourceHash+'-'+baseHead+'-'+baseJournalEpoch;
      for(const blob of blobs.values())ctx.tx.objectStore('blobs').put(blob);
      ctx.tx.objectStore('unifiedStages').put({id,state:'prepared',sourceHash,baseHead,baseJournalEpoch,snapshot:decoded.snapshot,...(sourceLeaseFence?{sourceLeaseFence:clone(sourceLeaseFence)}:{}),records:prepared.map(p=>p.value),recoveries:decoded.recoveries});
      ctx.set({id,sourceHash,baseHead,baseJournalEpoch,counts:{mail:prepared.length,recovery:decoded.recoveries.length,folders:decoded.snapshot.registry.customFolders.length}});
    })),{allowRolledBack:true,sourceLeaseFence});
  }
  function fenceOf({head,journal,registry,authority}){return {head:head?.revision||0,journalEpoch:journal?.epoch||0,registryRevision:registry?.revision||0,activationId:authority?.stageId||null};}
  async function unifiedStatus(){return transaction(['unifiedAuthority','meta','records','recovery','folderRegistry'],'readonly',ctx=>{
    const result={};ctx.set(result);ctx.get('unifiedAuthority','active',row=>result.authority=row||null);ctx.get('meta','head',row=>result.head=row?.revision||0);ctx.get('meta','journalEpoch',row=>result.journalEpoch=row?.epoch||0);ctx.get('folderRegistry','active',row=>result.registryRevision=row?.revision||0);
    for(const name of ['records','recovery']){const request=ctx.tx.objectStore(name).count();request.onsuccess=()=>{result[name+'Count']=request.result;};}
  });}
  async function activateUnifiedBundle({id,sourceHash,expectedHead,expectedJournalEpoch,sourceLeaseFence}){
    return transaction(['unifiedStages','unifiedAuthority','records','blobs','recovery','folderRegistry','attempts','meta'],'readwrite',ctx=>ctx.get('unifiedStages',id,stage=>{
      if(!stage||stage.kind==='unified-paged-v1'||stage.state!=='prepared'||stage.sourceHash!==sourceHash||stage.baseHead!==expectedHead||stage.baseJournalEpoch!==expectedJournalEpoch)throw error('conflict','Unified migration proposal changed');
      if(ctx.sourceLease&&(ctx.sourceLease.mode!=='legacy'||ctx.sourceLease.exclusive.purpose!=='migration'))throw error('source-conflict','Only a legacy migration lease can activate source');
      if(sourceLeaseFence&&canonicalJSON(stage.sourceLeaseFence)!==canonicalJSON(sourceLeaseFence))throw error('source-conflict','Stage belongs to another source lease');
      const found={};let pending=7;
      const ready=()=>{
        if(--pending)return;const head=found.head?.revision||0,epoch=found.journal?.epoch||0,authority=found.authority;
        const pristine=!authority&&head===0&&epoch===0||authority?.state==='rolledback'&&authority.rollbackHead===head&&authority.rollbackJournalEpoch===epoch;
        if(!pristine||head!==expectedHead||epoch!==expectedJournalEpoch||found.registry||found.records.length||found.recovery.length||found.attempts.length)throw error('conflict','Unified target contains existing or changed data');
        const refs=new Map();for(const value of stage.records){assertMailFolders(value,stage.snapshot.registry);for(const a of value.attachments||[])if(a.repositoryBlob)refs.set(a.repositoryBlob.id,a.repositoryBlob);}
        const commitBundle=()=>{
          for(const value of stage.records)ctx.putRecord({id:value.id,revision:1,value});
          for(const message of stage.recoveries)ctx.tx.objectStore('recovery').put({id:message.id,generation:1,retired:0,message});
          ctx.tx.objectStore('folderRegistry').put({id:'active',revision:1,config:stage.snapshot.registry});const nextHead=head+1,nextEpoch=epoch+1;
          ctx.tx.objectStore('meta').put({id:'head',revision:nextHead});ctx.tx.objectStore('meta').put({id:'journalEpoch',epoch:nextEpoch});
          const receipt={id:'active',version:1,state:'active',stageId:id,sourceHash,activatedHead:nextHead,activatedJournalEpoch:nextEpoch,registryRevision:1,counts:{mail:stage.records.length,recovery:stage.recoveries.length,folders:stage.snapshot.registry.customFolders.length}};
          if(ctx.sourceLease)ctx.tx.objectStore('meta').put({...ctx.sourceLease,mode:'idb'});
          ctx.tx.objectStore('unifiedAuthority').put(receipt);ctx.tx.objectStore('unifiedStages').put({...stage,state:'active'});ctx.set({receipt,fence:{head:nextHead,journalEpoch:nextEpoch,registryRevision:1,activationId:id}});
        };
        let remaining=refs.size;if(!remaining){commitBundle();return;}
        for(const ref of refs.values())ctx.get('blobs',ref.id,blob=>{if(!blob||blob.bytes.length!==ref.size)throw error('corrupt','Prepared attachment missing');if(!--remaining)commitBundle();});
      };
      for(const [name,store,key]of [['head','meta','head'],['journal','meta','journalEpoch'],['authority','unifiedAuthority','active'],['registry','folderRegistry','active']])ctx.get(store,key,row=>{found[name]=row;ready();});
      for(const name of ['records','recovery','attempts']){const request=ctx.tx.objectStore(name).getAll();request.onsuccess=()=>{try{found[name]=request.result;ready();}catch(e){ctx.fail(e);}};}
    }),{allowRolledBack:true,sourceLeaseFence});
  }
  async function readStartupSnapshot(){
    const data=await transaction(['records','recovery','folderRegistry','meta','unifiedAuthority','unifiedStages'],'readonly',ctx=>ctx.get('meta',workspaceRestoreKey,intent=>{assertWorkspaceRestoreIdle(intent);
      const result={};ctx.set(result);for(const [name,store,key]of [['head','meta','head'],['journal','meta','journalEpoch'],['registry','folderRegistry','active'],['authority','unifiedAuthority','active']])ctx.get(store,key,row=>{
        result[name]=row;if(name==='authority'&&row?.stageId)ctx.get('unifiedStages',row.stageId,stage=>{result.stageMatches=!!stage&&stage.sourceHash===row.sourceHash&&stage.state==='active';});
      });
      for(const name of ['records','recovery']){const request=ctx.tx.objectStore(name).getAll();request.onsuccess=()=>{result[name]=request.result;};}
    }));
    if(data.authority?.state!=='active'||!data.stageMatches||!data.registry)throw error('authority','No complete active unified migration authority');
    if(data.authority.version!==1||!/^[a-f0-9]{64}$/.test(data.authority.sourceHash)||!Number.isSafeInteger(data.head?.revision)||data.head.revision<1||!Number.isSafeInteger(data.journal?.epoch)||data.journal.epoch<1)throw error('corrupt','Invalid startup authority fence');
    const config=validateRegistry(data.registry.config);if(!Number.isSafeInteger(data.registry.revision)||data.registry.revision<1)throw error('corrupt','Invalid registry revision');
    for(const row of data.records){if(typeof row.id!=='string'||!row.id||row.id!==row.value?.id||!Number.isSafeInteger(row.revision)||row.revision<1)throw error('corrupt','Invalid mail record revision');assertMailFolders(row.value,config);}
    for(const row of data.recovery)if(typeof row.id!=='string'||!row.id||!Number.isSafeInteger(row.generation)||row.generation<0||!Number.isSafeInteger(row.retired)||row.retired<0||row.message&&(row.message.id!==row.id||row.message.folder!=='Entwürfe'||row.generation<=row.retired))throw error('corrupt','Invalid recovery journal record');
    return {fence:fenceOf(data),receipt:data.authority,records:data.records.map(row=>({revision:row.revision,message:row.value})),registry:{revision:data.registry.revision,config},recoveries:data.recovery.filter(row=>row.message&&row.generation>row.retired).map(row=>({generation:row.generation,message:row.message}))};
  }
  async function startupFence(){const data=await transaction(['meta','folderRegistry','unifiedAuthority'],'readonly',ctx=>ctx.get('meta',workspaceRestoreKey,intent=>{assertWorkspaceRestoreIdle(intent);
    const result={};ctx.set(result);for(const [name,store,key]of [['head','meta','head'],['journal','meta','journalEpoch'],['registry','folderRegistry','active'],['authority','unifiedAuthority','active']])ctx.get(store,key,row=>{result[name]=row;});
  }));if(data.authority?.state!=='active'||!data.registry)throw error('authority','Active startup authority unavailable');return fenceOf(data);}
  async function hydrateStartupRecords(ids,expectedFence){
    if(!Array.isArray(ids)||!ids.length||ids.length>64||new Set(ids).size!==ids.length||ids.some(id=>typeof id!=='string'||!id||id.length>600))throw error('validation','Invalid bounded startup page');
    if(canonicalJSON(await startupFence())!==canonicalJSON(expectedFence))throw error('conflict','Startup snapshot changed before hydration');
    const snapshot=await transaction(['records','blobs','meta','folderRegistry','unifiedAuthority'],'readonly',function workspaceGuardedBatch(ctx,restoreChecked=false){if(!restoreChecked)return ctx.get('meta','workspace-restore-v1',intent=>{if(intent!==undefined&&intent!==null)throw error('workspace-recovery','Workspace restoration must be recovered before normal mail startup or writes');workspaceGuardedBatch(ctx,true)});
      const data={rows:new Map(),blobs:new Map()};ctx.set(data);let budget=0;const requested=new Set();
      for(const[name,store,key]of [['head','meta','head'],['journal','meta','journalEpoch'],['registry','folderRegistry','active'],['authority','unifiedAuthority','active']])ctx.get(store,key,row=>{data[name]=row;});
      for(const id of ids)ctx.get('records',id,row=>{
        if(!row||row.id!==id||row.value?.id!==id||!Number.isSafeInteger(row.revision)||row.revision<1)throw error('conflict','Startup record changed');data.rows.set(id,row);
        for(const a of row.value.attachments||[])if(a.repositoryBlob){const ref=a.repositoryBlob;if(!Number.isSafeInteger(ref.size)||ref.size<0)throw error('corrupt','Invalid startup attachment size');if(!requested.has(ref.id)){requested.add(ref.id);budget+=ref.size;if(budget>64*1024*1024)throw error('batch-limit','Startup page exceeds bounded blob budget');ctx.get('blobs',ref.id,blob=>{data.blobs.set(ref.id,blob);});}}
      });
    });
    if(snapshot.authority?.state!=='active'||!snapshot.registry||canonicalJSON(fenceOf(snapshot))!==canonicalJSON(expectedFence))throw error('conflict','Startup snapshot changed');
    const decoded=new Map(),records=[];
    for(const id of ids){const row=snapshot.rows.get(id),message=clone(row.value);for(const a of message.attachments||[])if(a.repositoryBlob){const ref=a.repositoryBlob,blob=snapshot.blobs.get(ref.id);if(!blob||blob.bytes.length!==ref.size)throw error('corrupt','Attachment missing or damaged');if(!decoded.has(ref.id)){if(await hash(blob.bytes)!==ref.id)throw error('corrupt','Attachment missing or damaged');let binary='';for(const byte of blob.bytes)binary+=String.fromCharCode(byte);decoded.set(ref.id,btoa(binary));}a.data=ref.prefix+decoded.get(ref.id);delete a.repositoryBlob;}records.push({revision:row.revision,message});}
    if(canonicalJSON(await startupFence())!==canonicalJSON(expectedFence))throw error('conflict','Startup snapshot changed while hydrating');return records;
  }
  async function hydrateStartupRecord(id,expectedFence){
    if(canonicalJSON(await startupFence())!==canonicalJSON(expectedFence))throw error('conflict','Startup snapshot changed');const record=await get(id);
    if(!record||canonicalJSON(await startupFence())!==canonicalJSON(expectedFence))throw error('conflict','Startup snapshot changed while hydrating');return record;
  }
  async function readUnifiedOriginals(id){const stage=await transaction(['unifiedStages'],'readonly',ctx=>ctx.get('unifiedStages',id,row=>ctx.set(row)));if(stage?.kind==='unified-paged-v1')return unifiedChunkImporter.readUnifiedPagedOriginals(id);if(!stage||await fingerprintUnifiedSnapshot(stage.snapshot)!==stage.sourceHash)throw error('corrupt','Unified original snapshot missing or damaged');return clone(stage.snapshot);}
  async function rollbackUnifiedBundle({id,expectedHead,expectedJournalEpoch,sourceLeaseFence}){
    const originals=await readUnifiedOriginals(id);
    const decoded=decodeUnifiedSnapshot(originals),expectedRecords=new Map(),expectedRecoveries=new Map(decoded.recoveries.map(value=>[value.id,value]));
    for(const value of decoded.records)expectedRecords.set(value.id,(await prepare(value)).value);
    return transaction(['unifiedStages','unifiedAuthority','records','recovery','folderRegistry','meta'],'readwrite',ctx=>ctx.get('unifiedAuthority','active',authority=>{
      if(!authority||authority.stageId!==id||authority.state!=='active'||authority.activatedHead!==expectedHead||authority.activatedJournalEpoch!==expectedJournalEpoch)throw error('conflict','Unified rollback boundary changed');
      if(ctx.sourceLease&&(ctx.sourceLease.mode!=='idb'||ctx.sourceLease.exclusive.purpose!=='rollback'||ctx.sourceLease.exclusive.scope!=='all-mail-writers'))throw error('source-conflict','All-writer rollback lease required');
      const found={};let pending=5;const ready=()=>{
        if(--pending)return;if((found.head?.revision||0)!==expectedHead||(found.journal?.epoch||0)!==expectedJournalEpoch||found.registry?.revision!==authority.registryRevision||canonicalJSON(found.registry?.config)!==canonicalJSON(originals.registry)||found.records.length!==authority.counts.mail||found.recovery.length!==authority.counts.recovery||found.records.some(row=>row.revision!==1||!expectedRecords.has(row.id)||canonicalJSON(row.value)!==canonicalJSON(expectedRecords.get(row.id)))||found.recovery.some(row=>row.generation!==1||row.retired!==0||!expectedRecoveries.has(row.id)||canonicalJSON(row.message)!==canonicalJSON(expectedRecoveries.get(row.id))))throw error('conflict','Writes after activation prevent rollback');
        for(const row of found.records)ctx.deleteRecord(row.id);for(const row of found.recovery)ctx.tx.objectStore('recovery').delete(row.id);ctx.tx.objectStore('folderRegistry').delete('active');const nextHead=expectedHead+1,nextEpoch=expectedJournalEpoch+1;
        ctx.tx.objectStore('meta').put({id:'head',revision:nextHead});ctx.tx.objectStore('meta').put({id:'journalEpoch',epoch:nextEpoch});if(ctx.sourceLease)ctx.tx.objectStore('meta').put({...ctx.sourceLease,mode:'blocked'});ctx.tx.objectStore('unifiedAuthority').put({...authority,state:'rolledback',rollbackHead:nextHead,rollbackJournalEpoch:nextEpoch});ctx.get('unifiedStages',id,stage=>ctx.tx.objectStore('unifiedStages').put({...stage,state:'rolledback'}));ctx.set({originals,fence:{head:nextHead,journalEpoch:nextEpoch}});
      };
      for(const [name,store,key]of [['head','meta','head'],['journal','meta','journalEpoch'],['registry','folderRegistry','active']])ctx.get(store,key,row=>{found[name]=row;ready();});
      for(const name of ['records','recovery']){const request=ctx.tx.objectStore(name).getAll();request.onsuccess=()=>{try{found[name]=request.result;ready();}catch(e){ctx.fail(e);}};}
    }),{sourceLeaseFence});
  }
  const unifiedChunkImporter=createUnifiedChunkImporter({transaction,prepare,writePrepared,crypto,assertMailFolders,limits:unifiedChunkLimits});
  const chunkImporter=createChunkImporter({transaction,prepare,crypto,limits:chunkImportLimits});
  const fastmailReconciler=createFastmailReconciler({transaction,prepare,writePrepared,bump,crypto});
  const fastmailFollowup=createFastmailSharedFollowup({transaction,prepare,writePrepared,bump});
  const calDavEdit=createCalDavEditReceiptStore({transaction,sourceLeaseKey,workspaceRestoreKey,assertWorkspaceRestoreIdle,assertWriterRow:row=>{if(row?.mode!=='idb'||typeof sourceLeaseAuthority?.writerFence!=='function')throw error('source-lease-required','Actual epoch-bound source writer required');assertSourceWriter(row,sourceLeaseAuthority.writerFence());return true}});
  const calDavCreate=createCalDavCreateReceiptStore({transaction,sourceLeaseKey,assertWriterRow:row=>{if(row?.mode!=='idb'||typeof sourceLeaseAuthority?.writerFence!=='function')throw error('source-lease-required','Actual epoch-bound source writer required');assertSourceWriter(row,sourceLeaseAuthority.writerFence());return true}});
  const categoryRename=createMailCategoryRename({transaction,bump,bumpJournal});
  const workspaceRestore=createWorkspaceRestore({transaction,prepare,writePrepared,validateRegistry,assertMailFolders,bump,bumpJournal,canonicalJSON,hash});
  const calendarMailFiling=createCalendarMailFiling({transaction,bump});
  const apiMetadataState=createMailApiMetadataState({transaction,bump});
  const mailSendState=createMailSendState({transaction,prepare,writePrepared,bump,retireIn,assertMailFolders});
  return {...calDavEdit,...calDavCreate,readSummaryFence:summaryRead.readSummaryFence,readSummaryPage:summaryRead.readSummaryPage,readSummaryMessage:summaryRead.readSummaryMessage,...categoryRename,...googleEditReceipts,...googleCreateReceipts,...workspaceRestore,...calendarMailFiling,...apiMetadataState,...receiveBatch,...mailSendState,...unifiedChunkImporter,fingerprintUnifiedPagedSnapshot:input=>fingerprintUnifiedPagedSnapshot(input,{crypto}),...fastmailFollowup,...fastmailReconciler,...chunkImporter,readSenderSweeps,initializeSenderSweeps,changeSenderSweeps,runSenderSweep,undoSenderSweep,sourceLease,get,list,remove,collectBlobs,status,commit,claim,resolve,stageMigration,activateMigration,rollbackMigration,putRecovery,retireRecovery,listRecovery,getDraftTombstone,deleteDraft,restoreDraft,patchMetadata,undoMetadata,transferLocal,undoLocalTransfer,getFolderRegistry,stageFolderRegistry,activateFolderRegistry,changeFolderRegistry,undoFolderRegistry,fingerprintUnifiedSnapshot,stageUnifiedBundle,activateUnifiedBundle,unifiedStatus,readStartupSnapshot,startupFence,hydrateStartupRecord,hydrateStartupRecords,readUnifiedOriginals,rollbackUnifiedBundle,subscribeInvalidation(listener){observers.add(listener);return ()=>observers.delete(listener);},async close(){summaryRead.invalidateSummaryReads();if(opened)(await opened).close();opened=undefined;}};
}
