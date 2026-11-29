// A workspace intent coordinates two stores; it is not a distributed transaction.
// Mail writes are admitted by the existing repository SourceLease/activation gate.
const fail=(code,message)=>Object.assign(Error(message),{code}),clone=value=>JSON.parse(JSON.stringify(value));
export const workspaceRestoreKey='workspace-restore-v1',workspaceRestoreCompleteKey='workspace-restore-complete-v1';
export function assertWorkspaceRestoreIdle(row){if(row!==undefined&&row!==null)throw fail('workspace-recovery','Workspace restoration must be recovered before normal mail startup or writes')}
export function createWorkspaceRestore({transaction,prepare,writePrepared,validateRegistry,assertMailFolders,bump,bumpJournal,canonicalJSON,hash}){
 const guard=fn=>{if(typeof fn!=='function'||fn()!==true)throw fail('conflict','The original workspace restore changed')};
 const all=(ctx,name,done)=>{const r=ctx.tx.objectStore(name).getAll();r.onsuccess=()=>{try{done(r.result)}catch(error){ctx.fail(error)}}};
 const pending=row=>row!==undefined&&row!==null;
 function readWorkspaceRestore(){return transaction(['meta'],'readonly',ctx=>ctx.get('meta',workspaceRestoreKey,row=>ctx.set(row?clone(row):null)))}
 function inputs(workspace){
  const forbidden=new Set(['outlook-demo-mail','outlook-demo-compose-recovery','outlook-demo-folders','outlook-demo-favorites','outlook-demo-mail-folder-parents']);
  if(!Array.isArray(workspace)||workspace.length>500||new Set(workspace.map(v=>v?.key)).size!==workspace.length)throw fail('validation','Invalid workspace restore keys');
  let bytes=0;const encoder=new TextEncoder();for(const row of workspace){if(!row||Object.keys(row).some(k=>!['key','before','after'].includes(k))||typeof row.key!=='string'||!/^outlook-demo-[a-zA-Z0-9-]{1,120}$/.test(row.key)||forbidden.has(row.key)||(row.before!==null&&typeof row.before!=='string')||typeof row.after!=='string')throw fail('validation','Invalid workspace restore value');bytes+=encoder.encode(row.before||'').length+encoder.encode(row.after).length;if(bytes>64_000_000)throw fail('limit','Workspace recovery intent exceeds 64 MB');try{JSON.parse(row.after)}catch{throw fail('validation','Workspace target is not JSON')}}return clone(workspace);
 }
 async function beginWorkspaceRestore({id,mail,registry,workspace,fence,assertCurrent}){
  if(typeof id!=='string'||!id||id.length>150||!Array.isArray(mail)||mail.length>10000||new Set(mail.map(v=>v?.id)).size!==mail.length)throw fail('validation','Invalid workspace mail replacement');
  if(new TextEncoder().encode(JSON.stringify(mail)).length>32_000_000)throw fail('limit','The email part of this backup exceeds the supported 32 MB restore limit');
  if(!fence||['head','journalEpoch','registryRevision'].some(k=>!Number.isSafeInteger(fence[k])||fence[k]<1)||typeof fence.activationId!=='string'||!fence.activationId||fence.activationId.length>200)throw fail('validation','A current active workspace fence is required');
  const config=validateRegistry(registry),values=inputs(workspace),prepared=[];for(const message of mail){guard(assertCurrent);assertMailFolders(message,config);prepared.push(await prepare(message))}guard(assertCurrent);
  return transaction(['records','attempts','blobs','folderRegistry','meta'],'readwrite',ctx=>{
   const found={};let left=5;const ready=()=>{if(--left)return;guard(assertCurrent);if(pending(found.intent))throw fail('workspace-recovery','Another workspace restore requires recovery');if(found.head?.revision!==fence.head||found.journal?.epoch!==fence.journalEpoch||found.registry?.revision!==fence.registryRevision)throw fail('conflict','Mail changed before workspace restore');
    const oldRows=new Map(found.records.map(r=>[r.id,r])),preserved=new Set();for(const attempt of found.attempts)if(attempt.state==='unconfirmed'){const row=oldRows.get(attempt.messageId),next=prepared.find(p=>p.value.id===attempt.messageId);if(!row||row.attemptId!==attempt.id||!next||canonicalJSON(row.value)!==canonicalJSON(next.value))throw fail('unconfirmed','An unresolved send must be preserved exactly before restore');preserved.add(row.id)}
    const records=prepared.map(p=>{const old=oldRows.get(p.value.id);return preserved.has(p.value.id)?clone(old):{id:p.value.id,revision:(old?.revision||0)+1,value:p.value}}),intent={id:workspaceRestoreKey,version:1,operationId:id,phase:'prepared',fence:clone(fence),workspace:values,registry:config,records,preservedUnconfirmed:[...preserved]};
    let remaining=prepared.length;const finish=()=>{guard(assertCurrent);ctx.tx.objectStore('meta').put(intent);ctx.set({operationId:id,phase:intent.phase,mailCount:records.length})};if(!remaining)finish();else for(const p of prepared)writePrepared(ctx,p,()=>{if(!--remaining)finish()});
   };
   for(const[name,key]of [['head','head'],['journal','journalEpoch'],['intent',workspaceRestoreKey]])ctx.get('meta',key,row=>{found[name]=row;ready()});ctx.get('folderRegistry','active',row=>{found.registry=row;ready()});
   // The fifth asynchronous member includes both arrays before calling ready.
   let arrays=2;for(const name of ['records','attempts'])all(ctx,name,rows=>{found[name]=rows;if(!--arrays)ready()});
  },{requireActivationBinding:true,expectedActivationId:fence.activationId,workspaceRestoreInternal:true,suppressNotification:true});
 }
 function commitWorkspaceRestore({id,expectedActivationId,assertCurrent}){return transaction(['records','recovery','draftTrash','draftTrashOps','metadataOps','transferOps','folderOps','folderStages','senderSweeps','fastmailReconciliations','fastmailFollowups','folderRegistry','meta'],'readwrite',ctx=>ctx.get('meta',workspaceRestoreKey,intent=>{
  if(intent?.operationId!==id||intent.phase!=='prepared')throw fail('workspace-recovery','Workspace restore intent changed');guard(assertCurrent);const found={};let pendingReads=3;const verify=()=>{if(--pendingReads)return;if(found.head?.revision!==intent.fence.head||found.journal?.epoch!==intent.fence.journalEpoch||found.registry?.revision!==intent.fence.registryRevision)throw fail('conflict','Mail changed during workspace restore');
   const stores=['records','recovery','draftTrash','draftTrashOps','metadataOps','transferOps','folderOps','folderStages','senderSweeps','fastmailReconciliations','fastmailFollowups'];let remaining=stores.length;const finish=()=>{if(--remaining)return;guard(assertCurrent);for(const row of intent.records)ctx.putRecord(row);ctx.tx.objectStore('folderRegistry').put({id:'active',revision:intent.fence.registryRevision+1,config:intent.registry});bump(ctx,head=>bumpJournal(ctx,epoch=>{ctx.tx.objectStore('meta').put({...intent,phase:'mail-committed',committedHead:head,committedJournalEpoch:epoch});ctx.set({operationId:id,head,journalEpoch:epoch,registry:{revision:intent.fence.registryRevision+1,config:intent.registry},mailCount:intent.records.length})}))};
   for(const name of stores)all(ctx,name,rows=>{for(const row of rows)(name==='records'?ctx.deleteRecord(row.id):ctx.tx.objectStore(name).delete(row.id));finish()});
  };
  ctx.get('meta','head',row=>{found.head=row;verify()});ctx.get('meta','journalEpoch',row=>{found.journal=row;verify()});ctx.get('folderRegistry','active',row=>{found.registry=row;verify()});
 }),{requireActivationBinding:true,expectedActivationId,workspaceRestoreInternal:true,suppressNotification:true});}
 async function finishWorkspaceRestore({id,expectedActivationId,rollback=false,assertCurrent}){
  const original=await readWorkspaceRestore();if(original?.operationId!==id)throw fail('workspace-recovery','Workspace recovery intent is unavailable');
  const targets=original.workspace.map(row=>[row.key,rollback?row.before:row.after]),digest=await hash(new TextEncoder().encode(JSON.stringify(targets)));guard(assertCurrent);
  return transaction(['meta','folderRegistry'],'readwrite',ctx=>ctx.get('meta',workspaceRestoreKey,intent=>{
   if(intent?.operationId!==id||!pending(intent)||canonicalJSON(intent.workspace)!==canonicalJSON(original.workspace))throw fail('workspace-recovery','Workspace recovery intent changed');if(rollback?intent.phase!=='prepared':intent.phase!=='mail-committed')throw fail('workspace-recovery','Wrong workspace recovery direction');
   const actual={};let left=3;const ready=()=>{if(--left)return;guard(assertCurrent);const expected={head:rollback?intent.fence.head:intent.committedHead,journalEpoch:rollback?intent.fence.journalEpoch:intent.committedJournalEpoch,registryRevision:intent.fence.registryRevision+(rollback?0:1),activationId:expectedActivationId};if(actual.head?.revision!==expected.head||actual.journal?.epoch!==expected.journalEpoch||actual.registry?.revision!==expected.registryRevision)throw fail('conflict','Workspace completion metadata changed');
    ctx.tx.objectStore('meta').put({id:workspaceRestoreCompleteKey,version:1,operationId:id,rollback,keys:targets.map(row=>row[0]),digest,fence:expected});ctx.tx.objectStore('meta').delete(workspaceRestoreKey);ctx.set({finished:true,rollback});
   };ctx.get('meta','head',row=>{actual.head=row;ready()});ctx.get('meta','journalEpoch',row=>{actual.journal=row;ready()});ctx.get('folderRegistry','active',row=>{actual.registry=row;ready()});
  }),{requireActivationBinding:true,expectedActivationId,workspaceRestoreInternal:true});
 }
 function readWorkspaceRestoreCompletion(){return transaction(['meta'],'readonly',ctx=>ctx.get('meta',workspaceRestoreCompleteKey,row=>ctx.set(row?clone(row):null)))}

 return{readWorkspaceRestore,readWorkspaceRestoreCompletion,beginWorkspaceRestore,commitWorkspaceRestore,finishWorkspaceRestore};
}

export const workspaceRestoreMarker='outlook-workspace-restore-lock-v1';
// Fixed real SourceLease, Provider and guarded nonmail storage are installed by Prelude.
// The marker only denies startup writes; it is never a source/profile authority.
export function createWorkspaceImportRuntime({sourceLease,provider,getDriver,getRecoveryRepository,storage,crypto=globalThis.crypto,onState=()=>{}}){
 if(!sourceLease||['captureWriter','assertWriter','status'].some(k=>typeof sourceLease[k]!=='function')||!provider||typeof getDriver!=='function'||['getItem','setItem','removeItem'].some(k=>typeof storage?.[k]!=='function'))throw TypeError('Actual workspace source integration required');
 let phase=storage.getItem(workspaceRestoreMarker)!==null?'startup-locked':'ready',operation=null,controller=null,pause=null,closed=false,recovery=null;
 const notify=()=>{try{onState(status())}catch{}};const status=()=>({phase,pending:!!operation,restartRequired:phase==='restart-required',blocked:phase!=='ready'});
 function assertStorageWrite(key,controlled){if(String(key).startsWith('outlook-demo-')&&phase!=='ready'&&!controlled)throw fail('workspace-recovery','Workspace writes are paused until restoration or recovery is complete')}
 function capture(capability){const driver=getDriver();if(closed||!driver||driver.allows(capability)!==true||sourceLease.status().kind!=='idb')throw fail('not-ready','The active workspace source is unavailable');const fence=sourceLease.captureWriter();sourceLease.assertWriter(fence);return{driver,fence}}
 const sourceCheck=({driver,fence})=>{if(getDriver()!==driver||sourceLease.status().kind!=='idb')throw fail('conflict','The workspace source changed');sourceLease.assertWriter(fence);return true};
 function valuesCurrent(values,position,rollback=false){for(let i=0;i<values.length;i++){const row=values[i],actual=storage.getItem(row.key);if(rollback){if(actual!==row.before&&actual!==row.after)throw fail('workspace-recovery','A workspace value changed outside restoration; recovery needs review')}else if(actual!==(i<position?row.after:row.before))throw fail('conflict','Workspace values changed during restoration')}return true}
 function writeValue(row,value){if(value===null)storage.removeItem(row.key);else storage.setItem(row.key,value)}
 async function apply(values,check){valuesCurrent(values,0);for(let i=0;i<values.length;i++){check();valuesCurrent(values,i);writeValue(values[i],values[i].after)}check();valuesCurrent(values,values.length)}
 async function rollback(values,check){check();valuesCurrent(values,0,true);const ordered=[...values].sort((a,b)=>(a.before?.length||0)-(storage.getItem(a.key)?.length||0)-((b.before?.length||0)-(storage.getItem(b.key)?.length||0)));for(const row of ordered){check();valuesCurrent(values,0,true);if(storage.getItem(row.key)!==row.before)writeValue(row,row.before)}for(const row of values)if(storage.getItem(row.key)!==row.before)throw fail('workspace-recovery','Workspace rollback could not be verified')}
 function setMarker(id){storage.setItem(workspaceRestoreMarker,JSON.stringify({version:1,operationId:id}))}
 async function run(input){
  if(operation||phase!=='ready')throw fail('workspace-recovery','A workspace restoration is already pending');const own=capture('workspace.import');if(typeof input.isCurrent!=='function')throw TypeError('Original live form guard required');controller=new AbortController();const external=input.signal,stop=()=>controller.abort(external?.reason);if(external?.aborted)stop();else external?.addEventListener('abort',stop,{once:true});
  phase='restoring';pause=provider.pause();notify();const task=(async()=>{try{provider.abortRequests();await provider.settleRequests();sourceCheck(own);controller.signal.throwIfAborted();
   const value=await own.driver.restoreWorkspace({id:input.id,mail:input.mail,registry:input.registry,workspace:input.workspace,signal:controller.signal,assertSource:()=>sourceCheck(own),assertCurrent:()=>{sourceCheck(own);return input.isCurrent()===true},
    applyNonMail:async(values,check)=>{setMarker(input.id);await apply(values,check)},rollbackNonMail:rollback});phase='restart-required';pause.commit();notify();return value;
  }catch(error){let receipt;try{receipt=own.driver.readWorkspaceRestoreSnapshot()}catch{phase='recovery';pause.commit();await inspectRecovery().catch(()=>{});notify();throw error}if(receipt){phase=receipt.phase==='restart-required'?'restart-required':'recovery';pause.commit();if(phase==='recovery')await inspectRecovery().catch(()=>{})}else{phase='ready';pause.resume();try{storage.removeItem(workspaceRestoreMarker)}catch{phase='recovery'}}notify();throw error}
  finally{external?.removeEventListener('abort',stop);controller=null;operation=null;notify()}})();operation=task;return task;
 }
 async function inspectRecovery(){
  if(typeof getRecoveryRepository!=='function')throw fail('integration','Actual workspace recovery repository is unavailable');
  const marker=storage.getItem(workspaceRestoreMarker),fence=sourceLease.captureWriter();sourceLease.assertWriter(fence);const repository=getRecoveryRepository(fence),intent=await repository.readWorkspaceRestore();sourceLease.assertWriter(fence);
  if(!intent){recovery=null;if(marker!==null){let selected;try{selected=JSON.parse(marker)}catch{}const complete=await repository.readWorkspaceRestoreCompletion(),actual=await repository.unifiedStatus();sourceLease.assertWriter(fence);
    const forbidden=new Set(['outlook-demo-mail','outlook-demo-compose-recovery','outlook-demo-folders','outlook-demo-favorites','outlook-demo-mail-folder-parents']);
    let valid=complete?.version===1&&selected?.version===1&&typeof complete.operationId==='string'&&complete.operationId===selected.operationId&&Array.isArray(complete.keys)&&complete.keys.length<=500&&new Set(complete.keys).size===complete.keys.length&&complete.keys.every(key=>typeof key==='string'&&/^outlook-demo-[a-zA-Z0-9-]{1,120}$/.test(key)&&!forbidden.has(key))&&/^[a-f0-9]{64}$/.test(complete.digest||'')&&actual.authority?.state==='active'&&actual.authority.stageId===complete.fence?.activationId&&actual.head===complete.fence.head&&actual.journalEpoch===complete.fence.journalEpoch&&actual.registryRevision===complete.fence.registryRevision;
    if(valid){const bytes=new TextEncoder().encode(JSON.stringify(complete.keys.map(key=>[key,storage.getItem(key)]))),digest=[...new Uint8Array(await crypto.subtle.digest('SHA-256',bytes))].map(n=>n.toString(16).padStart(2,'0')).join('');sourceLease.assertWriter(fence);valid=digest===complete.digest}
    if(!valid){recovery={fence,repository,intent:{phase:'unknown',operationId:selected?.operationId}};phase='recovery';notify();return pendingReceipt()}
    storage.removeItem(workspaceRestoreMarker);phase='ready';notify();
   }return null}recovery={fence,repository,intent};phase='recovery';notify();return pendingReceipt();
 }

 function pendingReceipt(){return recovery?{operationId:recovery.intent?.operationId,phase:recovery.intent?.phase}:null}
 function canRecover(){try{if(!recovery||!['prepared','mail-committed'].includes(recovery.intent?.phase)||closed||operation)return false;sourceLease.assertWriter(recovery.fence);return sourceLease.status().kind==='idb'}catch{return false}}
 async function recover({id,isCurrent}){
  if(operation||!['recovery','startup-locked'].includes(phase)||typeof isCurrent!=='function')throw fail('workspace-recovery','No workspace recovery is ready');
  await inspectRecovery();if(!recovery||recovery.intent?.operationId!==id||!canRecover())throw fail('workspace-recovery','No matching current-source recovery intent');const own=recovery,currentDriver=getDriver();phase='recovering';pause=provider.pause();notify();
  const check=()=>{if(getDriver()!==currentDriver||sourceLease.status().kind!=='idb'||isCurrent()!==true)throw fail('conflict','Workspace recovery changed');sourceLease.assertWriter(own.fence);return true};
  const task=(async()=>{try{provider.abortRequests();await provider.settleRequests();check();const intent=await own.repository.readWorkspaceRestore(),actual=await own.repository.unifiedStatus(),before=intent?.phase==='prepared',after=intent?.phase==='mail-committed';
   if(intent?.operationId!==id||(!before&&!after)||actual.authority?.state!=='active'||actual.authority.stageId!==intent.fence?.activationId||actual.head!==(before?intent.fence.head:intent.committedHead)||actual.journalEpoch!==(before?intent.fence.journalEpoch:intent.committedJournalEpoch)||actual.registryRevision!==intent.fence.registryRevision+(after?1:0))throw fail('workspace-recovery','Workspace intent does not match the actual source metadata');
   check();valuesCurrent(intent.workspace,0,true);if(before)await rollback(intent.workspace,check);else{for(const row of intent.workspace){check();const value=storage.getItem(row.key);if(value!==row.before&&value!==row.after)throw fail('workspace-recovery','Workspace changed during recovery');writeValue(row,row.after)}check();valuesCurrent(intent.workspace,intent.workspace.length)}
   await own.repository.finishWorkspaceRestore({id,expectedActivationId:actual.authority.stageId,rollback:before,assertCurrent:check});recovery=null;phase='restart-required';pause.commit();notify();return{recovered:true,rollback:before,restartRequired:true};
  }catch(error){phase='recovery';pause.commit();notify();throw error}finally{operation=null;notify()}})();operation=task;return task;
 }

 function adopt(driver){const receipt=driver.readWorkspaceRestoreSnapshot?.();if(receipt){phase=receipt.phase==='restart-required'?'restart-required':'recovery';notify();return true}if(phase==='startup-locked'){phase='recovery';notify();return true}return false}
 return Object.freeze({run,recover,inspectRecovery,pendingReceipt,canRecover,adopt,status,assertStorageWrite,assertPreparationCurrent(){capture('workspace.import');return true},assertCloseReady(){if(operation)throw fail('workspace-busy','Finish or cancel the workspace import before closing')},cancel(){controller?.abort();return operation?.catch(()=>{})||Promise.resolve()},async close(){closed=true;controller?.abort();await operation?.catch(()=>{})}});
}
