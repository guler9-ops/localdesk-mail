import {createMailStorageCoordinator} from '../mail-idb-repository/MailStorageCoordinator.mjs';
export function createNormalDraftDriver({repository,readLegacy}){
 const coordinator=createMailStorageCoordinator({repository,readLegacy});let state=null,busy=false,recoveries=[],registry=null,activationId=null,sweepSnapshot=null,reconcileSnapshot=null,followupSnapshot=null,workspaceRestore=null,workspaceRestartRequired=false,categoryRename=null;
 const idleWaiters=new Set(),snapshots=new WeakMap();
 function endWrite(){busy=false;for(const resolve of idleWaiters)resolve();idleWaiters.clear();}
 async function whenIdle(){await journal.catch(()=>{});if(busy)await new Promise(resolve=>idleWaiters.add(resolve));}
 const clone=v=>JSON.parse(JSON.stringify(v)),fail=(code,message)=>Object.assign(new Error(message),{code});
 async function initialize(options){state=null;const loaded=await coordinator.start(options);if(loaded.mode!=='repository')throw fail('not-ready','Explicit migration required');recoveries=await repository.listRecovery();registry=await repository.getFolderRegistry();sweepSnapshot=typeof repository.readSenderSweeps==='function'?await repository.readSenderSweeps():null;reconcileSnapshot=await repository.readFastmailReconciliation();followupSnapshot=await repository.readFastmailFollowup();workspaceRestore=await repository.readWorkspaceRestore();categoryRename=await repository.readCategoryRename();await repository.list({limit:1,expectedHead:loaded.head});state=loaded;return readSnapshot();}
 function immutable(value){
  if(!value||typeof value!=='object')return value;
  for(const key of Object.keys(value))value[key]=immutable(value[key]);
  const deny=()=>{throw fail('unsupported','Maildaten dürfen nur durch einen freigegebenen Speicherbefehl geändert werden.');};
  return new Proxy(value,{set:deny,deleteProperty:deny,defineProperty:deny,setPrototypeOf:deny});
 }
 function readSnapshot(){if(!state)throw fail('not-ready','Mail snapshot unavailable');let snapshot=snapshots.get(state);if(!snapshot){snapshot=immutable(clone(state.records.map(r=>r.message)));snapshots.set(state,snapshot);}return snapshot;}
 async function reload(){state=null;const loaded=await coordinator.reload();recoveries=await repository.listRecovery();registry=await repository.getFolderRegistry();sweepSnapshot=typeof repository.readSenderSweeps==='function'?await repository.readSenderSweeps():null;reconcileSnapshot=await repository.readFastmailReconciliation();followupSnapshot=await repository.readFastmailFollowup();workspaceRestore=await repository.readWorkspaceRestore();categoryRename=await repository.readCategoryRename();await repository.list({limit:1,expectedHead:loaded.head});state=loaded;return readSnapshot();}
 async function commitDraft({next,recoverable,intent}){
  if(busy)throw fail('busy','Draft write in progress');if(!state)throw fail('not-ready','Load mail first');
  if(intent?.kind!=='draft'||recoverable!==undefined)throw fail('unsupported','Only one normal draft write supported');
  const id=intent.recordId,current=state.records.find(r=>r.message.id===id),record=next.find(m=>m.id===id);
  if(!record||record.folder!=='Entwürfe'||record.recoverableAt!=null||current&&current.message.folder!=='Entwürfe')throw fail('unsupported','Not an active draft');
  const active=state.records.filter(r=>r.message.recoverableAt==null&&r.message.id!==id);
  if(new Set(next.map(m=>m.id)).size!==next.length||next.length!==active.length+1||active.some(r=>JSON.stringify(r.message)!==JSON.stringify(next.find(m=>m.id===r.message.id))))throw fail('unsupported','Other mail changes must not share a draft commit');
  const frozen=clone(record),expectedActivationId=activationId;busy=true;
  try{await repository.commit({message:frozen,expectedRevision:current?.revision||0,recovery:intent.recovery,expectedActivationId,...(intent.assertCurrent?{assertCurrent:intent.assertCurrent}:{})});state=null;
   try{await reload();}catch(cause){throw Object.assign(fail('reload-failed','Draft saved; reload required'),{durable:true,cause});}
   return {messages:readSnapshot().filter(m=>m.recoverableAt==null)};
  }finally{endWrite();}
 }
 let journal=Promise.resolve();
 function queue(operation){const result=journal.catch(()=>{}).then(operation);journal=result;return result;}
 async function refreshRecovery(){recoveries=await repository.listRecovery();}
 function putRecovery(input){const frozen={...input,message:clone(input.message),expectedActivationId:activationId};return queue(async()=>{const result=await repository.putRecovery(frozen);await refreshRecovery();return result;});}
 function retireRecovery(input){const frozen={...input,expectedActivationId:activationId};return queue(async()=>{const result=await repository.retireRecovery(frozen);await refreshRecovery();return result;});}
 function readRecoverySnapshot(){return clone(recoveries.map(r=>r.message));}
 function recoveryGeneration(id){return recoveries.find(r=>r.message.id===id)?.generation||0;}
 async function changeDraftTrash({message,operationId,restoring=false,assertCurrent,allowImported=false}){
  if(!state)throw fail('not-ready','Load mail first');if(busy)throw fail('busy','Mail change in progress');
  const current=state.records.find(r=>r.message.id===message.id);
  if(!current||JSON.stringify(current.message)!==JSON.stringify(message))throw fail('conflict','Displayed draft changed');
  const head=state.head;busy=true;
  try{
   let result;
   if(restoring){const tombstone=await repository.getDraftTombstone(message.id);
    result=await repository.restoreDraft({id:message.id,operationId:operationId||tombstone?.operationId,expectedHead:head,...(assertCurrent?{assertCurrent}:{}),...(allowImported?{allowImported:true,expectedRevision:current.revision}:{})});
   }else result=await repository.deleteDraft({id:message.id,expectedRevision:current.revision,expectedHead:head,operationId,...(assertCurrent?{assertCurrent}:{})});
   state=null;
   try{await reload();}catch(cause){throw Object.assign(fail('reload-failed','Change saved; reload required'),{durable:true,cause});}
   return {...result,messages:readSnapshot().filter(m=>m.recoverableAt==null)};
  }finally{endWrite();}
 }
 async function changeMetadata({updates,operationId,undoOperation,assertCurrent}){
  if(!state)throw fail('not-ready','Load mail first');if(busy)throw fail('busy','Mail change in progress');const head=state.head;
  const changes=[];
  if(!undoOperation)for(const {message,patch}of updates||[]){const current=state.records.find(r=>r.message.id===message.id);
   if(!current||JSON.stringify(current.message)!==JSON.stringify(message))throw fail('conflict','Displayed mail changed');changes.push({id:message.id,expectedRevision:current.revision,patch:clone(patch)});
  }
  busy=true;
  try{const result=undoOperation?await repository.undoMetadata({operationId:undoOperation,expectedHead:head,...(assertCurrent?{assertCurrent}:{})}):await repository.patchMetadata({operationId,expectedHead:head,changes,...(assertCurrent?{assertCurrent}:{})});state=null;
   try{await reload();}catch(cause){throw Object.assign(fail('reload-failed','Change saved; reload required'),{durable:true,cause});}
   return {...result,messages:readSnapshot().filter(m=>m.recoverableAt==null)};
  }finally{endWrite();}
 }
 async function changeLocalTransfer({updates,operationId,undoOperation,assertCurrent}){
  if(!state)throw fail('not-ready','Load mail first');if(busy)throw fail('busy','Mail change in progress');const head=state.head,changes=[];
  if(!undoOperation)for(const {message,target,copyId,binding}of updates||[]){const current=state.records.find(r=>r.message.id===message.id);
   if(!current||JSON.stringify(current.message)!==JSON.stringify(message)||binding&&(binding.revision!==current.revision||binding.head!==head))throw fail('conflict','Displayed mail changed');changes.push({id:message.id,expectedRevision:current.revision,target,...(copyId!==undefined?{copyId}:{})});
  }
  busy=true;
  try{const result=undoOperation?await repository.undoLocalTransfer({operationId:undoOperation,expectedHead:head,expectedRegistryRevision:registry?.revision,...(assertCurrent?{assertCurrent}:{})}):await repository.transferLocal({operationId,expectedHead:head,expectedRegistryRevision:registry?.revision,changes,...(assertCurrent?{assertCurrent}:{})});state=null;
   try{await reload();}catch(cause){throw Object.assign(fail('reload-failed','Change saved; reload required'),{durable:true,cause});}
   return {...result,messages:readSnapshot().filter(m=>m.recoverableAt==null)};
  }finally{endWrite();}
 }
 function readFolderSnapshot(){return registry?clone(registry):null;}
 function folderBinding(){if(!state||!registry)throw fail('not-ready','Folder registry must be explicitly initialized');return {head:state.head,revision:registry.revision};}
 async function initializeFolders({config,allowMigration=false}){
  if(!allowMigration)throw fail('confirmation','Explicit folder migration required');if(busy||!state)throw fail('busy','Load mail first');busy=true;
  try{const stage=await repository.stageFolderRegistry(config);await repository.activateFolderRegistry({id:stage.id,expectedHead:state.head});state=null;
   try{await reload();}catch(cause){throw Object.assign(fail('reload-failed','Registry saved; reload required'),{durable:true,cause});}
   return {messages:readSnapshot().filter(m=>m.recoverableAt==null),registry:readFolderSnapshot()};}finally{endWrite();}
 }
 async function changeFolders({command,operationId,binding,undoOperation,assertCurrent}){
  if(!state||!registry)throw fail('not-ready','Initialize folder registry first');if(busy)throw fail('busy','Mail change in progress');
  if(binding&&(binding.head!==state.head||binding.revision!==registry.revision))throw fail('conflict','Folder dialog is stale');
  const args={operationId:undoOperation||operationId,expectedHead:state.head,expectedRegistryRevision:registry.revision};busy=true;
  try{const result=undoOperation?await repository.undoFolderRegistry(args):await repository.changeFolderRegistry({...args,command,...(assertCurrent?{assertCurrent}:{})});state=null;
   try{await reload();}catch(cause){throw Object.assign(fail('reload-failed','Folder change saved; reload required'),{durable:true,cause});}
   return {...result,messages:readSnapshot().filter(m=>m.recoverableAt==null),registry:readFolderSnapshot()};
  }finally{endWrite();}
 }
 function readSenderSweepSnapshot(){if(!state)throw fail('not-ready','Load mail first');return sweepSnapshot?clone(sweepSnapshot):null;}
 async function senderSweepWrite(operation){
  if(!state||!registry)throw fail('not-ready','Initialize folder registry first');if(busy)throw fail('busy','Mail change in progress');
  const context={expectedHead:state.head,expectedRegistryRevision:registry.revision,expectedActivationId:activationId,expectedRevision:sweepSnapshot?.revision};busy=true;
  try{const result=await operation(context);state=null;
   try{await reload();}catch(cause){throw Object.assign(fail('reload-failed','Sender cleanup saved; reload required'),{durable:true,cause});}
   return {...result,messages:readSnapshot().filter(m=>m.recoverableAt==null),sweeps:readSenderSweepSnapshot()};
  }finally{endWrite();}
 }
 function initializeSenderSweeps(input){const frozen=clone(input);return senderSweepWrite(context=>repository.initializeSenderSweeps({...context,state:frozen}));}
 function changeSenderSweeps(input){if(!sweepSnapshot)throw fail('not-ready','Initialize sender cleanup rules first');const frozen=clone(input);return senderSweepWrite(context=>repository.changeSenderSweeps({...context,state:frozen}));}
 function runSenderSweep({policy,changes,now,automatic=false}){
  if(!sweepSnapshot||!state)throw fail('not-ready','Initialize sender cleanup rules first');
  const current=sweepSnapshot.state.policies.find(p=>p.id===policy?.id);if(!current||JSON.stringify(current)!==JSON.stringify(policy))throw fail('conflict','Displayed sender cleanup policy changed');
  const frozen=clone(policy),rows=[];for(const change of changes||[]){const row=state.records.find(r=>r.message.id===change.id);if(!row||JSON.stringify(row.message)!==JSON.stringify(change.before))throw fail('conflict','Displayed sender cleanup message changed');rows.push({id:row.message.id,expectedRevision:row.revision});}
  const operationId=globalThis.crypto.randomUUID();return senderSweepWrite(context=>repository.runSenderSweep({...context,operationId,policyId:frozen.id,policy:frozen,changes:rows,now,automatic}));
 }
 function undoSenderSweep(operationId){if(!sweepSnapshot?.undo||sweepSnapshot.undo.operationId!==operationId)throw fail('conflict','Sender cleanup undo changed');return senderSweepWrite(context=>repository.undoSenderSweep({...context,operationId}));}

 function readFastmailFollowupSnapshot(){if(!state)throw fail('not-ready','Load mail first');return followupSnapshot?clone(followupSnapshot):null;}
 async function fastmailFollowupWrite(operation){
  if(!state||!registry)throw fail('not-ready','Initialize mail first');if(busy)throw fail('busy','Mail change in progress');const context={expectedHead:state.head,expectedRegistryRevision:registry.revision,expectedActivationId:activationId};busy=true;
  try{const result=await operation(context);state=null;try{await reload()}catch(cause){throw Object.assign(fail('reload-failed','Shared follow-up saved; reload required'),{durable:true,cause})}return{...result,messages:readSnapshot().filter(m=>m.recoverableAt==null),followup:readFastmailFollowupSnapshot()}}finally{endWrite()}
 }
 function changeFastmailFollowup({commands,operationId,assertCurrent}){if(!state)throw fail('not-ready','Load mail first');const all=clone(state.records.map(r=>r.message)),captured=[all.filter(v=>v.recoverableAt==null),all.filter(v=>v.recoverableAt!=null)],frozen=clone(commands);return fastmailFollowupWrite(context=>repository.changeFastmailFollowup({...context,captured,commands:frozen,operationId,assertCurrent}));}
 function undoFastmailFollowup({operationId,assertCurrent}){return fastmailFollowupWrite(context=>repository.undoFastmailFollowup({...context,operationId,assertCurrent}));}

 function readFastmailReconciliationSnapshot(){if(!state)throw fail('not-ready','Load mail first');return reconcileSnapshot?clone(reconcileSnapshot):null;}
 async function fastmailReconciliationWrite(operation){
  if(!state||!registry)throw fail('not-ready','Initialize folder registry first');if(busy)throw fail('busy','Mail change in progress');
  const context={expectedHead:state.head,expectedRegistryRevision:registry.revision,expectedActivationId:activationId};busy=true;
  try{const result=await operation(context);state=null;
   try{await reload()}catch(cause){throw Object.assign(fail('reload-failed','Local reconciliation saved; reload required'),{durable:true,cause})}
   return {...result,messages:readSnapshot().filter(m=>m.recoverableAt==null),reconciliation:readFastmailReconciliationSnapshot()};
  }finally{endWrite()}
 }
 function reconcileFastmailViews({captured,anchorId,tupleId,operationId,assertCurrent}){const frozen=clone({captured,anchorId,tupleId,operationId});return fastmailReconciliationWrite(context=>repository.reconcileFastmailViews({...frozen,...context,assertCurrent}));}
 function undoFastmailReconciliation({operationId,assertCurrent}){return fastmailReconciliationWrite(context=>repository.undoFastmailReconciliation({...context,operationId,assertCurrent}));}

 async function sendWrite(operation){
  if(!state||!registry)throw fail('not-ready','Load active mail before sending');if(busy)throw fail('busy','Mail change in progress');busy=true;
  try{const result=await operation();state=null;try{await reload()}catch(cause){throw Object.assign(fail('reload-failed','Delivery state saved; reload required'),{durable:true,cause})}return {...result,messages:readSnapshot().filter(r=>r.recoverableAt==null)}}finally{endWrite()}
 }
 function commitMailSend({next,recoverable,intent}){
  if(!state||recoverable!==undefined||intent?.kind!=='send'||typeof intent.assertCurrent!=='function')throw fail('unsupported','Explicit single send transition required');
  const rows=state.records.filter(r=>r.message.recoverableAt==null),id=intent.recordId,main=next.find(r=>r.id===id);if(!main||new Set(next.map(r=>r.id)).size!==next.length)throw fail('validation','Invalid outbox snapshot');
  const allowed=new Set([id,'received-'+id]),updates=[];
  for(const row of rows)if(!allowed.has(row.message.id)&&JSON.stringify(row.message)!==JSON.stringify(next.find(r=>r.id===row.message.id)))throw fail('unsupported','Other mail must not share send commit');
  if(rows.some(row=>!next.some(r=>r.id===row.message.id)))throw fail('unsupported','A send commit cannot remove other mail');
  for(const value of next){const prior=rows.find(r=>r.message.id===value.id);if(prior&&JSON.stringify(prior.message)===JSON.stringify(value))continue;if(!allowed.has(value.id))throw fail('unsupported','Unexpected send copy');updates.push({message:clone(value),expectedRevision:prior?.revision||0,copy:value.id!==id});}
  if(!updates.some(r=>!r.copy))throw fail('validation','Send transition did not change its target');
  const input={updates,expectedHead:state.head,expectedActivationId:activationId,assertCurrent:intent.assertCurrent,...(intent.recovery?{recovery:clone(intent.recovery)}:{})};return sendWrite(()=>repository.commitMailSendRecords(input));
 }
 function claimMailSend({message,attemptId,assertCurrent}){
  if(!state||typeof assertCurrent!=='function'||assertCurrent()!==true)throw fail('conflict','Original send context changed');const prior=state.records.find(r=>r.message.id===message.id);if(message.folder!=='Postausgang'||message.recoverableAt!=null||prior&&!['Entwürfe','Postausgang'].includes(prior.message.folder))throw fail('unsupported','Only draft or outbox delivery can be claimed');
  const input={message:clone(message),attemptId,expectedRevision:prior?.revision||0,expectedActivationId:activationId};return sendWrite(async()=>{if(assertCurrent()!==true)throw fail('conflict','Original send context changed');return repository.claim(input)});
 }
 function resolveMailSend({attemptId,messageId,state:deliveryState,record,reason,assertCurrent}){
  if(!state||typeof assertCurrent!=='function')throw fail('not-ready','Load original delivery claim first');const current=state.records.find(r=>r.message.id===(messageId||record?.id));if(!current)throw fail('missing','Original delivery claim is not present');const input={attemptId,expectedRevision:current.revision,state:deliveryState,...(record?{record:clone(record)}:{}),reason,expectedActivationId:activationId,assertCurrent};return sendWrite(()=>repository.resolveMailSendAttempt(input));
 }

 async function applyReceivedMail({next,retained,source,accountSource,assertCurrent}){
  if(!state||!registry)throw fail('not-ready','Load current mail and folders first');if(busy)throw fail('busy','A mail write is already running');if(typeof assertCurrent!=='function'||assertCurrent()!==true)throw fail('conflict','Original receive context changed');
  if(!Array.isArray(next)||!Array.isArray(retained))throw fail('validation','Complete receive projection required');
  const all=clone([...next,...retained]);if(new Set(all.map(m=>m?.id)).size!==all.length)throw fail('validation','Duplicate receive projection');const ids=new Set(all.map(m=>m.id)),current=new Map(state.records.map(row=>[row.message.id,row]));if(state.records.some(row=>!ids.has(row.message.id)))throw fail('unsupported','Receive must preserve existing messages');
  const changes=all.flatMap(message=>{const previous=current.get(message.id);if(!previous&&state.records.some(row=>row.message.remoteSource===message.remoteSource&&row.message.remoteUid===message.remoteUid&&(row.message.remoteAccountSource||row.message.remoteSource)===accountSource))throw fail('conflict','Received UID already exists');return previous&&JSON.stringify(previous.message)===JSON.stringify(message)?[]:[{message,expectedRevision:previous?.revision||0}]});
  const expectedHead=state.head,expectedRegistryRevision=registry.revision,expectedActivationId=activationId;busy=true;
  try{const result=await repository.applyReceiveBatch({accountSource,source,changes,expectedHead,expectedRegistryRevision,expectedActivationId,assertCurrent});state=null;try{await reload()}catch(cause){throw Object.assign(fail('reload-failed','Received mail saved; reload required'),{durable:true,cause})}return{...result,messages:readSnapshot().filter(m=>m.recoverableAt==null)}}finally{endWrite()}
 }
 async function apiMetadataWrite(operation){if(!state)throw fail('not-ready','Load mail first');if(busy)throw fail('busy','Mail write in progress');busy=true;try{const result=await operation();state=null;try{await reload()}catch(cause){throw Object.assign(fail('reload-failed','API change saved; reload required'),{durable:true,cause})}return{...result,messages:readSnapshot().filter(m=>m.recoverableAt==null)}}finally{endWrite()}}
 function changeMailCategories({updates,allowedNames,operationId,assertCurrent}){if(!state)throw fail('not-ready','Load mail first');const changes=(updates||[]).map(({message,categories})=>{const current=state.records.find(r=>r.message.id===message.id);if(!current||JSON.stringify(current.message)!==JSON.stringify(message))throw fail('conflict','Category target changed');return{id:message.id,expectedRevision:current.revision,categories:clone(categories)}}),args={changes,allowedNames:clone(allowedNames),operationId,assertCurrent,expectedHead:state.head,expectedActivationId:activationId};return apiMetadataWrite(()=>repository.patchMailCategories(args))}
 function changeMailSnooze({message,until,assertCurrent}){if(!state)throw fail('not-ready','Load mail first');const current=state.records.find(r=>r.message.id===message.id);if(!current||JSON.stringify(current.message)!==JSON.stringify(message))throw fail('conflict','Snooze target changed');const args={id:message.id,expectedRevision:current.revision,expectedHead:state.head,expectedActivationId:activationId,until,assertCurrent};return apiMetadataWrite(()=>repository.changeMailSnooze(args))}

 function fileCalendarReplies({updates,assertCurrent}){if(!state)throw fail('not-ready','Load mail first');const changes=(updates||[]).map(({message,receipt})=>{const current=state.records.find(r=>r.message.id===message.id);if(!current||JSON.stringify(current.message)!==JSON.stringify(message))throw fail('conflict','Original reply changed');return{id:message.id,expectedRevision:current.revision,receipt}}),args={changes,assertCurrent,expectedHead:state.head,expectedActivationId:activationId};return apiMetadataWrite(()=>repository.fileCalendarReplies(args))}
 function readWorkspaceRestoreSnapshot(){return workspaceRestore?clone(workspaceRestore):workspaceRestartRequired?{phase:'restart-required'}:null}
 async function restoreWorkspace({id,mail,registry:config,workspace,assertCurrent,assertSource,applyNonMail,rollbackNonMail,signal}){
  await whenIdle();if(!state||busy||workspaceRestore||workspaceRestartRequired)throw fail('not-ready','Workspace restoration is not ready');
  if([assertCurrent,assertSource,applyNonMail,rollbackNonMail].some(fn=>typeof fn!=='function'))throw fail('integration','Original workspace restore hooks required');
  const check=()=>{signal?.throwIfAborted();if(assertCurrent()!==true||assertSource()!==true)throw fail('conflict','The original workspace restore changed');return true},sourceCheck=()=>{if(assertSource()!==true)throw fail('conflict','The original workspace source changed');return true};
  busy=true;let staged=false,committed=false;
  try{check();const fence=await repository.startupFence();if(fence.head!==state.head||fence.registryRevision!==registry?.revision||fence.activationId!==activationId)throw fail('conflict','Workspace snapshot changed');
   await repository.beginWorkspaceRestore({id,mail,registry:config,workspace,fence,assertCurrent:check});staged=true;workspaceRestore=await repository.readWorkspaceRestore();check();await applyNonMail(clone(workspace),check);check();
   await repository.commitWorkspaceRestore({id,expectedActivationId:activationId,assertCurrent:check});committed=true;workspaceRestore=await repository.readWorkspaceRestore();check();
   await repository.finishWorkspaceRestore({id,expectedActivationId:activationId,assertCurrent:check});workspaceRestore=null;workspaceRestartRequired=true;state=null;await reload();
   return{restored:true,restartRequired:true,messages:readSnapshot().filter(row=>row.recoverableAt==null),registry:readFolderSnapshot()};
  }catch(error){
   if(staged&&!committed){try{sourceCheck();await rollbackNonMail(clone(workspace),sourceCheck);await repository.finishWorkspaceRestore({id,expectedActivationId:activationId,rollback:true,assertCurrent:sourceCheck});workspaceRestore=null;}catch(recovery){workspaceRestartRequired=true;error.workspaceRecoveryRequired=true;error.recoveryMessage=recovery.message;}}
   if(committed){workspaceRestartRequired=true;error.durable=true;error.workspaceRecoveryRequired=true;}
   if(staged&&workspaceRestore)try{workspaceRestore=await repository.readWorkspaceRestore()}catch{}
   throw error;
  }finally{endWrite();}
 }

 function readCategoryRenameSnapshot(){return categoryRename?clone(categoryRename):null}
 async function categoryCommand(input,recovering=false){
  await whenIdle();if(!state||busy||workspaceRestore||workspaceRestartRequired)throw fail('not-ready','Category operation unavailable');if([input.assertCurrent,input.applyLocal,input.assertLocal].some(f=>typeof f!=='function'))throw fail('integration','Original category callbacks required');busy=true;let finished=false,workspace;
  const check=()=>{if(input.assertCurrent()!==true)throw fail('conflict','The category form changed');return true};
  try{check();if(!recovering){if(categoryRename)throw fail('category-recovery','Category recovery pending');const fence=await repository.startupFence();if(fence.head!==state.head||fence.registryRevision!==registry?.revision||fence.activationId!==activationId)throw fail('conflict','Mail changed before category rename');categoryRename=await repository.beginCategoryRename({id:input.id,from:input.from,to:input.to,workspace:input.workspace,fence,assertCurrent:check})}
   else{categoryRename=await repository.readCategoryRename();if(categoryRename?.operationId!==input.id)throw fail('category-recovery','The category intent changed')}
   workspace=clone(categoryRename.workspace);check();if(input.rollback&&categoryRename.phase!=='prepared')throw fail('category-recovery','Committed category changes cannot be rolled back');await input.applyLocal(clone(categoryRename.workspace),check);check();input.assertLocal(clone(categoryRename.workspace));
   if(!input.rollback&&categoryRename.phase==='prepared')categoryRename=await repository.commitCategoryRename({id:input.id,expectedActivationId:activationId,assertCurrent:check});check();input.assertLocal(clone(categoryRename.workspace));await repository.finishCategoryRename({id:input.id,expectedActivationId:activationId,rollback:!!input.rollback,assertCurrent:()=>check()&&input.assertLocal(clone(categoryRename.workspace))===true});finished=true;categoryRename=null;check();input.assertLocal(workspace);state=null;
   try{await reload();check();input.assertLocal(workspace)}catch(cause){throw Object.assign(fail('reload-failed','Category change saved; reload required'),{durable:true,cause})}if(recovering){categoryRename={phase:'restart-required',operationId:input.id};return{finished:true,rollback:!!input.rollback,restartRequired:true}}return{finished:true,rollback:false,messages:readSnapshot().filter(m=>m.recoverableAt==null)};
  }catch(error){try{categoryRename=await repository.readCategoryRename()}catch{}if(finished){categoryRename={phase:'restart-required',operationId:input.id};error.durable=true;}throw error}finally{endWrite()}
 }
 const renameCategory=input=>categoryCommand(input),recoverCategoryRename=input=>categoryCommand(input,true);
 const capabilities=Object.freeze(['calendar.davEdit','calendar.googleEdit','calendar.googleCreate','calendar.davCreate','mail.categoryRename','workspace.import','calendar.mail','calendar.availability','calendar.availabilityApi','calendar.googleRead','calendar.targetsRead','mail.accountSetup','mail.api','mail.sync','mail.receive','mail.receiveRules','mail.send','mail.schedule','mail.fastmailReconcile','mail.senderSweep','mail.read','mail.flags','mail.localTransfer','mail.folderRegistry','draft.write','draft.recovery','draft.trash','draft.restore']);
 function bindingFor(id){if(!state)throw fail('not-ready','Load mail first');const row=state.records.find(r=>r.message.id===id);if(!row)throw fail('conflict','Message missing');return {revision:row.revision,head:state.head};}
 async function adoptStartupSnapshot(snapshot,{hydrateRecord,hydrateRecords,isCurrent}){
  if(busy)throw fail('busy','Await active driver writes before binding');if(typeof hydrateRecord!=='function'||typeof isCurrent!=='function'||snapshot?.receipt?.state!=='active')throw fail('integration','Verified startup snapshot and hydration tools required');
  busy=true;state=null;
  try{const records=[];const append=(full,original)=>{if(!full||full.message?.id!==original.message.id||full.revision!==original.revision)throw fail('conflict','Startup record changed');records.push(clone(full));};
   async function loadPage(page){if(!await isCurrent())throw fail('conflict','Startup fence changed before hydration');if(typeof hydrateRecords!=='function'){for(const original of page)append(await hydrateRecord(original.message.id),original);return;}
    let values;try{values=await hydrateRecords(page.map(row=>row.message.id));}catch(error){if(error.code!=='batch-limit')throw error;if(page.length===1){append(await hydrateRecord(page[0].message.id),page[0]);return;}const middle=Math.ceil(page.length/2);await loadPage(page.slice(0,middle));await loadPage(page.slice(middle));return;}
    if(!Array.isArray(values)||values.length!==page.length)throw fail('conflict','Incomplete startup hydration page');for(let i=0;i<page.length;i++)append(values[i],page[i]);}
   for(let i=0;i<snapshot.records.length;i+=64)await loadPage(snapshot.records.slice(i,i+64));
   if(!await isCurrent())throw fail('conflict','Startup fence changed before driver binding');
   recoveries=clone(snapshot.recoveries);registry=clone(snapshot.registry);sweepSnapshot=typeof repository.readSenderSweeps==='function'?await repository.readSenderSweeps():null;reconcileSnapshot=await repository.readFastmailReconciliation();followupSnapshot=await repository.readFastmailFollowup();workspaceRestore=await repository.readWorkspaceRestore();categoryRename=await repository.readCategoryRename();if(!await isCurrent())throw fail('conflict','Startup fence changed while loading sender rules');activationId=snapshot.fence.activationId;state={head:snapshot.fence.head,records};return readSnapshot();
  }finally{endWrite();}
 }
 return {renameCategory,recoverCategoryRename,readCategoryRenameSnapshot,restoreWorkspace,readWorkspaceRestoreSnapshot,fileCalendarReplies,changeMailCategories,changeMailSnooze,applyReceivedMail,commitMailSend,claimMailSend,resolveMailSend,readFastmailFollowupSnapshot,changeFastmailFollowup,undoFastmailFollowup,readFastmailReconciliationSnapshot,reconcileFastmailViews,undoFastmailReconciliation,readSenderSweepSnapshot,initializeSenderSweeps,changeSenderSweeps,runSenderSweep,undoSenderSweep,initialize,reload,readSnapshot,commitDraft,putRecovery,retireRecovery,readRecoverySnapshot,recoveryGeneration,changeDraftTrash,changeMetadata,changeLocalTransfer,bindingFor,readFolderSnapshot,folderBinding,initializeFolders,changeFolders,whenIdle,adoptStartupSnapshot,allows:capability=>(!workspaceRestore&&!workspaceRestartRequired&&(!categoryRename||capability==='mail.categoryRename')&&capabilities.includes(capability))&&(!['mail.send','mail.schedule','mail.fastmailReconcile','mail.senderSweep','mail.localTransfer','mail.folderRegistry'].includes(capability)||!!registry)};
}
