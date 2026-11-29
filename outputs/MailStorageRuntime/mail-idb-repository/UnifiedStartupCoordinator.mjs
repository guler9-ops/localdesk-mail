import {canonicalJSON} from './UnifiedSnapshot.mjs';
const error=(code,message)=>Object.assign(new Error(message),{code});
function freezeSnapshot(value){if(value&&typeof value==='object'){for(const child of Object.values(value))freezeSnapshot(child);Object.freeze(value);}return value;}

export function createUnifiedStartupCoordinator({repository,namespace,sourceId,readLegacySnapshot,quiescer,channelFactory,sourceLease,bindSourceWriter,onSnapshot=()=>{},onReady=()=>{},onStale=()=>{},onUnavailable=()=>{},schedule=callback=>setTimeout(callback,0)}){
 if(typeof namespace!=='string'||!/^[A-Za-z0-9_.:-]{1,200}$/.test(namespace)||typeof sourceId!=='string'||!/^[A-Za-z0-9_-]{1,100}$/.test(sourceId))throw error('integration','Opaque namespace and instance sourceId required');
 if(sourceLease&&typeof bindSourceWriter!=='function')throw error('integration','An authoritative epoch-bound writer binder is required');
 let boundSourceWriter=null;
 let mode='idle',snapshot=null,ready=false,channel,unsubscribe,session,prepared,busy=false,closed=false,generation=0,scheduled=false,refreshPromise=Promise.resolve(),everAuthoritative=false,channelHealthy=true,publishing=false,runtimeVerified=false,lastReadGeneration=-1;
 const lifecycleWaiters=new Set();
 const protectedPhase=()=>['prepared','quiescing','activating','rollingback'].includes(mode);
 const activeReceipt=status=>status?.authority?.state==='active';
 function unavailable(cause){ready=false;runtimeVerified=false;if(closed)return {mode:'closed',writable:false};mode='blocked';try{onUnavailable(cause);}catch{}return {mode,writable:false,error:{code:cause.code||'storage',message:cause.message}};}
 function stale(){try{onStale();}catch(cause){channelHealthy=false;unavailable(error('integration','Writer readiness hook failed: '+cause.message));}}
 function queueRefresh(){if(closed||protectedPhase()||busy||scheduled||!channelHealthy)return;scheduled=true;schedule(()=>{scheduled=false;if(closed||protectedPhase()||busy)return;refreshPromise=refreshPromise.catch(()=>{}).then(()=>refresh()).catch(unavailable);});}
 function endLifecycle(){busy=false;for(const resolve of lifecycleWaiters)resolve();lifecycleWaiters.clear();if(generation!==lastReadGeneration&&['active','unmigrated','rolledback'].includes(mode))queueRefresh();}
 function invalidate(){if(closed)return;generation++;ready=false;stale();queueRefresh();}
 function notify(){
  invalidate();try{channel?.postMessage({version:1,type:'invalidate',namespace,source:sourceId});}catch(cause){channelHealthy=false;unavailable(error('coordination','Cross-tab invalidation unavailable: '+cause.message));}
 }
 function openChannel(){
  if(channel)return;if(typeof channelFactory!=='function')throw error('coordination','Cross-tab invalidation channel required before binding');
  channel=channelFactory(namespace);if(!channel||typeof channel.postMessage!=='function')throw error('coordination','Invalid cross-tab channel');
  channel.onmessage=event=>{const value=event.data;if(!value||Array.isArray(value)||Object.keys(value).some(k=>!['version','type','namespace','source'].includes(k))||value.version!==1||value.type!=='invalidate'||value.namespace!==namespace||typeof value.source!=='string'||!/^[A-Za-z0-9_-]{1,100}$/.test(value.source)||value.source===sourceId)return;invalidate();};
  channel.onmessageerror=()=>{channelHealthy=false;unavailable(error('coordination','Invalidation channel failed'));};unsubscribe=repository.subscribeInvalidation(notify);
 }
 async function load(){
  if(closed)return {mode:'closed',writable:false};
  if(!channelHealthy)throw error('coordination','Invalidation channel must be re-established before binding');
  const status=await repository.unifiedStatus();
  if(status.authority)everAuthoritative=true;
  if(!activeReceipt(status)){
   ready=false;snapshot=null;
   if(status.authority?.state==='rolledback'){mode='rolledback';lastReadGeneration=generation;return {mode,writable:false};}
   if(status.head!==0||status.journalEpoch!==0||status.recordsCount||status.recoveryCount||status.registryRevision)throw error('reconciliation','Existing non-unified IDB data requires explicit reconciliation');
   mode='unmigrated';lastReadGeneration=generation;return {mode,writable:false,migrationRequired:true};
  }
  if(!runtimeVerified)throw error('integration','Runtime must be quiesced before authoritative binding');
  for(let attempt=0;attempt<5;attempt++){
   if(closed)return {mode:'closed',writable:false};const observed=generation;
   if(sourceLease&&!sourceLease.status().exclusiveHeld)sourceLease.captureWriter();
   const next=freezeSnapshot(await (sourceLease?.status().exclusiveHeld?sourceLease.captureSource(()=>repository.readStartupSnapshot()):repository.readStartupSnapshot()));
   if(canonicalJSON(await repository.startupFence())!==canonicalJSON(next.fence)||generation!==observed)continue;
   // onSnapshot must publish only after its own awaited blob hydration/readiness work;
   // it may call isCurrent just before binding. No legacy source is supplied here.
   const isCurrent=async()=>{if(closed||generation!==observed)return false;const fence=await repository.startupFence();return !closed&&generation===observed&&canonicalJSON(fence)===canonicalJSON(next.fence);};
   await onSnapshot(next,{isCurrent,hydrateRecord:id=>repository.hydrateStartupRecord(id,next.fence),...(typeof repository.hydrateStartupRecords==='function'?{hydrateRecords:ids=>repository.hydrateStartupRecords(ids,next.fence)}:{})});
   if(!await isCurrent())continue;snapshot=next;mode='active';lastReadGeneration=observed;ready=!sourceLease;
   if(sourceLease&&boundSourceWriter)try{ready=sourceLease.assertWriter(boundSourceWriter)===true}catch{ready=false}
   if(!ready)return {mode,writable:false,pendingSourceAdmission:true,snapshot:next};
   publishing=true;try{await onReady(next);}finally{publishing=false;}return {mode,writable:ready,snapshot:next};
  }
  throw error('conflict','Startup snapshot keeps changing; no writable binding published');
 }
 async function settleSessionAfterFailure(){
  if(!session)return;let status;try{status=await repository.unifiedStatus();}catch{everAuthoritative=true;runtimeVerified=false;await session.finish('blocked');session=null;return;}
  if(status.authority)everAuthoritative=true;
  if(everAuthoritative)await session.finish('blocked');else await session.cancelBeforeActivation();runtimeVerified=false;session=null;
 }
 async function failSession(cause){
  try{await settleSessionAfterFailure();}catch(cleanup){try{cause.cleanupError=cleanup.message;}catch{}}
  return unavailable(cause);
 }
 async function ensureRuntime(status){
  if(!status.authority||runtimeVerified)return false;if(typeof quiescer?.begin!=='function')throw error('integration','Verified runtime quiescer required before binding');
  everAuthoritative=true;mode='quiescing';ready=false;stale();session=quiescer.begin();await session.freeze({authorityState:status.authority.state,purpose:'bind'});runtimeVerified=true;return true;
 }
 async function bindFreshSourceWriter(){
  if(!sourceLease)return;
  let fence;
  try{
   fence=sourceLease.status().admitted?sourceLease.captureWriter():await sourceLease.admit('idb');
   const result=await bindSourceWriter({repository:sourceLease.repositoryFor(fence),writerFence:fence,snapshot});
   if(result?.bound!==true||result.writerFence!==fence||sourceLease.assertWriter(fence)!==true)throw error('integration','Authoritative writer binding was not confirmed');
   boundSourceWriter=fence;
  }catch(cause){boundSourceWriter=null;try{await sourceLease.leave()}catch{}throw cause;}
 }
 async function refresh(){
  if(closed)return {mode:'closed',writable:false};if(busy||protectedPhase())return {mode,writable:false,pending:true};busy=true;
  try{openChannel();if(!channelHealthy)throw error('coordination','Invalidation channel unavailable');const status=await repository.unifiedStatus();const held=await ensureRuntime(status);let result=await load();if(held){await session.finish(result.writable||result.pendingSourceAdmission?'idb':'blocked');session=null;}if(sourceLease&&result.pendingSourceAdmission){await bindFreshSourceWriter();result=await load();}return result;}
  catch(cause){return await failSession(cause);}finally{endLifecycle();}
 }
 async function start(){return refresh();}
 async function prepareMigration({allowMigration=false,chunked=false,onProgress=()=>{},signal,resumeId}={}){
  if(!allowMigration)throw error('confirmation','Explicit unified migration authorization required');if(busy||closed)throw error('busy','Startup operation in progress');openChannel();
  if(typeof quiescer?.begin!=='function'||typeof readLegacySnapshot!=='function')throw error('integration','Verified runtime quiescer and explicit snapshot reader required');
  const status=await repository.unifiedStatus();if(activeReceipt(status))throw error('already-active','Unified authority already exists; legacy source will not be read');
  if(status.authority)everAuthoritative=true;if(!channelHealthy)throw error('coordination','Invalidation channel unavailable');
  const pristine=status.head===0&&status.journalEpoch===0&&!status.authority||status.authority?.state==='rolledback'&&status.head===status.authority.rollbackHead&&status.journalEpoch===status.authority.rollbackJournalEpoch;
  if(!pristine||status.recordsCount||status.recoveryCount||status.registryRevision)throw error('reconciliation','Target requires explicit reconciliation');
  busy=true;mode='quiescing';ready=false;stale();
  try{session=quiescer.begin();await session.freeze({authorityState:status.authority?.state||'none'});runtimeVerified=true;await session.assertExclusive();const source=await (sourceLease?sourceLease.captureSource(readLegacySnapshot):readLegacySnapshot());await session.verifySourceSnapshot(source);if(chunked===true){
    if(typeof repository.stageUnifiedBundlePages!=='function')throw error('integration','Unified paged repository is unavailable');
    prepared=await repository.stageUnifiedBundlePages(source,{...(sourceLease?{sourceLeaseFence:sourceLease.repositoryFence()}:{}),onProgress,signal,resumeId,assertCurrent:()=>session.assertExclusive()});
   }else prepared=await repository.stageUnifiedBundle(source,{...(sourceLease?{sourceLeaseFence:sourceLease.repositoryFence()}:{})});await session.assertExclusive();if(!channelHealthy)throw error('coordination','Invalidation channel failed during preparation');mode='prepared';return {...prepared};}
  catch(cause){await failSession(cause);throw cause;}finally{endLifecycle();}
 }
 async function activateMigration({id,confirm=false}={}){
  if(!confirm)throw error('confirmation','Explicit activation confirmation required');if(busy||mode!=='prepared'||prepared?.id!==id||!session)throw error('conflict','No matching frozen migration proposal');busy=true;mode='activating';
  try{
   if(!channelHealthy)throw error('coordination','Invalidation channel unavailable');await session.assertExclusive();const current=await (sourceLease?sourceLease.captureSource(readLegacySnapshot):readLegacySnapshot());await session.verifySourceSnapshot(current);
   if(await (prepared.paged?repository.fingerprintUnifiedPagedSnapshot(current):repository.fingerprintUnifiedSnapshot(current))!==prepared.sourceHash)throw error('source-changed','Legacy snapshot changed while staged');
   const activate=prepared.paged?repository.activateUnifiedPagedBundle:repository.activateUnifiedBundle;const result=await activate.call(repository,{id,sourceHash:prepared.sourceHash,expectedHead:prepared.baseHead,expectedJournalEpoch:prepared.baseJournalEpoch,...(sourceLease?{sourceLeaseFence:sourceLease.repositoryFence()}:{})});
   everAuthoritative=true;
   let loaded=await load();if(!loaded.writable&&!loaded.pendingSourceAdmission)throw error('authority','Activated data could not be bound');await session.finish('idb');session=null;
   if(sourceLease){await bindFreshSourceWriter();loaded=await load();if(!loaded.writable)throw error('authority','Activated source writer could not be published');}
   prepared=null;return {...loaded,receipt:result.receipt};
  }catch(cause){await failSession(cause);throw Object.assign(cause,{authorityMayBeCommitted:true});}finally{endLifecycle();}
 }
 async function cancelPrepared(){if(busy)throw error('busy','Startup operation in progress');busy=true;try{await settleSessionAfterFailure();prepared=null;mode='idle';return await load();}catch(cause){return await failSession(cause);}finally{endLifecycle();}}
 async function reload(){ready=false;stale();return refresh();}
 async function checkForChanges(){
  if(closed)return {mode:'closed',writable:false};if(busy||protectedPhase())return {mode,writable:false,pending:true};
  if(mode==='active'&&snapshot){try{if(canonicalJSON(await repository.startupFence())===canonicalJSON(snapshot.fence))return {mode,writable:ready,snapshot};}catch{/* Refresh from IDB authority only. */}}
  generation++;ready=false;stale();return refresh();
 }
 async function rollback({confirm=false}={}){
  if(!confirm)throw error('confirmation','Explicit rollback confirmation required');if(busy)throw error('busy','Startup operation in progress');if(typeof quiescer?.begin!=='function')throw error('integration','Verified runtime quiescer required for rollback');busy=true;ready=false;mode='rollingback';stale();
  try{const status=await repository.unifiedStatus();if(!activeReceipt(status))throw error('authority','No active unified authority');everAuthoritative=true;session=quiescer.begin();await session.freeze({authorityState:'active',purpose:'rollback'});runtimeVerified=true;
   await session.assertExclusive();if(sourceLease)await sourceLease.captureSource(()=>repository.readStartupSnapshot());const result=await repository.rollbackUnifiedBundle({id:status.authority.stageId,expectedHead:status.authority.activatedHead,expectedJournalEpoch:status.authority.activatedJournalEpoch,...(sourceLease?{sourceLeaseFence:sourceLease.repositoryFence()}:{})});
   snapshot=null;mode='rolledback';runtimeVerified=false;lastReadGeneration=generation;await session.finish('blocked');session=null;return {mode,writable:false,originals:result.originals};
  }catch(cause){await failSession(cause);throw cause;}finally{endLifecycle();}
 }
 return {start,prepareMigration,activateMigration,cancelPrepared,reload,checkForChanges,rollback,
  current(){return {mode,writable:ready&&!publishing,publishing,snapshot};},
  async whenIdle(){for(let attempt=0;attempt<20;attempt++){if(busy)await new Promise(resolve=>lifecycleWaiters.add(resolve));await new Promise(resolve=>schedule(resolve));const pending=refreshPromise;await pending;if(!scheduled&&!busy&&pending===refreshPromise)return {mode,writable:ready,snapshot};}throw error('busy','Invalidation reload has not settled');},
  async close(){closed=true;ready=false;unsubscribe?.();channel?.close?.();if(session)await settleSessionAfterFailure();if(sourceLease?.status().admitted)await sourceLease.leave();boundSourceWriter=null;mode='closed';}
 };
}
