import{createUnifiedStartupCoordinator}from'./mail-idb-repository/UnifiedStartupCoordinator.mjs';
import{createNormalDraftDriver}from'./mail-normal-async-drafts/NormalDraftDriver.mjs';
import{createCoordinatedDriverBinding}from'./mail-idb-repository/CoordinatedDriverBinding.mjs';
import{canonicalJSON}from'./mail-idb-repository/UnifiedSnapshot.mjs';
const fail=(code,message)=>Object.assign(Error(message),{code});
// Application-owned connection only. This does not implement, certify or replace
// the Native profile/population owner or its mandatory early writer audit.
export function createBrowserMailStorageConnection({sourceLease,quiescer,readLegacySnapshot,namespace,sourceId,channelFactory,assertEarlyRuntime,publish,beginSourcePrepare,abortSourcePrepare,onBlocked=()=>{},onStale=()=>{},onUnavailable=()=>{}}){
 if(!sourceLease||['assertWriter','status','repositoryFor','captureSource'].some(k=>typeof sourceLease[k]!=='function')||!sourceLease.repository||typeof quiescer?.begin!=='function'||typeof readLegacySnapshot!=='function'||typeof assertEarlyRuntime!=='function'||typeof publish!=='function'||typeof beginSourcePrepare!=='function'||typeof abortSourcePrepare!=='function')throw fail('missing-early-owner','The actual early runtime and Native source owner are required');
 if(assertEarlyRuntime()!==true)throw fail('missing-early-owner','The original audited writers were not bound before first use');
 let coordinator,binding,driver,writerFence,pending,closed=false,authoritySeen=false,unsubscribeWriter,nativePreparing=false;
 const listeners=new Set(),notify=()=>{for(const fn of listeners)fn()},unsubscribeAdmin=sourceLease.repository.subscribeInvalidation(notify),coordinatorRepository=new Proxy(sourceLease.repository,{get(target,key){if(key==='subscribeInvalidation')return listener=>{listeners.add(listener);return()=>listeners.delete(listener)};return Reflect.get(target,key)}});
 const abortIfActualLegacy=async()=>{if(!nativePreparing)return;const status=await sourceLease.repository.unifiedStatus();if(status.authority)return;if(sourceLease.status().kind!=='legacy'||sourceLease.assertWriter(sourceLease.captureWriter())!==true)return;await abortSourcePrepare({mode:'legacy',head:status.head,journalEpoch:status.journalEpoch});nativePreparing=false};
 const blockIfAuthoritative=async cause=>{let actual=authoritySeen;try{actual=actual||!!(await sourceLease.repository.unifiedStatus()).authority}catch{actual=true}if(actual)onBlocked(cause)};
 const assertOwner=()=>{if(closed||assertEarlyRuntime()!==true)throw fail('missing-early-owner','The original early runtime is no longer current')};
 coordinator=createUnifiedStartupCoordinator({repository:coordinatorRepository,sourceLease,quiescer,readLegacySnapshot,namespace,sourceId,channelFactory,
  async onSnapshot(snapshot,tools){
   assertOwner();if(snapshot.receipt?.state==='active')authoritySeen=true;pending={snapshot,tools};if(binding){sourceLease.assertWriter(writerFence);await binding.prepareSnapshot(snapshot,tools);if(!await tools.isCurrent())throw fail('conflict','Mail changed during startup binding')}
  },
  async bindSourceWriter({repository,writerFence:nextFence,snapshot}){
   assertOwner();if(!pending||canonicalJSON(pending.snapshot.fence)!==canonicalJSON(snapshot.fence)||!await pending.tools.isCurrent())throw fail('conflict','No current original hydration snapshot');
   // The real writer-cap-bound repository is used by the real driver. Never
   // return bound:true while retaining the administrative/unbound repository.
   unsubscribeWriter?.();unsubscribeWriter=repository.subscribeInvalidation(notify);const nextDriver=createNormalDraftDriver({repository,readLegacy:()=>{throw fail('integration','Active mail storage cannot read split Legacy sources')}}),nextBinding=createCoordinatedDriverBinding({driver:nextDriver,getCoordinator:()=>coordinator});
   await nextBinding.prepareSnapshot(snapshot,pending.tools);assertOwner();if(sourceLease.assertWriter(nextFence)!==true||!await pending.tools.isCurrent())throw fail('conflict','Source writer changed before publication');driver=nextDriver;binding=nextBinding;writerFence=nextFence;return{bound:true,writerFence:nextFence};
  },
  async onReady(snapshot){assertOwner();if(!binding||!driver||sourceLease.assertWriter(writerFence)!==true)throw fail('integration','Actual writer binding is unavailable');const assertCurrent=async()=>{assertOwner();if(sourceLease.assertWriter(writerFence)!==true||!await pending.tools.isCurrent())throw fail('conflict','Actual source binding changed before publication');return true};await assertCurrent();await publish(binding.mailDriver,snapshot,{assertCurrent});},onStale,onUnavailable});
 const state=()=>{const value=coordinator.current();return{mode:value.mode,writable:value.writable===true,publishing:value.publishing===true,activeReceipt:value.snapshot?.receipt?.state==='active',pagedAvailable:['stageUnifiedBundlePages','unifiedPagedProgress','activateUnifiedPagedBundle'].every(name=>typeof sourceLease.repository[name]==='function')}};
 return Object.freeze({
  state,
  async start(){assertOwner();await coordinator.start();if(coordinator.current().mode==='blocked')await blockIfAuthoritative(Error('Actual storage startup is blocked'));return state()},
  async prepare({chunked=true,resumeId,onProgress,signal}={}){assertOwner();if(chunked&&!state().pagedAvailable)throw fail('paged-backend-unavailable','The typed paged Unified backend is not installed');signal?.throwIfAborted();nativePreparing=true;try{await beginSourcePrepare({kind:chunked?'unified-paged-v1':'unified-v1'});assertOwner();signal?.throwIfAborted();return await coordinator.prepareMigration({allowMigration:true,chunked,onProgress,signal,...(resumeId?{resumeId}:{})})}catch(error){try{await abortIfActualLegacy()}catch{}await blockIfAuthoritative(error);throw error}},
  async activate({id,confirm=false}={}){assertOwner();if(confirm!==true)throw fail('confirmation','Explicit activation confirmation is required');try{await coordinator.activateMigration({id,confirm:true});nativePreparing=false;return state()}catch(error){await blockIfAuthoritative(error);throw error}},
  async cancel(){assertOwner();await coordinator.cancelPrepared();await abortIfActualLegacy();return state()},
  async reload(){assertOwner();await coordinator.reload();if(coordinator.current().mode==='blocked')await blockIfAuthoritative(Error('Actual storage reload is blocked'));return state()},
  async close(){if(closed)return;await driver?.whenIdle();await coordinator.whenIdle();closed=true;unsubscribeWriter?.();unsubscribeAdmin();listeners.clear();await coordinator.close()},
 });
}
