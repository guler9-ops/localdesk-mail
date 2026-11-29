import {legacySourceStorageKeys} from './LegacySnapshotReader.mjs';
import {assertSourceFence} from './SourceLeaseJournal.mjs';
const fail=(code,message)=>Object.assign(new Error(message),{code});
const plain=value=>JSON.stringify(value);
const identifier=value=>typeof value==='string'&&/^[A-Za-z0-9_-]{1,160}$/.test(value);
const requiredHost=['identify','assertContext','acquireSeal','assertSeal','clients','pauseClient','flushClient','verifyClient','resumeClient','releaseSeal'];
const requiredParticipant=['pause','flush','verify','isPaused','isQuiesced','assertBuild','observeOwnerFlush','captureCurrent','resume'];
export async function createOriginSourceLease({openRepository,locks,host,context,origin,profileId,buildId,participant,crypto=globalThis.crypto}){
 const parsed=new URL(origin);
 if(parsed.origin!==origin||!['https:','http:'].includes(parsed.protocol)||parsed.protocol==='http:'&&!['localhost','127.0.0.1','[::1]'].includes(parsed.hostname)||!identifier(buildId)||!identifier(profileId))throw fail('unsupported-origin','A secure isolated source origin/profile is required');
 if(typeof openRepository!=='function'||typeof locks?.request!=='function'||!crypto?.subtle||typeof crypto.randomUUID!=='function')throw fail('unsupported-locks','Native Web Locks and cryptographic epochs are required');
 if(!host||requiredHost.some(name=>typeof host[name]!=='function'))throw fail('unsupported-host-seal','A verified native isolated-profile population seal is required');
 if(!participant||requiredParticipant.some(name=>typeof participant[name]!=='function'))throw fail('integration','Audited local participant hooks required');
 const identity=await host.identify(context);
 if(!identity||!identifier(identity.clientId)||!identifier(identity.generation)||identity.origin!==origin||identity.profileId!==profileId||identity.buildId!==buildId)throw fail('unknown-source-client','Native context identity/build/profile is not verified');
 if(participant.assertBuild(buildId)!==true)throw fail('integration','Native source audit build is not verified');
 const bytes=new TextEncoder().encode(plain({origin,profileId,keys:Object.values(legacySourceStorageKeys).sort()}));
 const scopeKey=Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256',bytes)),value=>value.toString(16).padStart(2,'0')).join('');
 const lockName='outlook-origin-source-'+scopeKey,caps=new WeakMap();
 let closed=false,sharedHeld=false,exclusiveHeld=false,initializing=false,sharedRelease,sharedTask,current=null,activeCommit=null,seal=null,exclusive=null,exclusiveRelease,exclusiveTask,captured=false,capturing=false,challenge=null,claimRoster=null,sealedClients=null,pausedProof=null,pauseRequest=null,flushReceipt=null;
 const descriptor=instance=>({clientId:identity.clientId,generation:identity.generation,buildId,instance});
 const sealHeld=()=>{if(!seal||host.assertSeal(seal,{origin,profileId,scopeKey})!==true)throw fail('host-seal-lost','Native population gate is not held');};
 const assertContext=()=>{if(closed||host.assertContext(context,identity)!==true)throw fail('source-conflict','Native document generation is no longer current');};
 const assertCap=cap=>{assertContext();const value=caps.get(cap);if(!value||cap!==current||!sharedHeld||!value.ready||value.pausing||value.kind==='legacy'&&participant.isPaused())throw fail('source-conflict','Writer admission is stale, paused or released');return value;};
 const exclusiveLive=fence=>{try{assertContext();sealHeld();return exclusiveHeld&&captured&&participant.captureCurrent()===true&&exclusive&&plain(fence)===plain(exclusive);}catch{return false;}};
 const authority={
  assertAdministrative(operation,input){
   assertContext();
   if(operation==='initialize')return initializing&&exclusiveHeld;
   if(['enroll','pause','leave'].includes(operation))return sharedHeld&&current&&input.clientId===identity.clientId&&input.generation===identity.generation&&input.instance===caps.get(current)?.descriptor.instance;
   if(operation==='claim'||operation==='recover'){sealHeld();return exclusiveHeld&&input.clientId===identity.clientId&&input.generation===identity.generation&&input.challenge===challenge&&plain(input.roster)===plain(claimRoster);}
   if(operation==='release'){sealHeld();return exclusiveHeld&&exclusive&&plain(input)===plain(exclusive);}
   return false;
  },
  assertExclusiveLive:exclusiveLive,
  writerFence(){throw fail('source-lease-required','Use an epoch-bound repository view');}
 };
 const repository=openRepository(authority);
 const holdLock=async(mode,onHeld)=>{
  let release,entered,failed;const ready=new Promise((resolve,reject)=>{entered=resolve;failed=reject});const held=new Promise(resolve=>release=resolve);
  const done=locks.request(lockName,{mode},async lock=>{if(!lock||lock.name!==lockName||lock.mode!==mode)throw fail('source-lock','Native lock callback is invalid');try{await onHeld(release);entered();await held;}finally{if(mode==='shared')sharedHeld=false;else exclusiveHeld=false;}});
  Promise.resolve(done).catch(failed);await ready;return {done,release};
 };
 async function initialize(){
  assertContext();
  const existing=await repository.sourceLease.read();if(existing){if(existing.scopeKey!==scopeKey||existing.buildId!==buildId)throw fail('source-conflict','Different origin/source scope or audited build');return;}
  const held=await holdLock('exclusive',async()=>{exclusiveHeld=true;initializing=true;try{await repository.sourceLease.initialize({scopeKey,buildId});}finally{initializing=false;}});held.release();await held.done;
 }
 async function admit(kind='legacy'){
  assertContext();
  if(current||sharedTask||exclusiveHeld)throw fail('busy','Context already has a source admission');
  const cap=Object.freeze({}),value={descriptor:descriptor(crypto.randomUUID()),kind,ready:false};caps.set(cap,value);current=cap;
  try{
   const held=await holdLock('shared',async release=>{sharedHeld=true;sharedRelease=release;const row=await repository.sourceLease.enroll({...value.descriptor,kind});value.fence=Object.freeze({...value.descriptor,scopeKey,epoch:row.epoch});value.ready=true;});sharedTask=held.done;return cap;
  }catch(error){value.ready=false;current=null;throw error;}
 }
 async function pausePeer(request){
  assertContext();
  if(!request||!identifier(request.challenge)||!['legacy-writers','all-mail-writers'].includes(request.scope)||!['migration','bind','rollback'].includes(request.purpose))throw fail('validation','Invalid source pause request');
  if(pauseRequest&&pauseRequest.challenge!==request.challenge){if(request.recover!==true||!participant.isQuiesced()||sharedHeld)throw fail('busy','Another source freeze is pending');pauseRequest={...request};}
  if(!pauseRequest){pauseRequest={...request};if(current)caps.get(current).pausing=true;pausedProof=await participant.pause(request);}
  if(!participant.isQuiesced())throw fail('untracked','Local writers have not settled');
  return {...descriptor(current?caps.get(current).descriptor.instance:crypto.randomUUID()),challenge:request.challenge};
 }
 async function flushPeer(request){
  assertContext();
  if(pauseRequest?.challenge!==request.challenge||!participant.isQuiesced())throw fail('source-conflict','Source pause is no longer current');
  const receipt=await participant.flush(pausedProof,request);
  if(participant.verify(receipt)!==true)throw fail('dirty-form','Participant did not verify its durable flush');flushReceipt=receipt;
  if(!current||!sharedHeld){if(request.recover===true)return {...descriptor(crypto.randomUUID()),challenge:request.challenge};throw fail('source-recovery-required','No admitted writer remains for normal source flush');}
  const value=caps.get(current),ack={...value.descriptor,epoch:value.fence.epoch,challenge:request.challenge};
  await repository.sourceLease.pause(ack);value.ready=false;sharedRelease();await sharedTask;sharedTask=null;current=null;
  return {...ack,kind:value.kind};
 }
 async function suspendOwner(request,recover){
  if(!participant.isPaused()||!participant.isQuiesced())throw fail('untracked','Owner must be locally paused and settled before source leasing');
  if(current&&sharedHeld){const value=caps.get(current);value.pausing=true;const ack={...value.descriptor,epoch:value.fence.epoch,challenge:request.challenge};await repository.sourceLease.pause(ack);value.ready=false;sharedRelease();await sharedTask;sharedTask=null;current=null;return ack;}
  if(!recover)throw fail('source-recovery-required','Unadmitted owner requires explicit crash/bootstrap recovery');
  return {...descriptor(crypto.randomUUID()),challenge:request.challenge};
 }
 async function acquireExclusive({scope='legacy-writers',purpose='migration',recover=false}={}){
  if(exclusive||exclusiveHeld||seal)throw fail('busy','An exclusive source workflow already exists');
  assertContext();if(!participant.isPaused()||!participant.isQuiesced())throw fail('untracked','Owner must pause and settle before source leasing');if(current)caps.get(current).pausing=true;
  let owner,peers=[];
  try{
   seal=await host.acquireSeal({origin,profileId,scopeKey,context});sealHeld();challenge=crypto.randomUUID();const request={challenge,scope,purpose,recover};
   const clients=await host.clients(seal);sealHeld();sealedClients=clients;
   if(!Array.isArray(clients)||clients.length>128||new Set(clients.map(client=>client.clientId)).size!==clients.length||clients.some(client=>!identifier(client.clientId)||!identifier(client.generation)||client.origin!==origin||client.profileId!==profileId||client.buildId!==buildId))throw fail('unknown-source-client','Unknown/old or different-profile native context prevents migration');
   if(!clients.some(client=>client.clientId===identity.clientId&&client.generation===identity.generation))throw fail('unknown-source-client','Initiating context is missing from complete native population');
   peers=clients.filter(client=>client.clientId!==identity.clientId);
   for(const peer of peers)await host.pauseClient(seal,peer,request);
   claimRoster=[];
   for(const peer of peers){const ack=await host.flushClient(seal,peer,request);if(ack?.clientId!==peer.clientId||ack.generation!==peer.generation||ack.buildId!==buildId||ack.challenge!==challenge)throw fail('unknown-source-client','Native peer acknowledgement is missing or stale');claimRoster.push({clientId:ack.clientId,generation:ack.generation,instance:ack.instance,buildId:ack.buildId});}
   owner=await suspendOwner(request,recover);claimRoster.push({clientId:owner.clientId,generation:owner.generation,instance:owner.instance,buildId:owner.buildId});
   const held=await holdLock('exclusive',async release=>{exclusiveHeld=true;exclusiveRelease=release;sealHeld();const latest=await host.clients(seal);sealHeld();if(plain(latest)!==plain(clients))throw fail('unknown-source-client','Native population changed before exclusivity');const row=await repository.sourceLease.read();const claimed=await repository.sourceLease.claim({...owner,scope,purpose,nonce:crypto.randomUUID(),expectedEpoch:row.epoch,roster:claimRoster,recover});exclusive=Object.freeze({scopeKey,epoch:claimed.epoch,...claimed.exclusive});});exclusiveTask=held.done;
   return Object.freeze({scope,assertHeld,acceptFlushedForms:receipt=>participant.observeOwnerFlush(receipt),repositoryFence:()=>{if(!exclusiveLive(exclusive))throw fail('source-lease-required','Capture must be sealed before using repository fence');return exclusive;},release});
  }catch(error){if(exclusiveRelease){exclusiveRelease();await exclusiveTask?.catch(()=>{});}exclusiveHeld=false;exclusive=null;captured=false;try{const row=await repository.sourceLease.read();if(!row?.exclusive&&row?.mode==='legacy'){if(current){const value=caps.get(current);value.ready=false;try{await repository.sourceLease.leave(value.descriptor)}finally{sharedRelease();await sharedTask;current=null;sharedTask=null;}}await admit('legacy');for(const peer of peers)await host.resumeClient(seal,peer,{challenge,mode:'legacy'});}}catch{}const old=seal;seal=null;if(old)await host.releaseSeal(old);throw error;}
 }
 async function assertHeld(){assertContext();sealHeld();if(!exclusiveHeld||!exclusive)throw fail('source-lease-required','Native exclusive lifetime is absent');const row=await repository.sourceLease.read();assertSourceFence(row,exclusive);const clients=await host.clients(seal);if(plain(clients)!==plain(sealedClients))throw fail('unknown-source-client','Native context population changed');for(const peer of sealedClients||[])if(peer.clientId!==identity.clientId&&await host.verifyClient(seal,peer,{challenge})!==true)throw fail('dirty-form','A native participant changed after its flush');sealHeld();return true;}
 async function captureSource(operation){
  if(typeof operation!=='function'||capturing)throw fail('integration','A single source capture factory is required');await assertHeld();if(participant.captureCurrent()!==true)throw fail('dirty-form','Owner snapshot is not verified');capturing=true;
  try{const value=await operation();await assertHeld();if(participant.captureCurrent()!==true)throw fail('dirty-form','Owner changed during source capture');captured=true;return value;}finally{capturing=false;}
 }
 async function release(){
  if(!exclusive)return;await assertHeld();const row=await repository.sourceLease.release(exclusive);exclusive=null;captured=false;exclusiveRelease();await exclusiveTask;exclusiveTask=null;exclusiveRelease=null;
  if(row.mode==='legacy'){if(!current)await admit('legacy');for(const peer of claimRoster||[])if(peer.clientId!==identity.clientId)await host.resumeClient(seal,peer,{challenge,mode:'legacy'});}
  const old=seal;seal=null;challenge=null;claimRoster=null;await host.releaseSeal(old);
 }
 async function recoverAbandoned(){
  assertContext();if(current||exclusiveHeld||seal||!participant.isQuiesced())throw fail('source-recovery-required','Recovery requires a settled read-only native owner');
  seal=await host.acquireSeal({origin,profileId,scopeKey,context});sealHeld();challenge=crypto.randomUUID();const request={challenge,scope:'all-mail-writers',purpose:'bind',recover:true};let held;
  try{
   const clients=await host.clients(seal);if(!Array.isArray(clients)||clients.some(client=>client.origin!==origin||client.profileId!==profileId||client.buildId!==buildId)||!clients.some(client=>client.clientId===identity.clientId&&client.generation===identity.generation))throw fail('unknown-source-client','Recovery native population is incomplete or old');
   const previous=await repository.sourceLease.read();if(previous?.exclusive&&clients.some(client=>client.clientId===previous.exclusive.clientId&&client.generation===previous.exclusive.generation))throw fail('source-owner-live','Previous native document is still present');
   claimRoster=[];for(const peer of clients){if(peer.clientId===identity.clientId)continue;const ack=await host.pauseClient(seal,peer,request);if(ack.clientId!==peer.clientId||ack.generation!==peer.generation||ack.buildId!==buildId||ack.challenge!==challenge)throw fail('unknown-source-client','Recovery pause acknowledgement is invalid');claimRoster.push({clientId:ack.clientId,generation:ack.generation,instance:ack.instance,buildId:ack.buildId});}
   const owner=descriptor(crypto.randomUUID());claimRoster.push(owner);let result;
   held=await holdLock('exclusive',async()=>{exclusiveHeld=true;sealHeld();const latest=await host.clients(seal);if(plain(latest)!==plain(clients))throw fail('unknown-source-client','Recovery population changed');const row=await repository.sourceLease.read();result=await repository.sourceLease.recover({...owner,expectedEpoch:row.epoch,challenge,roster:claimRoster});});held.release();await held.done;held=null;
   if(result.mode==='legacy'){await admit('legacy');for(const peer of clients)if(peer.clientId!==identity.clientId)await host.resumeClient(seal,peer,{challenge,mode:'legacy'});}
   const old=seal;seal=null;await host.releaseSeal(old);return {recovered:true,retryRequired:true,epoch:result.epoch,mode:result.mode};
  }catch(error){held?.release();await held?.done?.catch(()=>{});exclusiveHeld=false;const old=seal;seal=null;if(old)await host.releaseSeal(old);throw error;}
 }
 const api={scopeKey,lockName,repository,initialize,admit,pausePeer,flushPeer,acquireExclusive,assertHeld,captureSource,recoverAbandoned,
  repositoryFence(){if(!exclusiveLive(exclusive))throw fail('source-lease-required','A captured exclusive source fence is required');return exclusive;},
  verifyPaused(request){try{assertContext();return pauseRequest?.challenge===request.challenge&&!!flushReceipt&&participant.verify(flushReceipt)===true;}catch{return false;}},
  assertSourceCapture(){if(!exclusiveHeld||!capturing)throw fail('source-lease-required','Source capture is outside verified exclusive lifetime');assertContext();sealHeld();},
  captureWriter(){assertCap(current);return current;},
  assertWriter(cap){assertCap(cap);return true;},
  commit(cap,operation){assertCap(cap);if(typeof operation!=='function'||operation.constructor?.name==='AsyncFunction')throw fail('integration','A synchronous source commit is required');const previous=activeCommit;activeCommit=cap;try{const result=operation();if(result?.then)throw fail('integration','Async continuation must re-enter its captured writer fence');return result;}finally{activeCommit=previous;}},
  assertImmediateLegacy(){const value=assertCap(activeCommit);if(value.kind!=='legacy')throw fail('source-lease-required','Legacy source is retired');},
  assertControlledRecovery(){assertContext();if(captured||capturing)throw fail('source-conflict','Source recovery cannot change a captured snapshot');if(exclusiveHeld){sealHeld();if(!exclusive)throw fail('source-lease-required','Exclusive recovery owner absent');return;}const value=caps.get(current);if(!sharedHeld||!value?.ready||!participant.isPaused()||value.kind!=='legacy')throw fail('source-lease-required','Controlled recovery requires an admitted quiescent source lifetime');},
  repositoryFor(cap){const value=assertCap(cap);return openRepository({assertAdministrative:()=>false,assertExclusiveLive:()=>false,writerFence(){assertCap(cap);return value.fence;}});},
  async leave(){if(!current)return;const value=caps.get(current);value.ready=false;try{await repository.sourceLease.leave(value.descriptor);}finally{sharedRelease();await sharedTask;current=null;sharedTask=null;}},
  async resumePeer(request){assertContext();if(pauseRequest?.challenge!==request.challenge)return;if(request.mode!=='legacy')return;if(!current)await admit('legacy');caps.get(current).pausing=false;await participant.resume(pausedProof);pausedProof=null;pauseRequest=null;},
  async resume(){assertContext();if(exclusiveHeld||seal)throw fail('busy','Exclusive source workflow still owns this context');await participant.resume(pausedProof);pausedProof=null;pauseRequest=null;},
  async abandon(){closed=true;if(current)caps.get(current).ready=false;sharedRelease?.();if(sharedTask)await sharedTask.catch(()=>{});current=null;sharedTask=null;exclusive=null;captured=false;exclusiveRelease?.();if(exclusiveTask)await exclusiveTask.catch(()=>{});exclusiveHeld=false;const old=seal;seal=null;if(old)try{await host.releaseSeal(old)}catch{}return {recoveryRequired:true};},
  status:()=>({sharedHeld,exclusiveHeld,admitted:sharedHeld&&!!current&&!!caps.get(current)?.ready,kind:current?caps.get(current)?.kind:null,captured,scopeKey})
 };
 return Object.freeze(api);
}
