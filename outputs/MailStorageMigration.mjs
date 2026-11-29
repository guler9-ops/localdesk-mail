import {randomBytes} from 'node:crypto';import {storageOwner} from './NativeStorageOwner.mjs';
const nonce=()=>randomBytes(32).toString('hex'),fail=(code,message='Prüfen Sie die lokale Einrichtung erneut. Es wurde keine neue Anbieteränderung gestartet.')=>Object.assign(Error(message),{code});
const count=rows=>({total:rows.length,prepared:rows.filter(x=>x.state==='prepared').length,open:rows.filter(x=>x.state==='dispatching').length,uncertain:rows.filter(x=>x.state==='unknown').length});
const runtimes=new WeakMap();export function storageRuntime(value){const record=runtimes.get(value);if(!record)throw fail('storage-admission-invalid');return record}
export function blockedStorageAdmission(reason='configuration-invalid'){const value=Object.freeze({mode:'blocked',reason,legacyConstructed:false,configurationDigest:null});runtimes.set(value,value);return value}
const freeze=value=>{if(value&&typeof value==='object'){Object.values(value).forEach(freeze);Object.freeze(value)}return value};
export const createMigrationService=options=>create(options,false);
// Explicit isolated test factory: never used by product imports or a route flag.
export const createHarnessMigrationService=options=>create(options,true);
function create({configuration,inspect,ownerCapability,now=Date.now,maxTickets=32,onActivated}={},harness){
 if(!configuration?.proposalDigest||typeof inspect!=='function'||!Number.isInteger(maxTickets)||maxTickets<1||maxTickets>64)throw TypeError('Captured server configuration and bounded native inspector required');
 configuration=freeze(structuredClone(configuration));const timeNow=()=>{const value=now();if(!Number.isSafeInteger(value)||value<0)throw fail('migration-clock');return value};
 const tickets=new Map();let busy=false;const authority=async()=>{const owner=storageOwner(ownerCapability,{harness});if(owner.configDigest!==configuration.proposalDigest)throw fail('storage-source-stale');await owner.current();return owner};
 const eligible=async snapshot=>{if(configuration.layout!=='same-parent'||configuration.injected||snapshot.expected.some(x=>x.presence==='parent-missing')||snapshot.phase==='blocked')return null;try{return await authority()}catch{return null}};
 const publicView=async(snapshot,owner)=>{let counts=snapshot.counts;if(snapshot.phase==='active'&&owner){const value=await owner.snapshot();counts={folders:count(value.image.folders.rows),transfers:count(value.image.transfers.rows)}}return {phase:snapshot.phase,eligible:!!owner&&snapshot.phase!=='active',...(snapshot.phase==='active'&&!owner?{countsUnavailable:true}:{counts}),...(snapshot.reason?{reason:snapshot.reason}:!owner?{reason:configuration.layout==='separate-parents'?'separate-directories':'host-unavailable'}:{})}};
 function ticket(kind,principal,snapshot,owner){if(typeof principal!=='string'||!/^[a-f0-9]{64}$/.test(principal))throw fail('migration-owner');const time=timeNow();for(const[id,row]of tickets)if(time<row.createdAt||time-row.createdAt>300000||row.owner===principal&&row.kind===kind)tickets.delete(id);if(tickets.size>=maxTickets)throw fail('migration-capacity','Es sind zu viele lokale Bestätigungen offen. Prüfen Sie den Status später erneut.');const id=nonce(),revision=nonce();tickets.set(id,{id,revision,kind,owner:principal,epoch:owner.epoch,profileIdentity:owner.profileIdentity,sourceSetDigest:owner.sourceSetDigest,configDigest:owner.configDigest,fingerprint:snapshot.fingerprint,expected:snapshot.expected,createdAt:time,transitionId:snapshot.markers['joint-transition-intent-v3.json']?.image?.transitionId});return {id,revision}}
 async function status({owner:principal,signal}={}){signal?.throwIfAborted();const snapshot=await inspect(configuration,{signal}),cap=await eligible(snapshot),result=await publicView(snapshot,cap);if(cap&&['planned','frozen','staged'].includes(snapshot.phase))result.recovery=ticket('recovery',principal,snapshot,cap);return result}
 async function preview({owner:principal,signal}={}){if(busy)throw fail('migration-busy');signal?.throwIfAborted();const snapshot=await inspect(configuration,{signal}),cap=await eligible(snapshot),result=await publicView(snapshot,cap);if(cap&&snapshot.phase==='legacy')result.preview=ticket('preview',principal,snapshot,cap);return result}
 async function commit(body,{owner:principal,signal}={},kind){
  const keys=kind==='preview'?['previewId','previewRevision','consent']:['recoveryId','recoveryRevision','consent'];if(!body||typeof body!=='object'||Array.isArray(body)||Object.keys(body).length!==3||Object.keys(body).some(key=>!keys.includes(key))||body.consent!==true)throw fail('migration-input');
  if(busy)throw fail('migration-busy');const id=body[keys[0]],revision=body[keys[1]],row=tickets.get(id);if(!row||row.kind!==kind||row.revision!==revision||row.owner!==principal)throw fail('migration-ticket-stale');
  const cap=await authority(),time=timeNow();if(busy||tickets.get(id)!==row)throw fail('migration-ticket-stale');if(row.epoch!==cap.epoch||row.profileIdentity!==cap.profileIdentity||row.sourceSetDigest!==cap.sourceSetDigest||row.configDigest!==cap.configDigest||time<row.createdAt||time-row.createdAt>300000){tickets.delete(id);throw fail('migration-ticket-stale')}
  // Consume before the first await in the workflow; response loss never replays.
  tickets.delete(id);busy=true;
  try{signal?.throwIfAborted();const snapshot=await inspect(configuration,{signal});if(snapshot.fingerprint!==row.fingerprint)throw fail('migration-source-stale');await cap.current();signal?.throwIfAborted();const result=kind==='preview'?await cap.begin(row.expected,{signal}):await cap.recover(row.transitionId);const transitionId=result.transitionId||row.transitionId;
   if(!signal?.aborted){if(result.phase!=='active'&&!result.image){await cap.stage(transitionId);if(!signal?.aborted)await cap.activate(transitionId)}}
   // Once activation is durable, complete the local facade handoff even if the
   // HTTP caller disappeared. This does not start or replay a provider write.
   if(onActivated){const admitted=await startup();if(admitted.mode==='native')await onActivated(admitted)}
   return status({owner:principal});
  }finally{busy=false}
 }
 async function startup({legacyFactory}={}){
  const issue=value=>{const result=Object.freeze({...value,configurationDigest:configuration.proposalDigest});runtimes.set(result,result);return result};let snapshot;try{snapshot=await inspect(configuration)}catch(error){return issue({mode:'blocked',reason:error.code||'inspection',legacyConstructed:false})}
  if(snapshot.legacyAllowed){const legacy=await legacyFactory?.();return issue({mode:'legacy',legacy,legacyConstructed:!!legacyFactory})}
  if(snapshot.phase==='active')try{const cap=await authority(),facades=await cap.facades();return issue({mode:'native',...facades,legacyConstructed:false})}catch{}
  return issue({mode:'blocked',reason:'recovery-required',legacyConstructed:false});
 }
 return Object.freeze({status,preview,confirm:(body,context)=>commit(body,context,'preview'),recover:(body,context)=>commit(body,context,'recovery'),startup});
}
