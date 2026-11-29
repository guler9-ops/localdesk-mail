// Isolated manual setup coordinator. No browser route or general API activation.
import {randomBytes,createHash} from 'node:crypto';
import {normalizeSmimePublicConfiguration} from './SmimeTrustStore.mjs';
import {describeSmimePublicConfiguration} from './SmimeCertificates.mjs';
export function createSmimeCertificateSetup({store,context,now=Date.now,monotonic=()=>performance.now()}={}){
 const fail=code=>Object.assign(new Error('Die Zertifikatsauswahl oder ihre Freigabe ist nicht mehr aktuell. Öffnen Sie die Einrichtung erneut.'),{code});
 if(typeof store?.read!=='function'||typeof store?.compareAndSwap!=='function'||![context,now,monotonic].every(fn=>typeof fn==='function'))throw fail('configuration');
 const jobs=new Map(),hex=value=>typeof value==='string'&&/^[a-f0-9]{64}$/.test(value);
 function principal(){const value=context();value?.catch?.(()=>{});if(!value||typeof value!=='object'||Object.keys(value).sort().join()!=='certificateSetup,owner,policyRevision,session'||value.certificateSetup!==true||!['owner','session','policyRevision'].every(key=>hex(value[key])))throw fail('permission');return {owner:value.owner,session:value.session,policyRevision:value.policyRevision,certificateSetup:true}}
 const stamp=value=>JSON.stringify(value);
 function authorized(job){if(stamp(principal())!==job.principal)throw fail('context')}
 function current(job){authorized(job);job.signal?.throwIfAborted();if(job.requestGuard){const value=job.requestGuard();if(value!==true){value?.catch?.(()=>{});throw fail('context')}}const tick=monotonic();if(jobs.get(job.id)!==job||!Number.isFinite(tick)||tick<job.started||tick-job.started>=300000||job.cancelled){job.cancelled=true;if(job.state==='prepared'){job.state='expired';job.accepted=false}throw fail('expired')}}
 const summary=(config,time)=>describeSmimePublicConfiguration(config,{now:time});
 function publicStatus(job){return {intentId:job.id,planDigest:job.digest,state:job.state,accepted:job.accepted,...(job.resultRevision?{revision:job.resultRevision}:{})}}
 return Object.freeze({
  async prepare(input,{expectedRevision}={}){
   if(expectedRevision!==undefined&&expectedRevision!==null&&!hex(expectedRevision))throw fail('revision');
   const owner=stamp(principal()),config=normalizeSmimePublicConfiguration(input),time=now(),started=monotonic();if(!Number.isFinite(time)||!Number.isFinite(started))throw fail('clock');
   const before=await store.read();if(stamp(principal())!==owner)throw fail('context');if(expectedRevision!==undefined&&before.revision!==expectedRevision)throw fail('conflict');const tick=monotonic();if(!Number.isFinite(tick)||tick<started||tick-started>=300000)throw fail('expired');
   for(const [id,job]of jobs)if(job.state==='prepared'&&(tick<job.started||tick-job.started>=300000))jobs.delete(id);
   if([...jobs.values()].filter(job=>['prepared','confirming'].includes(job.state)).length>=20)throw fail('quota');
   while(jobs.size>=100){const first=[...jobs].find(([,job])=>!['prepared','confirming'].includes(job.state));if(!first)throw fail('quota');jobs.delete(first[0])}
   const proposed=summary(config,time),previous=summary(before,time),preview={current:previous,proposed,warnings:[...proposed.anchors,...proposed.recipients].filter(cert=>cert.timeStatus!=='within-validity').map(cert=>({fingerprintSha256:cert.fingerprintSha256,timeStatus:cert.timeStatus})),requiresConfirmation:true};
   const digest=createHash('sha256').update(JSON.stringify([before.revision,config,preview])).digest('hex'),id=randomBytes(32).toString('hex'),job={id,digest,principal:owner,expectedRevision:before.revision,config,started,state:'prepared',accepted:false,cancelled:false};jobs.set(id,job);
   return {intentId:id,planDigest:digest,createdAt:time,expiresAt:time+300000,...preview};
  },
  async confirm(input,{signal,isCurrent=()=>true}={}){
   if(!input||Object.keys(input).sort().join()!=='confirmSelection,intentId,planDigest'||input.confirmSelection!==true||typeof isCurrent!=='function'||!hex(input.intentId)||!hex(input.planDigest))throw fail('confirmation');
   const job=jobs.get(input.intentId);if(!job||job.state!=='prepared'||job.digest!==input.planDigest)throw fail('intent');current(job);signal?.throwIfAborted();job.signal=signal;job.requestGuard=isCurrent;job.state='confirming';job.accepted=null;
   try{
    const result=await store.compareAndSwap(job.expectedRevision,job.config,{isCurrent:()=>{try{current(job);return true}catch{return false}}});job.state='confirmed';job.accepted=true;job.resultRevision=result.revision;
    current(job);return publicStatus(job);
   }catch(error){
    if(job.accepted!==true){job.accepted=error.smimeConfigurationCommitted?true:error.smimeConfigurationUncertain?null:['conflict','permission'].includes(error.code)?false:null;job.state=job.accepted===true?'confirmed':job.accepted===false?'rejected':'unknown'}
    throw error;
   }finally{job.signal=null;job.requestGuard=null}
  },
  status(id){const job=jobs.get(id);if(!job)throw fail('intent');authorized(job);return publicStatus(job)},
  cancel(id){const job=jobs.get(id);if(!job)throw fail('intent');authorized(job);if(!['prepared','confirming'].includes(job.state))return publicStatus(job);job.cancelled=true;if(job.state==='prepared'){job.state='cancelled';job.accepted=false}return publicStatus(job)}
 });
}
