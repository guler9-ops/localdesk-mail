import {randomBytes,randomUUID,createHash} from 'node:crypto';
const fail=(code='mail-api-owner')=>Object.assign(Error('Der E-Mail-Auftrag benötigt das aktuelle private App-Fenster.'),{code,status:409});
const text=value=>typeof value==='string'&&value.length>0&&value.length<=512&&!/[\x00-\x1f]/.test(value);
const digest=value=>createHash('sha256').update(value).digest('hex');
const exact=(v,keys)=>v&&typeof v==='object'&&!Array.isArray(v)&&Object.keys(v).sort().join(',')===[...keys].sort().join(',');
export function nativeMailJob(job){return typeof job?.action==='string'&&(job.action.startsWith('mail_')||job.action==='webhook.incoming'&&typeof job.input?.type==='string'&&job.input.type.startsWith('mail.')||job.action==='access.check'&&typeof job.input?.action==='string'&&job.input.action.startsWith('mail_'))}
export function validateMailApiOwnerState(s){
 if(!exact(s,['version','revision','nativeRequired','epoch','claims'])||s.version!==1||!text(s.revision)||typeof s.nativeRequired!=='boolean'||!Number.isSafeInteger(s.epoch)||s.epoch<0||!Array.isArray(s.claims)||s.claims.length>2048)throw fail();
 const ids=new Set();for(const r of s.claims){if(!exact(r,['id','epoch','documentDigest','state','action','key'])||!text(r.id)||ids.has(r.id)||!Number.isSafeInteger(r.epoch)||r.epoch<0||r.epoch>s.epoch||!(/^[a-f0-9]{64}$/).test(r.documentDigest)||!['claimed','unknown'].includes(r.state)||!text(r.action)||!text(r.key))throw fail();ids.add(r.id)}return s;
}
// The control object belongs only to the admitted early Native producer. Neither
// JSON fields, HTTP pairing nor a source-lease handle can create that object.
export async function createNativeMailApiOwner({journal,expectedOrigin,expectedBuildId,onRevoked=()=>{}}){
 if(!journal||typeof journal.read!=='function'||typeof journal.compareWrite!=='function'||typeof onRevoked!=='function')throw fail();
 let state=validateMailApiOwnerState(await journal.read()),mode=state.nativeRequired?'blocked':'legacy',current=null,prepared=null,handoff=null,retired=false,controlClosed=false,tail=Promise.resolve();
 let revocationNotified=false,retirement;
 const revoke=()=>{if(revocationNotified)return;revocationNotified=true;try{const result=onRevoked();if(result&&typeof result.then==="function")Promise.resolve(result).catch(()=>{})}catch{}};
 const live=new Map();
 const serial=fn=>{const p=tail.then(fn);tail=p.catch(()=>{});return p};
 const snapshot=()=>Object.freeze({mode,epoch:state.epoch,nativeRequired:state.nativeRequired,liveClaims:live.size,unconfirmedCount:state.claims.filter(r=>r.state==='unknown'||!live.has(r.id)).length,unconfirmed:state.claims.filter(r=>r.state==='unknown'||!live.has(r.id)).slice(0,128).map(r=>({...r,state:'unknown'}))});
 const controlSnapshot=()=>Object.freeze({...snapshot(),...(handoff?{handoffId:handoff.id}:{})});
 const save=async next=>{next={...next,revision:randomBytes(24).toString('hex')};validateMailApiOwnerState(next);try{await journal.compareWrite(state.revision,next);state=next}catch(error){retired=true;mode='blocked';current=null;handoff=null;revoke();throw error}};
 const credential=token=>typeof token==='string'&&current&&token===current.token;
 const allowed=token=>!retired&&(mode==='legacy'&&token===undefined||mode==='active'&&credential(token));
 const keyFor=(id,job)=>job.action==='webhook.incoming'?'webhook:'+job.input.type+':'+job.input.id:'job:'+id;
 const unresolved=job=>job.action==='webhook.incoming'&&state.claims.some(r=>r.key===keyFor('',job));
 const sameClaim=(entry,token)=>!retired&&entry&&(entry.owner===null?(mode==='legacy'||mode==='draining'):(current===entry.owner&&credential(token)&&(mode==='active'||mode==='draining')));
 async function recover(){if(state.claims.some(r=>r.state==='claimed'))await save({...state,claims:state.claims.map(r=>({...r,state:'unknown'}))})}
 await recover();
 const api=Object.freeze({
  mayClaim(job,token){return !nativeMailJob(job)||allowed(token)&&!unresolved(job)},
  claim(id,job,token){return serial(async()=>{if(!nativeMailJob(job))return null;if(!text(id)||live.has(id)||state.claims.some(r=>r.id===id)||!allowed(token)||unresolved(job))throw fail();const owner=current;
   if(mode==='active'){if(state.claims.length>=2048)throw fail('mail-api-owner-capacity');await save({...state,claims:[...state.claims,{id,epoch:state.epoch,documentDigest:owner.documentDigest,state:'claimed',action:job.action,key:keyFor(id,job)}]});if(!allowed(token)||current!==owner){await save({...state,claims:state.claims.map(r=>r.id===id?{...r,state:'unknown'}:r)});throw fail()}}
   const entry={owner,job};live.set(id,entry);return null;
  })},
  finish(id,job,token,complete){return serial(async()=>{if(!nativeMailJob(job))return complete();const entry=live.get(id);if(entry?.job!==job||!sameClaim(entry,token))throw fail('mail-api-owner-stale');
   // Keep the claim live until the original result consumer durably settles.
   const result=await complete();if(state.claims.some(r=>r.id===id))await save({...state,claims:state.claims.filter(r=>r.id!==id)});live.delete(id);return result;
  })},
  abandon(id){return serial(async()=>{const entry=live.get(id);if(!entry)return;if(handoff)handoff.reversible=false;if(state.claims.some(r=>r.id===id))await save({...state,claims:state.claims.map(r=>r.id===id?{...r,state:'unknown'}:r)});live.delete(id)})},
  holdsClaim:id=>!!live.get(id)?.owner,
  status:snapshot
 });
 const control=Object.freeze({
  beginHandoff(){if(retired||controlClosed)throw fail();if(mode==='draining'){if(!handoff)handoff={id:randomUUID(),reversible:false,prepared,epoch:state.epoch};return tail.then(controlSnapshot)}const reversible=mode==='legacy'&&!state.nativeRequired&&state.epoch===0&&state.claims.length===0&&!!prepared;handoff={id:randomUUID(),reversible,prepared,epoch:state.epoch};mode='draining';return serial(async()=>{if(!state.nativeRequired){const legacy=[...live].filter(([id])=>!state.claims.some(r=>r.id===id)).map(([id,e])=>({id,epoch:state.epoch,documentDigest:digest('legacy-unbound'),state:'claimed',action:e.job.action,key:keyFor(id,e.job)}));await save({...state,nativeRequired:true,claims:[...state.claims,...legacy]})}return controlSnapshot()})},
  bindDocument(document){return serial(async()=>{if(retired||controlClosed||!exact(document,['profileId','documentId','generation','origin','buildId'])||!Object.values(document).every(text)||!['profileId','documentId','generation'].every(k=>/^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/.test(document[k]))||document.origin!==expectedOrigin||document.buildId!==expectedBuildId||!(/^[a-f0-9]{64}$/).test(expectedBuildId||'')||state.epoch===Number.MAX_SAFE_INTEGER)throw fail();
   if(!prepared||JSON.stringify(prepared.document)!==JSON.stringify(document)){if(handoff)handoff.reversible=false;prepared={document:{...document},documentDigest:digest(JSON.stringify(document)),token:randomBytes(32).toString('hex'),bootstrapId:randomUUID()}};
   return Object.freeze({token:prepared.token,bootstrapId:prepared.bootstrapId,ownerEpoch:state.epoch+1,profileId:document.profileId,documentId:document.documentId,generation:document.generation,active:false});
  })},
  commitHandoff(ack){return serial(async()=>{handoff=null;if(retired||controlClosed||mode!=='draining'||live.size||!prepared||!exact(ack,['profileId','documentId','generation','bootstrapId','sourceBindingId'])||!['profileId','documentId','generation'].every(k=>ack[k]===prepared.document[k])||ack.bootstrapId!==prepared.bootstrapId||!(/^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/).test(ack.sourceBindingId))throw fail();
   const bound=prepared;await save({...state,nativeRequired:true,epoch:state.epoch+1});if(retired||prepared!==bound)throw fail();current=Object.freeze({...bound.document,documentDigest:bound.documentDigest,token:bound.token,bootstrapId:bound.bootstrapId,sourceBindingId:ack.sourceBindingId});prepared=null;mode='active';return Object.freeze({token:current.token,bootstrapId:current.bootstrapId,ownerEpoch:state.epoch,profileId:current.profileId,documentId:current.documentId,generation:current.generation,active:true});
  })},
  cancelHandoff(ack){return serial(async()=>{const attempt=handoff;if(retired||controlClosed||mode!=='draining'||!attempt?.reversible||attempt.prepared!==prepared||!prepared||state.epoch!==attempt.epoch||state.epoch!==0||!state.nativeRequired||live.size||state.claims.length||!exact(ack,['profileId','documentId','generation','bootstrapId','handoffId','sourceCancelId'])||!['profileId','documentId','generation'].every(k=>ack[k]===prepared.document[k])||ack.bootstrapId!==prepared.bootstrapId||ack.handoffId!==attempt.id||!(/^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/).test(ack.sourceCancelId))throw fail('mail-api-owner-cancel');
   // sourceCancelId is asserted only by Root's real private Native producer
   // AFTER no unifiedAuthority and an actual resumed fresh Legacy writer cap.
   // The Node domain cannot substitute a renderer field for that proof.
   await save({...state,nativeRequired:false});if(retired||controlClosed||handoff!==attempt||prepared!==attempt.prepared)throw fail('mail-api-owner-cancel');handoff=null;mode='legacy';current=null;return Object.freeze({mode:'legacy',resumed:true,handoffId:ack.handoffId,sourceCancelId:ack.sourceCancelId});
  })},
  abortClaims(){if(retired||controlClosed)throw fail();handoff=null;mode='draining';return serial(async()=>{const ids=[...live.keys()];const missing=[...live].filter(([id])=>!state.claims.some(r=>r.id===id)).map(([id,e])=>({id,epoch:state.epoch,documentDigest:e.owner?.documentDigest||digest('legacy-unbound'),state:'unknown',action:e.job.action,key:keyFor(id,e.job)}));await save({...state,nativeRequired:true,claims:[...state.claims.map(r=>({...r,state:'unknown'})),...missing]});live.clear();current=null;prepared=null;return Object.freeze({ids,execution:'unknown',cancelled:false})})},
  retireDocument(document){if(controlClosed||!exact(document,['profileId','documentId','generation']))throw fail();const matches=v=>v&&['profileId','documentId','generation'].every(k=>document[k]===v[k]);if(prepared&&matches(prepared.document)&&!matches(current)){prepared=null;handoff=null;return Promise.resolve({retired:true})}if(!matches(current))throw fail();mode='draining';current=null;prepared=null;handoff=null;return serial(async()=>{await save({...state,nativeRequired:true,claims:state.claims.map(r=>({...r,state:'unknown'}))});live.clear();return {retired:true}})},
  retire(){if(retirement)return retirement;controlClosed=true;prepared=null;handoff=null;if(!state.nativeRequired&&mode==='legacy'){current=null;return retirement=Promise.resolve()}retired=true;mode='blocked';current=null;retirement=serial(async()=>{await save({...state,nativeRequired:true,claims:state.claims.map(r=>({...r,state:'unknown'}))});live.clear()});revoke();return retirement},
  drain:()=>tail,
  status:controlSnapshot
 });
 return Object.freeze({api,control});
}
