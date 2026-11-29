import {davEdits} from './Outlook-DAV-Edit.mjs';
import {davCalendarEditContent,readDavCalendarTitleTargets,readDavCalendarSingleTextFields,davCalendarNamedTiming,davCalendarDateTiming,rewriteDavCalendarUtcTime,rewriteDavCalendarNamedTime,rewriteDavCalendarDateTime} from './DavCalendarTitle.mjs';
import {createDavWriteContext,davWriteTargetDigest} from './DavWriteContext.mjs';
import {EDIT_KIND,fieldsRequest,prepareRequest,confirmRequest,recoveryRequest,closeRequest,proposalBytes,immutableProofBytes} from './CalDavSingleEditProtocol.mjs';
import {sha,bindingOf,validateEditProof,matchEditProof,editObservationDigest,editMissingDigest} from './CalDavSingleEditProof.mjs';
const failure=(kind='source',status=409)=>({status,result:{kind,error:'Die einzelne DAV-Änderung ist nicht aktuell bestätigt. Lesen Sie den Status erneut; es wird nicht automatisch wiederholt.'}});
// Cooperating service handles in this process share liveness; not an OS lock.
const liveEdits=new Set(),preparedEdits=new Map();
const fieldsInput=x=>Object.fromEntries(['accountId','sourceIdentityDigest','href','etag','uid'].map(k=>[k,x[k]]));
export function assertStandardSingle(data,uid){
 if(typeof data!=='string'||Buffer.byteLength(data)>500000)throw Error('Unsupported CalDAV resource');
 const content=davCalendarEditContent(data);if(!content)throw Error('Malformed CalDAV resource');
 if((content.match(/^BEGIN:VEVENT[ \t]*$/gim)||[]).length!==1||/^(?:[a-z0-9-]+\.)?(?:RRULE|EXRULE|RDATE|EXDATE|RECURRENCE-ID|METHOD|ORGANIZER|ATTENDEE|DURATION)(?:[;:])/im.test(content))throw Error('Not standard single');
 const classes=content.split(/\r\n|\n|\r/).filter(x=>/^(?:[a-z0-9-]+\.)?CLASS(?:[;:])/i.test(x));if(classes.length>1||classes.length===1&&!/^CLASS:PUBLIC[ \t]*$/i.test(classes[0]))throw Error('Not public standard single');
 const targets=readDavCalendarTitleTargets(data);if(targets.length!==1||targets[0].uid!==uid||targets[0].recurrenceId)throw Error('UID changed');
 readDavCalendarSingleTextFields(data,uid);
 const named=davCalendarNamedTiming(data),date=davCalendarDateTiming(data);
 if(named){rewriteDavCalendarNamedTime(data,{uid,zone:named.zone,start:named.start,end:named.end});return;}
 if(date){rewriteDavCalendarDateTime(data,{uid,start:date.start,end:date.end});return;}
 const values=['DTSTART','DTEND'].map(k=>{const rows=content.split(/\r\n|\n|\r/).filter(x=>new RegExp('^'+k+'(?:;|:)','i').test(x));if(rows.length!==1)throw Error('Ambiguous timing');const m=/^[^:]+:(\d{4})(\d{2})(\d{2})T(\d{2})(\d{2})(\d{2})Z$/.exec(rows[0]);if(!m)throw Error('Unsupported timing');return `${m[1]}-${m[2]}-${m[3]}T${m[4]}:${m[5]}:${m[6]}.000Z`;});
 rewriteDavCalendarUtcTime(data,{uid,start:values[0],end:values[1]});
}
export function createCalDavSingleEditService({accounts,run,journal,owner,now=Date.now}){
 if(!accounts||typeof run!=='function'||!journal||!/^[a-f0-9]{64}$/.test(owner))throw Error('CalDAV single edit configuration');
 const staged=new Map(),active=liveEdits;
 const prune=()=>{for(const[k,v]of staged)if(v.expiresAt<=now())staged.delete(k);for(const[k,expiry]of preparedEdits)if(expiry<=now())preparedEdits.delete(k);};
 async function current(accountId,sourceIdentityDigest,operation){return accounts.withAccount(accountId,async(config,binding)=>{const check=()=>{if(config.kind!=='caldav'||binding.sourceIdentityDigest!==sourceIdentityDigest||!binding.isCurrent())throw Error('CalDAV source changed');};check();const result=await operation(config,check);try{check();}catch(error){if(result?.result?.dispatched===true)return{...result,result:{...result.result,sourceChanged:true}};throw error;}return result;},{sourceIdentityDigest,preserveDispatchReceipt:true});}
 async function raw(config,input,check,signal){check();signal?.throwIfAborted();const r=await run({action:'multiget',config,items:[{href:input.href,etag:input.etag}]},signal);check();signal?.throwIfAborted();if(!r?.ok||r.records?.length!==1||r.records[0].href!==input.href||r.records[0].etag!==input.etag)throw Error('CalDAV resource changed');const data=r.records[0].data;assertStandardSingle(data,input.uid);check();return data;}
 function publicTyped(row){validateEditProof(row);return {binding:bindingOf(row),editProof:structuredClone(row.editProof),serverProofDigest:row.serverProofDigest,observation:'present',observationDigest:editObservationDigest(row),state:row.state,providerAccepted:row.providerAccepted,sourceChanged:row.sourceChanged,details:structuredClone(row.details),historical:row.details.provenance==='association',verificationRequired:row.state==='dispatching',active:active.has(row.recoveryId)};}
 async function observed(input,check,knownProviderAccepted=false){check();const row=await journal.observeSingleEdit(input,owner,check);check();return row?publicTyped(row):{binding:input.binding,editProof:input.editProof,serverProofDigest:input.serverProofDigest,observation:'missing',observationDigest:editMissingDigest(input,knownProviderAccepted),state:'unknown',providerAccepted:null,verificationRequired:true,knownProviderAccepted};}
 const api={
  async fields(value,signal){try{const v=fieldsRequest(value);return await current(v.accountId,v.sourceIdentityDigest,async(config,check)=>{const data=await raw(config,v,check,signal);return{status:200,result:{profile:'standard-single-v1',sourceIdentityDigest:v.sourceIdentityDigest,resource:{href:v.href,etag:v.etag,uid:v.uid,data},rawDigest:sha(data),view:readDavCalendarSingleTextFields(data,v.uid)}};});}catch{return failure('fields');}},
  async prepare(value,signal){try{const v=prepareRequest(value);prune();if(staged.size>=16)return failure('capacity');return await current(v.accountId,v.sourceIdentityDigest,async(config,check)=>{
   check();const source={owner,accountId:v.accountId,sourceIdentityDigest:v.sourceIdentityDigest,kind:'caldav',operation:'edit',targetDigest:davWriteTargetDigest({accountId:v.accountId,sourceIdentityDigest:v.sourceIdentityDigest,operation:'edit'},{type:'href',value:v.href})};
   // Exact future JSON layout budget before any original engine/RAM command.
   // Fixed-width hash slots are size placeholders only; never issued as proofs.
   const width='0'.repeat(64),budgetBinding={kind:'caldav',operation:'edit',recoveryId:width,accountId:v.accountId,sourceIdentityDigest:v.sourceIdentityDigest,targetDigest:source.targetDigest},budgetProof={version:1,kind:EDIT_KIND,href:v.href,uid:v.uid,etag:v.etag,beforeRawDigest:width,bodyDigest:width,formDigest:v.formDigest,originActivationId:v.originActivationId,clientOperationId:v.clientOperationId};
   if(Buffer.byteLength(JSON.stringify({binding:budgetBinding,editProof:budgetProof,serverProofDigest:width}))>4096)return failure('recovery-budget');
   if(await journal.blocked(source))return failure('unknown');check();
   let originalData=null,dispatch=false,response=null;
   const proxy={withAccount(id,operation){check();if(id!==v.accountId)throw Error('Wrong account');return current(id,v.sourceIdentityDigest,async(c,innerCheck)=>{check();innerCheck();const out=await operation(c);check();innerCheck();return out;});}};
   const transport=async(request,s)=>{check();s?.throwIfAborted();if(request.action==='multiget'){const data=await raw(config,v,check,s);originalData=data;return{ok:true,records:[{href:v.href,etag:v.etag,data}]};}if(request.action!=='update'||request.href!==v.href||request.etag!==v.etag||request.uid!==v.uid||request.confirmed!==true)throw Error('Not original single update');dispatch=true;response=await run(request,s);check();return response;};
   const engine=davEdits(proxy,transport,now,'caldav');const mapped={id:v.accountId,sourceIdentityDigest:v.sourceIdentityDigest,href:v.href,etag:v.etag,uid:v.uid,scope:'single',...(v.field==='title'?{}:{field:v.field}),...v.proposal};
   const result=await engine.prepare(mapped,signal);check();signal?.throwIfAborted();if(result.status!==200)return result;
   const confirmation=result.result.confirmation,recoveryId=sha(confirmation),editProof={version:1,kind:EDIT_KIND,href:v.href,uid:v.uid,etag:v.etag,beforeRawDigest:sha(originalData),bodyDigest:sha(proposalBytes(v.field,v.proposal)),formDigest:v.formDigest,originActivationId:v.originActivationId,clientOperationId:v.clientOperationId};
   const binding={kind:'caldav',operation:'edit',recoveryId,accountId:v.accountId,sourceIdentityDigest:v.sourceIdentityDigest,targetDigest:source.targetDigest},serverProofDigest=sha(immutableProofBytes(binding,editProof));
   if(Buffer.byteLength(JSON.stringify({binding,editProof,serverProofDigest}))>4096)return failure('recovery-budget');
   const details=createDavWriteContext(source,{input:mapped,config,data:originalData});check();prune();if(staged.size>=16)return failure('capacity');
   preparedEdits.set(recoveryId,now()+120000);staged.set(confirmation,{engine,check,config,v,binding,editProof,serverProofDigest,source,details,expiresAt:now()+120000,getDispatched:()=>dispatch,getResponse:()=>response});
   return{status:200,result:{...result.result,binding,editProof,serverProofDigest}};
  });}catch{return failure('prepare');}},
  async confirm(value,signal){let row;try{const v=confirmRequest(value);row=staged.get(v.confirmation);if(!row||row.serverProofDigest!==v.serverProofDigest)return failure('expired');staged.delete(v.confirmation);preparedEdits.delete(row.binding.recoveryId);if(row.expiresAt<=now())return failure('expired');active.add(row.binding.recoveryId);
   return await current(row.binding.accountId,row.binding.sourceIdentityDigest,async(config,check)=>{const guard=()=>{check();row.check();};const expected={binding:row.binding,editProof:row.editProof,serverProofDigest:row.serverProofDigest};let started=false;
    try{guard();signal?.throwIfAborted();await journal.beginSingleEdit({...row.source,recoveryId:row.binding.recoveryId,createdAt:now(),state:'dispatching',providerAccepted:null,sourceChanged:false,details:row.details,intentDigest:null,editProof:row.editProof,serverProofDigest:row.serverProofDigest},guard);started=true;guard();
     const data=await raw(config,row.v,guard,signal);if(sha(data)!==row.editProof.beforeRawDigest)throw Error('Raw bytes changed');guard();
     const result=await row.engine.confirm({confirmation:v.confirmation},signal);guard();
     const response=row.getResponse(),accepted=row.getDispatched()&&response?.ok===true,unknown=row.getDispatched()&&!accepted&&(!response||['connection','uncertain','cancelled'].includes(response.kind)||result.result?.kind==='uncertain');
     const receipt={state:accepted?'confirmed':unknown?'dispatching':'rejected',providerAccepted:accepted?true:unknown?null:false,sourceChanged:false};let receiptPersisted=true;try{await journal.finishSingleEdit(expected,owner,receipt,guard);}catch{receiptPersisted=false;}
     return{status:accepted||unknown?200:result.status,result:{...result.result,...expected,...receipt,dispatched:row.getDispatched(),receiptPersisted}};
    }catch{const dispatched=row.getDispatched(),accepted=dispatched&&row.getResponse()?.ok===true;let sourceChanged=false;try{guard();}catch{sourceChanged=true;}const receipt={state:accepted?'confirmed':dispatched?'dispatching':'rejected',providerAccepted:accepted?true:dispatched?null:false,sourceChanged};let receiptPersisted=false;
     if(started)try{await journal.finishSingleEdit(expected,owner,receipt,guard);receiptPersisted=true;}catch{}
     return{status:409,result:{...expected,...receipt,dispatched,receiptPersisted,verificationRequired:true,kind:'unconfirmed'}};
    }
   });
  }catch{return failure('confirm');}finally{if(row)active.delete(row.binding.recoveryId);}},
  async status(value){try{const v=recoveryRequest(value);return await current(v.binding.accountId,v.binding.sourceIdentityDigest,async(config,check)=>({status:200,result:await observed(v,check)}));}catch{return failure('status');}},
  async recover(value){return api.status(value);},
  async closeUnknown(value){try{const v=closeRequest(value);matchEditProof(null,{binding:v.binding,editProof:v.editProof,serverProofDigest:v.serverProofDigest});prune();if(active.has(v.binding.recoveryId)||preparedEdits.has(v.binding.recoveryId))return failure('active');return await current(v.binding.accountId,v.binding.sourceIdentityDigest,async(config,check)=>{
   check();const details=createDavWriteContext({...v.binding,owner},{input:{href:v.editProof.href},config,association:true});details.label='Historische Notiz: Speicherung beim Anbieter nicht belegt';
   const guard=()=>{check();prune();if(active.has(v.binding.recoveryId)||preparedEdits.has(v.binding.recoveryId))throw Error('Edit still active');};
   await journal.reviewSingleEdit(v,owner,details,guard);guard();const result=await observed({binding:v.binding,editProof:v.editProof,serverProofDigest:v.serverProofDigest},guard,v.knownProviderAccepted);return{status:200,result:{...result,knownProviderAccepted:v.knownProviderAccepted}};
  });}catch{return failure('close');}}
 };
 return Object.freeze(api);
}
