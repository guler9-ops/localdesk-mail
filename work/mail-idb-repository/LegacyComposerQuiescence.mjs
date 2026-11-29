import {legacySourceStorageKeys} from './LegacySnapshotReader.mjs';
const failure=(code,message)=>Object.assign(new Error(message),{code});
const encode=value=>JSON.stringify(value);
export function createLegacyComposerQuiescence({storageRuntime,unknownDialog}){
 if(!storageRuntime||typeof storageRuntime.prepareRecoveryFlush!=='function'||typeof storageRuntime.readSourceSnapshot!=='function'||typeof unknownDialog!=='function')throw failure('integration','Controlled source storage and dialog observer required');
 const entries=new Map(),jobs=new Set(),receipts=new WeakMap();let frozen=false,epoch=0;
 const read=entry=>{const state=entry.readState();if(!state||!Number.isSafeInteger(state.generation)||typeof state.snapshot!=='string')throw failure('integration','Composer state contract invalid');return state;};
 const sameSources=(a,b)=>a&&b&&Object.keys(a).length===Object.keys(b).length&&Object.keys(a).every(key=>Object.hasOwn(b,key)&&a[key]===b[key]);
 function tracked(operation){
  const job={promise:null};jobs.add(job);
  try{job.promise=Promise.resolve(operation()).finally(()=>jobs.delete(job));}catch(error){jobs.delete(job);throw error;}
  return job.promise;
 }
 function prune(){for(const [form,entry]of entries){const state=read(entry);if(!entry.current()&&!state.active)entries.delete(form);}}
 async function settle(){while(jobs.size)await Promise.allSettled([...jobs].map(job=>job.promise));await Promise.resolve();prune();}
 function freezeForms(){
  if(frozen)throw failure('busy','Composer forms already frozen');frozen=true;epoch++;
  for(const entry of entries.values()){entry.previousInert=entry.form.inert;entry.form.inert=true;}
  let resumed=false;
  return ()=>{if(resumed)return;resumed=true;frozen=false;epoch++;for(const entry of entries.values())entry.form.inert=entry.previousInert;};
 }
 const api={
  register({form,readState,flush,current}){
   prune();
   if(!form||entries.has(form)||[readState,flush,current].some(value=>typeof value!=='function'))throw failure('integration','Original composer registration invalid');
   if(frozen)throw failure('dirty-form','A new composer cannot open during migration');
   entries.set(form,{form,readState,flush,current,previousInert:form.inert});epoch++;
  },
  isFrozen:()=>frozen,
  owns:form=>entries.has(form),
  canClose(form){return !frozen||!entries.has(form);},
  canReplace(){return !frozen||![...entries.values()].some(entry=>entry.current());},
  trackSubmit(form,result){if(!entries.has(form)||!result?.then)return result;return tracked(()=>result);},
  runFileRead(form,operation){
   if(typeof operation!=='function')throw failure('integration','File-read factory required');
   if(frozen&&entries.has(form))return Promise.reject(failure('dirty-form','Composer file reads are frozen'));
   return tracked(operation);
  },
  settle,
  freezeForms,
  async flushForms(payload){
   if(!payload||Reflect.ownKeys(payload).some(key=>!['authorization','target','scope','purpose'].includes(key))||!['legacy','idb','blocked'].includes(payload.target)||!['legacy-writers','all-mail-writers'].includes(payload.scope)||!['migration','bind','rollback'].includes(payload.purpose))throw failure('integration','Invalid form flush payload');
   if(!frozen)throw failure('integration','Forms must be frozen before flush');
   await settle();
   if(unknownDialog())return {clean:false,reason:'unknown-open-form'};
   const durableRecoveries=[];
   for(const entry of entries.values()){
    const before=read(entry);
    if(!entry.current())return {clean:false,reason:'detached-composer'};
    if(before.uncertainSend)return {clean:false,reason:'send-outcome-needs-review'};
    if(before.fileState||before.busy)return {clean:false,reason:'pending-or-failed-files'};
    if(!before.dirty)continue;
    let outcome;
    if(payload.target==='legacy'){
     const permit=storageRuntime.prepareRecoveryFlush({authorization:payload.authorization,expectedSources:storageRuntime.readSourceSnapshot()});
     outcome=permit.run(entry.flush);
    }else if(payload.target==='idb')outcome=await entry.flush();
    else return {clean:false,reason:'blocked-dirty-composer'};
    const after=read(entry);
    if(!outcome||outcome.failed||!outcome.record||outcome.generation!==after.generation||before.snapshot!==after.snapshot||after.fileState||after.busy)return {clean:false,reason:'changed-or-unsaved-composer'};
    if(payload.target==='legacy'){
     let records;try{records=JSON.parse(storageRuntime.readSourceSnapshot()[legacySourceStorageKeys.composeRecovery]||'[]');}catch{return {clean:false,reason:'recovery-unreadable'};}
     if(!Array.isArray(records)||!records.some(record=>record.id===outcome.record.id&&encode(record)===encode(outcome.record)))return {clean:false,reason:'recovery-not-durable'};
     durableRecoveries.push(JSON.parse(encode(outcome.record)));
    }
   }
   if(unknownDialog()||jobs.size)return {clean:false,reason:'new-form-or-work'};
   const receipt=Object.freeze({clean:true});
   receipts.set(receipt,{epoch,states:new Map([...entries].map(([form,entry])=>[form,encode(read(entry))])),sources:payload.target==='legacy'?storageRuntime.readSourceSnapshot():null,durableRecoveries});
   return receipt;
  },
  verifyFlushedForms(receipt,{sources}={}){
   const proof=receipts.get(receipt);
   if(!proof||!frozen||proof.epoch!==epoch||jobs.size||unknownDialog()||proof.states.size!==entries.size)return false;
   if([...entries].some(([form,entry])=>!entry.current()||proof.states.get(form)!==encode(read(entry))))return false;
   let proposed;
   if(sources){
    const names=Object.keys(legacySourceStorageKeys);
    if(Reflect.ownKeys(sources).length!==names.length||names.some(name=>!Object.hasOwn(sources,name)))return false;
    proposed=Object.fromEntries(names.map(name=>[legacySourceStorageKeys[name],sources[name]]));
   }
   if(proof.sources&&(!sameSources(proof.sources,storageRuntime.readSourceSnapshot())||proposed&&!sameSources(proof.sources,proposed)))return false;
   if(sources&&!proof.sources)return false;
   return true;
  },
  verifyParticipantFlushed(receipt){
   const proof=receipts.get(receipt);
   if(!proof||!frozen||proof.epoch!==epoch||jobs.size||unknownDialog()||proof.states.size!==entries.size||[...entries].some(([form,entry])=>!entry.current()||proof.states.get(form)!==encode(read(entry))))return false;
   if(!proof.sources)return true;
   const now=storageRuntime.readSourceSnapshot(),key=legacySourceStorageKeys.composeRecovery;
   if(Object.keys(proof.sources).some(name=>name!==key&&proof.sources[name]!==now[name]))return false;
   let records;try{records=JSON.parse(now[key]||'[]')}catch{return false}
   return Array.isArray(records)&&proof.durableRecoveries.every(record=>records.some(value=>value.id===record.id&&encode(value)===encode(record)));
  },
  status:()=>({frozen,pending:jobs.size,registered:entries.size})
 };
 return Object.freeze(api);
}
