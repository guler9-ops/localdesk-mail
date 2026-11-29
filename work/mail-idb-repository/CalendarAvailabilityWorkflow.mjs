// Bound read-only availability jobs. Native authority remains in the actual page prelude.
const errors=new WeakSet();const fail=(code,message)=>{const error=Object.assign(Error(message),{code});errors.add(error);return error};
const routes=Object.freeze({google:{list:'/bridge/calendar/google/freebusy/list',query:'/bridge/calendar/google/freebusy/query'},caldav:{list:'/bridge/dav/freebusy/list',discover:'/bridge/dav/freebusy/discover',query:'/bridge/dav/freebusy/query',verify:'/bridge/dav/freebusy/verify'}});
const same=(a,b)=>JSON.stringify(a)===JSON.stringify(b);
export function createCalendarAvailabilityWorkflow({sourceLease,legacyBarrier,provider,getDriver}={}){
 if(!sourceLease||!legacyBarrier||!provider||typeof getDriver!=='function')throw TypeError('Actual source and tracked provider required');
 const contexts=new WeakMap(),live=new Set(),permits=new WeakMap();
 function retire(saved){if(saved.retired)return;saved.retired=true;live.delete(saved);saved.job?.controller.abort();saved.invalidate()}
 provider.observeInvalidation(()=>{for(const saved of [...live])retire(saved)});
 function open({kind,isCurrent,snapshot,invalidate}){
  if(!routes[kind]||[isCurrent,snapshot,invalidate].some(x=>typeof x!=='function'))throw TypeError('Original availability form context required');
  for(const saved of [...live])if(saved.isCurrent()!==true)retire(saved);
  const driver=getDriver(),fence=sourceLease.captureWriter();sourceLease.assertWriter(fence);
  const saved={kind,isCurrent,snapshot,invalidate,driver,fence,handle:driver?provider.capture('calendar.availability'):null,retired:false,job:null},context=Object.freeze({});contexts.set(context,saved);live.add(saved);requireContext(context);return context;
 }
 function requireContext(context){const s=contexts.get(context);if(!s||s.retired)throw fail('availability-stale','The original availability source changed');try{if(getDriver()!==s.driver||s.isCurrent()!==true)throw fail('availability-stale','The original availability form changed');sourceLease.assertWriter(s.fence);if(s.driver)provider.guard(s.handle,'calendar.availability');return s}catch(error){retire(s);throw error}}
 function assert(context){requireContext(context);return true}
 function current(context){try{requireContext(context);return true}catch{return false}}
 async function run(context,operation){const s=requireContext(context);if(s.job)throw fail('availability-pending','An availability action is still pending');const controller=new AbortController(),job={controller,signal:null};s.job=job;
  const invoke=async signal=>{job.signal=AbortSignal.any([signal,controller.signal]);job.signal.throwIfAborted();requireContext(context);const result=await operation();job.signal.throwIfAborted();requireContext(context);return result};
  try{return s.driver?await provider.run('calendar.availability',invoke,{signal:controller.signal}):await legacyBarrier.run('calendar-mail',()=>invoke(controller.signal),{abort:()=>controller.abort()})}finally{if(s.job===job)s.job=null}
 }
 async function request(context,path,input,signal,sender){const s=requireContext(context),job=s.job;if(!job?.signal)throw fail('availability-context','Availability request needs its original whole callback');
  const action=Object.keys(routes[s.kind]).find(action=>routes[s.kind][action]===path);if(!action)throw fail('unsupported','Availability account changes require the original account workflow');
  const body=input===undefined?undefined:structuredClone(input),before=structuredClone(s.snapshot());
  if(action==='list'){if(body!==undefined)throw fail('availability-context','Read-only availability list must not have a payload')}
  else if(!body?.source||!same(body.source,before.source)||Object.keys(body.source).sort().join(',')!=='accountId,generation,identity')throw fail('availability-context','The selected availability source changed');
  const combined=AbortSignal.any([job.signal,...(signal?[signal]:[])]),method=body===undefined?'GET':'POST',serialized=body===undefined?undefined:JSON.stringify(body);
  permits.set(combined,{context,path,method,serialized,consumed:false});combined.throwIfAborted();
  try{const result=await sender(path,body,combined);combined.throwIfAborted();requireContext(context);if(!same(before,s.snapshot()))throw fail('availability-stale','The original availability inputs changed');return result}finally{permits.delete(combined)}
 }
 function consumePrepared(path,init){const permit=permits.get(init.signal);if(!permit||permit.consumed||permit.path!==path||(init.method||'GET').toUpperCase()!==permit.method||init.body!==permit.serialized)throw fail('availability-context','No bound availability request');assert(permit.context);init.signal.throwIfAborted();permit.consumed=true;return true}
 return Object.freeze({open,current,assert,run,request,consumePrepared,errorKey(error){if(!errors.has(error))return null;return error.code==='unsupported'?'calendar.availability.readonlyaccount':error.code==='availability-pending'?'calendar.availability.pending':'calendar.availability.changed'},isReadPath:path=>Object.values(routes).some(group=>Object.values(group).includes(path))});
}
