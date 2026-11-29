// Existing API jobs retain their original grants. This binds their actual page/source lifetime.
const fail=()=>Object.assign(Error('Der ursprüngliche Verfügbarkeitsauftrag oder seine Freigabe wurde geändert.'),{code:'availability-api-stale'});
export function createAvailabilityApiWorkflow({sourceLease,legacyBarrier,provider,getDriver}={}){
 const jobs=new WeakMap(),live=new Set(),permits=new WeakMap();
 function retire(context){context.retired=true;context.controller.abort();live.delete(context)}
 provider.observeInvalidation(()=>{for(const context of [...live])retire(context)});
 function capture(isCurrent){const driver=getDriver(),fence=sourceLease.captureWriter();sourceLease.assertWriter(fence);const context={driver,fence,isCurrent,handle:driver?provider.capture('calendar.availabilityApi'):null,controller:new AbortController(),retired:false,running:false,signal:null};live.add(context);return context}
 function assert(context){if(!context||context.retired)throw fail();try{context.controller.signal.throwIfAborted();if(getDriver()!==context.driver||context.isCurrent()!==true)throw fail();sourceLease.assertWriter(context.fence);if(context.driver)provider.guard(context.handle,'calendar.availabilityApi');return true}catch(error){retire(context);throw error}}
 async function tracked(context,operation){assert(context);if(context.running)throw fail();context.running=true;const invoke=async signal=>{context.signal=AbortSignal.any([signal,context.controller.signal]);context.signal.throwIfAborted();assert(context);const result=await operation();context.signal.throwIfAborted();assert(context);return result};try{return context.driver?await provider.run('calendar.availabilityApi',invoke,{signal:context.controller.signal}):await legacyBarrier.run('calendar-mail',()=>invoke(context.controller.signal),{abort:()=>context.controller.abort()})}finally{context.running=false;context.signal=null}}
 async function prepared(context,path,body,signal,sender){assert(context);if(!context.running||!context.signal)throw fail();const value=structuredClone(body),combined=AbortSignal.any([context.signal,...(signal?[signal]:[])]),serialized=JSON.stringify(value);permits.set(combined,{context,path,serialized,consumed:false});try{combined.throwIfAborted();const result=await sender(path,value,combined);combined.throwIfAborted();assert(context);return result}finally{permits.delete(combined)}}
 return Object.freeze({
  run(job,{isCurrent,canExecute,approval},operation){if(jobs.has(job))throw fail();const context=capture(isCurrent);context.canExecute=canExecute;context.approval=JSON.stringify(approval);jobs.set(job,context);return tracked(context,operation)},
  current(job){try{return assert(jobs.get(job))}catch{return false}},
  request(job,approval,signal,sender){const context=jobs.get(job);assert(context);if(context.canExecute()!==true||JSON.stringify(approval)!==context.approval)throw fail();return prepared(context,'/bridge/availability/api/execute',{jobId:job.id,approval},signal,sender)},
  async invalidate(isCurrent,sender){const context=capture(isCurrent);try{return await tracked(context,()=>prepared(context,'/bridge/availability/api/invalidate',{},null,sender))}finally{retire(context)}},
  async publish(job,result,sender){const context=jobs.get(job);try{assert(context);if(result.id!==job.id||result.ok===true&&context.canExecute()!==true)throw fail();return await tracked(context,()=>prepared(context,'/bridge/result',result,null,sender))}finally{if(context)retire(context);jobs.delete(job)}},
  isOwnedPath(path,init){return path==='/bridge/availability/api/execute'||path==='/bridge/availability/api/invalidate'||path==='/bridge/result'&&permits.has(init.signal)},
  consumePrepared(path,init){const permit=permits.get(init.signal);if(!permit||permit.consumed||permit.path!==path||(init.method||'GET').toUpperCase()!=='POST'||init.body!==permit.serialized)throw fail();assert(permit.context);init.signal.throwIfAborted();permit.consumed=true;return true}
 });
}
