// Read-only Google calendar jobs use the actual existing source and provider lifecycle.
const errors=new WeakSet();const fail=()=>{const error=Object.assign(Error('Die ursprüngliche Google-Kalenderquelle oder die offene Ansicht wurde geändert. Laden Sie ausdrücklich neu.'),{code:'google-read-stale'});errors.add(error);return error};
const kinds={status:[''],detail:[],list:['/calendars'],events:['/events'],refresh:['/events'],startup:['','/calendars','/events']};
export function createGoogleCalendarReadWorkflow({sourceLease,legacyBarrier,provider,getDriver}){
 let seen=false,needsExplicit=false;const states=new WeakMap(),live=new Set(),permits=new WeakMap(),invalidators=new Set();
 const clear=(s,reason)=>{for(const array of s.arrays)array.length=0;s.arrays.clear();if(reason!=='context'){for(const array of s.publishedArrays)array.length=0}s.publishedArrays.clear();s.discard?.(reason)};
 function retire(s,reason='context'){if(reason==='account')needsExplicit=true;s.reason=reason;s.retired=true;s.controller.abort();live.delete(s);clear(s,reason)}
 function invalidate(){if(seen)needsExplicit=true;for(const fn of invalidators)fn();for(const s of [...live])retire(s,'source')}
 provider.observeInvalidation(invalidate);
 function source(s){if(!s||s.retired)throw fail();try{if(getDriver()!==s.driver)throw fail();sourceLease.assertWriter(s.fence);if(s.driver)provider.guard(s.handle,'calendar.googleRead');return true}catch(error){invalidate();throw error}}
 function assert(context){const s=states.get(context);source(s);if(s.current&&s.current()!==true){retire(s);throw fail()}return s}
 return Object.freeze({
  errorKey:error=>errors.has(error)?'calendar.google.read.changed':null,canRestore:()=>!needsExplicit,acceptStatus(context){assert(context);needsExplicit=false},onSourceInvalidation(fn){if(typeof fn!=='function')throw TypeError('Original cleanup required');invalidators.add(fn)},
  async run(kind,operation){if(!kinds[kind]||kind==='startup'&&needsExplicit)throw fail();seen=true;for(const s of [...live])if(!s.running&&s.current?.()===false)retire(s);const driver=getDriver(),fence=sourceLease.captureWriter();sourceLease.assertWriter(fence);const context=Object.freeze({}),s={kind,driver,fence,handle:driver?provider.capture('calendar.googleRead'):null,controller:new AbortController(),arrays:new Set(),publishedArrays:new Set(),current:null,source:null,body:null,discard:null,retired:false,running:true,signal:null};states.set(context,s);live.add(s);
   const invoke=async signal=>{s.signal=AbortSignal.any([signal,s.controller.signal]);s.signal.throwIfAborted();assert(context);const result=await operation(context);s.signal.throwIfAborted();assert(context);return result};
   try{return driver?await provider.run('calendar.googleRead',invoke,{signal:s.controller.signal}):await legacyBarrier.run('calendar-mail',()=>invoke(s.controller.signal),{abort:()=>s.controller.abort()})}finally{s.running=false;s.signal=null}
  },
  bind(context,{current,source:tuple=null,body,discard}){const s=assert(context);if(typeof current!=='function')throw fail();s.current=current;s.source=tuple===null?null:structuredClone(tuple);s.body=body===undefined?undefined:JSON.stringify(body);s.discard=discard;assert(context)},
  current(context){try{assert(context);return true}catch{return false}},
  publish(context,operation){assert(context);const result=operation();assert(context);return result},
  ownArray(context,array){const s=assert(context);if(!Array.isArray(array))throw fail();s.publishedArrays.add(array)},
  async request(context,path,body,signal,sender){const s=assert(context);if(!s.running||!s.signal||!kinds[s.kind].includes(path)||!s.current||JSON.stringify(body)!==s.body)throw fail();let payload=body===undefined?undefined:structuredClone(body);
   if(path){const source=s.source;if(!source||source.accountId!==payload.id||source.calendarId!==(path==='/events'?(payload.calendarId||'primary'):'primary'))throw fail();if(s.driver)payload={...payload,source:structuredClone(source)}}else if(body!==undefined)throw fail();
   const combined=AbortSignal.any([s.signal,...(signal?[signal]:[])]),full='/bridge/calendar/google'+path;permits.set(combined,{context,path:full,serialized:payload===undefined?undefined:JSON.stringify(payload),method:payload===undefined?'GET':'POST',consumed:false});
   try{combined.throwIfAborted();const result=await sender(full,payload,combined);for(const field of ['accounts','calendars','events'])if(Array.isArray(result?.[field]))s.arrays.add(result[field]);try{combined.throwIfAborted();assert(context)}catch(error){clear(s,s.reason||'context');throw error}return result}catch(error){if(error.googleReadSourceChanged===true)retire(s,'account');throw error}finally{permits.delete(combined)}
  },
  isReadPath:path=>['/bridge/calendar/google','/bridge/calendar/google/calendars','/bridge/calendar/google/events'].includes(path),
  consumePrepared(path,init){const permit=permits.get(init.signal);if(!permit||permit.consumed||permit.path!==path||(init.method||'GET').toUpperCase()!==permit.method||init.body!==permit.serialized)throw fail();assert(permit.context);init.signal.throwIfAborted();permit.consumed=true;return true}
 });
}
