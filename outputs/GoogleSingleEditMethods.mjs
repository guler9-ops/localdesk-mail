// Additive strict single-event entry points. The existing edit manager remains
// responsible for policy, durable journal transition, notify and If-Match PATCH.
const fail=()=>Object.assign(Error('Hier kann nur ein unabhängiger Google-Standardtermin bearbeitet werden. Öffnen Sie den ursprünglichen Termin erneut.'),{code:'google-edit-single'});
export function assertGoogleIndependentStandardEvent(event){
 if(!event||event.status==='cancelled'||event.locked===true||Object.hasOwn(event,'recurrence')||Object.hasOwn(event,'recurringEventId')||Object.hasOwn(event,'originalStartTime')||event.eventType!==undefined&&event.eventType!=='default')throw fail();return true;
}
export function createGoogleSingleEditMethods({methods,readCurrent,owned,authenticate,validateSelection,validateChanges}){
 const bounded=async(parent,operation)=>{const controller=new AbortController(),abort=()=>controller.abort(parent?.reason),timer=setTimeout(()=>controller.abort(),15000);if(parent?.aborted)abort();else parent?.addEventListener('abort',abort,{once:true});try{controller.signal.throwIfAborted();const result=await operation(controller.signal);controller.signal.throwIfAborted();return result}finally{clearTimeout(timer);parent?.removeEventListener('abort',abort)}};
 const selection=row=>({source:Object.fromEntries(['accountId','identity','generation','calendarId'].map(k=>[k,row.source[k]])),eventId:row.source.eventId,etag:row.source.etag});
 async function check(input,owner,signal,prepare=false){authenticate(owner);validateSelection(input,prepare);if(prepare)validateChanges(input.changes);const copy=structuredClone(input);signal?.throwIfAborted();const current=await readCurrent(copy,signal||new AbortController().signal,prepare?'prepare':'read');assertGoogleIndependentStandardEvent(current.event);signal?.throwIfAborted();return copy}
 return{
  readSingle(input,owner,signal){return bounded(signal,async currentSignal=>{const copy=await check(input,owner,currentSignal);return methods.read(copy,owner,currentSignal)})},
  prepareSingle(input,owner,signal){return bounded(signal,async currentSignal=>{const copy=await check(input,owner,currentSignal,true);return methods.prepare(copy,owner,currentSignal)})},
  confirmSingle(input,owner,signal){return bounded(signal,async currentSignal=>{const row=await owned(input.confirmation,owner);if(row.state!=='prepared')throw fail();await check(selection(row),owner,currentSignal);return methods.confirm(input,owner,currentSignal)})}
 };
}
