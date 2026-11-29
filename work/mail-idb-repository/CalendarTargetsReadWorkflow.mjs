// Only Original-New-Event target metadata. No provider write or account mutation.
const capability='calendar.targetsRead',states=new WeakMap(),errors=new WeakSet();
const fail=()=>{const e=Object.assign(Error('The original calendar target form or source changed'),{code:'calendar-targets-stale'});errors.add(e);return e};
const stableTargets=(rows,kind)=>JSON.stringify(rows.filter(a=>kind!=='dav'||a.kind==='caldav').map(a=>Object.fromEntries(['id','email','kind','connectionGeneration','stableIdentityDigest','writeAuthorized','listAuthorized','needsReconnect','url'].map(k=>[k,a[k]??null]))).sort((a,b)=>String(a.id).localeCompare(String(b.id))));
const sameAccount=(a,b)=>!!a&&!!b&&['id','email','connectionGeneration','stableIdentityDigest'].every(k=>(a[k]??null)===(b[k]??null));
const exact=(x,keys)=>x&&typeof x==='object'&&!Array.isArray(x)&&Object.keys(x).length===keys.length&&keys.every(k=>Object.hasOwn(x,k));
export function createCalendarTargetsReadWorkflow({sourceLease,provider,getDriver}={}){
 if(!sourceLease||!provider||typeof getDriver!=='function')throw TypeError('Original target source and tracker required');
 const live=new Set(),permits=new WeakMap();
 function retire(s){if(s.retired)return;s.retired=true;s.controller.abort();for(const a of s.arrays)a.length=0;s.arrays.clear();live.delete(s);try{s.discard()}catch{}}
 function assert(context){const s=states.get(context);if(!s||s.retired||!s.running||s.current()!==true||getDriver()!==s.driver){if(s)retire(s);throw fail()}try{sourceLease.assertWriter(s.fence);provider.guard(s.handle,capability);s.signal.throwIfAborted();return s}catch{retire(s);throw fail()}}
 provider.observeInvalidation(()=>{for(const s of [...live])retire(s)});
 const api=Object.freeze({
  async run({current,discard},operation){if(typeof current!=='function'||typeof discard!=='function'||typeof operation!=='function')throw TypeError('Original target callbacks required');for(const s of [...live])if(s.current()!==true)retire(s);const driver=getDriver();if(!driver)throw fail();const fence=sourceLease.captureWriter();sourceLease.assertWriter(fence);const controller=new AbortController(),context=Object.freeze({}),s={driver,fence,controller,current,discard,arrays:new Set(),accounts:new Map(),googleStatus:null,davStatus:null,retired:false,running:true,signal:controller.signal,handle:provider.capture(capability)};states.set(context,s);live.add(s);
   try{return await provider.run(capability,async signal=>{s.signal=AbortSignal.any([signal,controller.signal]);assert(context);const result=await operation(context);assert(context);return result},{signal:controller.signal})}catch(e){retire(s);throw e}finally{s.running=false}
  },
  current(context){try{assert(context);return true}catch{return false}},
  publish(context,operation){assert(context);const v=operation();assert(context);return v},
  async request(context,path,body,signal,sender){const s=assert(context);let payload;
   if(path==='/bridge/calendar/google'||path==='/bridge/dav/accounts'){if(body!==undefined)throw fail()}
   else if(path==='/bridge/calendar/google/calendars'){if(!exact(body,['id']))throw fail();const a=s.accounts.get(body.id);if(!a||a.needsReconnect===true||a.listAuthorized!==true||typeof a.connectionGeneration!=='string')throw fail();payload={id:body.id,source:{accountId:a.id,identity:a.stableIdentityDigest??null,generation:a.connectionGeneration,calendarId:'primary'}}}
   else throw fail();
   const combined=AbortSignal.any([s.signal,...(signal?[signal]:[])]),permit={context,path,body:payload===undefined?undefined:JSON.stringify(payload),method:payload===undefined?'GET':'POST',consumed:false};permits.set(combined,permit);
   try{combined.throwIfAborted();const result=await sender(path,payload,combined);combined.throwIfAborted();assert(context);if(!result||typeof result!=='object')throw fail();
    if(path==='/bridge/calendar/google/calendars'){const account=s.accounts.get(body.id);if(!sameAccount(account,result.account)||typeof result.account.writeAuthorized!=='boolean'||!Array.isArray(result.calendars))throw fail();s.arrays.add(result.calendars)}
    else{if(!Array.isArray(result.accounts)||result.accounts.some(a=>!a||typeof a.id!=='string')||new Set(result.accounts.map(a=>a.id)).size!==result.accounts.length)throw fail();const field=path==='/bridge/calendar/google'?'googleStatus':'davStatus',stamp=stableTargets(result.accounts,field==='davStatus'?'dav':'google');if(s[field]!==null&&s[field]!==stamp)throw fail();s[field]=stamp;s.arrays.add(result.accounts);if(field==='googleStatus'){s.accounts.clear();for(const a of result.accounts)s.accounts.set(a.id,structuredClone(a))}}
    assert(context);return result;
   }catch(e){retire(s);throw e}finally{permits.delete(combined)}
  },
  async verify(context,signal,sender){const s=assert(context);if(s.googleStatus===null||s.davStatus===null)throw fail();await Promise.all([api.request(context,'/bridge/calendar/google',undefined,signal,sender),api.request(context,'/bridge/dav/accounts',undefined,signal,sender)]);assert(context);return true},
  isOwnedRequest(_path,init){return !!permits.get(init?.signal)},
  consumePrepared(path,init){const p=permits.get(init?.signal);if(!p||p.consumed||p.path!==path||(init.method||'GET').toUpperCase()!==p.method||init.body!==p.body)throw fail();assert(p.context);init.signal.throwIfAborted();p.consumed=true;return true},
  errorKey(error){return errors.has(error)?'calendar.targets.changed':null}
 });
 return api;
}

