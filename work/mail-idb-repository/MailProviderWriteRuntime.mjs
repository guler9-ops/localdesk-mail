// Active-mail jobs participate in the actual source pause/settle protocol.
// This tracks an already admitted writer; it does not create profile/API authority.
const fail=(code,message)=>Object.assign(Error(message),{code});
export function createMailProviderWriteRuntime({sourceLease,getDriver}={}){
 if(!sourceLease||['captureWriter','assertWriter','status'].some(k=>typeof sourceLease[k]!=='function')||typeof getDriver!=='function')throw new TypeError('Actual source lease and current published driver required');
 const handles=new WeakMap(),jobs=new Set(),invalidators=new Set();const notify=()=>{for(const fn of [...invalidators])fn()};let paused=false,closed=false,epoch=0;
 const actual=capability=>{const driver=getDriver();if(closed||paused||sourceLease.status().kind!=='idb'||!driver||driver.allows(capability)!==true)throw fail('not-ready','The active provider write path is not available');return driver};
 function capture(capability){if(!['calendar.davEdit','calendar.googleEdit','mail.sync','mail.send','mail.api','mail.accountSetup','calendar.mail','calendar.availability','calendar.availabilityApi','calendar.googleRead','calendar.targetsRead','calendar.googleCreate','calendar.davCreate'].includes(capability))throw fail('unsupported','Unsupported provider write path');const driver=actual(capability),fence=sourceLease.captureWriter();sourceLease.assertWriter(fence);const handle=Object.freeze({});handles.set(handle,{driver,fence,epoch,capability});return handle}
 function guard(handle,capability){const saved=handles.get(handle);if(!saved||saved.epoch!==epoch||saved.capability!==capability||actual(capability)!==saved.driver)throw fail('not-ready','The original provider writer changed');sourceLease.assertWriter(saved.fence);return true}
 async function run(capability,operation,{signal,abort:abortOwner}={}){
  if(typeof operation!=='function')throw new TypeError('Provider callback required');const handle=capture(capability),controller=new AbortController(),abort=()=>controller.abort(signal?.reason);if(signal?.aborted)abort();else signal?.addEventListener('abort',abort,{once:true});
  const cancelOwner=()=>{try{abortOwner?.()}catch{}};controller.signal.addEventListener('abort',cancelOwner,{once:true});if(controller.signal.aborted)cancelOwner();const job={controller,promise:null};jobs.add(job);
  try{job.promise=Promise.resolve().then(()=>{controller.signal.throwIfAborted();guard(handle,capability);return operation(controller.signal,handle)});const value=await job.promise;controller.signal.throwIfAborted();guard(handle,capability);return value}
  finally{jobs.delete(job);controller.signal.removeEventListener('abort',cancelOwner);signal?.removeEventListener('abort',abort)}
 }
 const abortRequests=()=>{for(const job of jobs)job.controller.abort()};
 async function settleRequests(){while(jobs.size)await Promise.allSettled([...jobs].map(job=>job.promise));}
 function pause(){paused=true;epoch++;notify();let finished=false;return Object.freeze({resume(){if(finished)return;finished=true;if(!closed)paused=false},commit(){if(finished)return;finished=true;paused=true}})}
 function resumeAfterBinding(){if(closed)throw fail('closed','Provider runtime is closed');const driver=getDriver();if(sourceLease.status().kind!=='idb'||!driver||!['mail.sync','mail.send'].some(c=>driver.allows(c)===true))throw fail('not-ready','Actual active source binding is required');sourceLease.assertWriter(sourceLease.captureWriter());epoch++;notify();paused=false;return true}
 return Object.freeze({capture,guard,run,observeInvalidation(fn){if(typeof fn!=='function')throw TypeError('Callback required');invalidators.add(fn);return()=>invalidators.delete(fn)},pause,resumeAfterBinding,abortRequests,settleRequests,status:()=>({paused,closed,pending:jobs.size}),async close(){closed=true;paused=true;epoch++;notify();abortRequests();await settleRequests()}});
}
