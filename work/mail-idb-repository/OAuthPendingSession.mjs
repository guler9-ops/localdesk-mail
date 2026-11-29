// Human authorization waiting is part of this job, not a gap between HTTP jobs.
export function createOAuthPendingSession({barrier,operation,cancel,onError=()=>{},onUncertain=()=>{}}){
 if(!barrier||typeof barrier.run!=='function'||typeof operation!=='function'||typeof cancel!=='function')throw new TypeError('OAuth session integration required');
 const area='mail-account-actions',controller=new AbortController(),steps=new Set();
 let phase='opening',context=null,state=null,begun=false,openingDone=false,cancelRequested=false,terminalRequested=false,terminalAck=null,cancelPromise=null,closedRequested=false;
 let resolveOpened,rejectOpened,resolveOpening,resolveDone;
 const opened=new Promise((resolve,reject)=>{resolveOpened=resolve;rejectOpened=reject});
 const opening=new Promise(resolve=>resolveOpening=resolve),done=new Promise(resolve=>resolveDone=resolve);
 const report=error=>{try{onError(error)}catch{}};
 const uncertain=error=>{if(phase==='done')return;phase='uncertain';cancelRequested=true;controller.abort();try{onUncertain(error)}catch(cause){report(cause)}};
 const active=()=>!cancelRequested&&!terminalRequested&&['opening','waiting'].includes(phase);
 function release(){if(terminalRequested&&openingDone&&steps.size===0){phase='done';resolveDone()}}
 async function waitSteps(){while(steps.size)await Promise.allSettled([...steps])}
 const session=Object.freeze({
  get signal(){return controller.signal},get active(){return active()},get settled(){return phase==='done'},get phase(){return phase},get context(){return context},get state(){return state},
  bindContext(value){if(context&&context!==value)throw new Error('OAuth session already owns another pending context');context=value;},
  bindState(value){if(typeof value!=='string'||!/^[A-Za-z0-9_-]{43}$/.test(value)||state&&state!==value)throw new Error('OAuth state does not belong to this session');state=value;},
  uncertain,
  finish(ack){if(phase==='done')return false;if(ack?.settled!==true){uncertain(new Error('Google-Anmeldezustand ist nicht bestätigt.'));return false}terminalRequested=true;terminalAck=ack;phase='finishing';release();return true;},
  runStep(step){
   if(!active())return Promise.resolve();
   if(steps.size)return steps.values().next().value;
   try{barrier.guardArea(area)}catch{return Promise.resolve()}
   let task;
   task=Promise.resolve().then(()=>{if(!active())return;barrier.guardArea(area);return step(session)}).catch(error=>{if(error.name!=='AbortError'&&!['migration-frozen','untracked'].includes(error.code))report(error)}).finally(()=>{steps.delete(task);release()});
   steps.add(task);return task;
  },
  cancel(closed=false){
   if(!closed&&phase==='uncertain'&&!cancelPromise)closedRequested=false;else closedRequested||=closed;
   cancelRequested=true;controller.abort();
   if(phase==='done')return Promise.resolve(terminalAck||{settled:true});
   if(cancelPromise)return cancelPromise;
   cancelPromise=(async()=>{
    await opening;await waitSteps();
    if(!begun&&phase==='done')return {settled:true,outcome:'not-started'};
    if(terminalRequested){release();return terminalAck}
    phase='cancelling';let ack;
    try{ack=await cancel(session,closedRequested)}catch(error){uncertain(error);return {settled:false,outcome:'unknown'}}
    if(ack?.settled!==true){uncertain(new Error('Der Abschluss oder Abbruch der Google-Anmeldung ist nicht bestätigt.'));return ack||{settled:false,outcome:'unknown'}}
    terminalRequested=true;terminalAck=ack;phase='finishing';release();return ack;
   })().finally(()=>{cancelPromise=null});
   return cancelPromise;
  }
 });
 const task=barrier.run(area,async()=>{
  begun=true;
  if(controller.signal.aborted){openingDone=true;terminalRequested=true;terminalAck={settled:true,outcome:'not-started'};resolveOpening();resolveOpened();release();return}
  try{const value=await operation(session);openingDone=true;resolveOpening();if(!cancelRequested)phase='waiting';resolveOpened(value)}
  catch(error){openingDone=true;resolveOpening();uncertain(error);rejectOpened(error)}
  if(cancelRequested&&phase!=='uncertain')session.cancel(true);
  release();await done;
 },{abort:()=>{session.cancel(true)}});
 Promise.resolve(task).catch(error=>{
  if(!begun){phase='done';openingDone=true;resolveOpening();resolveDone();rejectOpened(error)}
  else{uncertain(error);report(error)}
 });
 return Object.freeze({opened,session});
}
