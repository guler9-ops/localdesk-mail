import {createOAuthPendingSession} from './OAuthPendingSession.mjs';
// Partial runtime adapter. It does not certify coverage or activate migration.
export function createAccountWorkflowRunner({barrier}){
 if(!barrier||typeof barrier.run!=='function')throw new TypeError('An audited writer barrier is required');
 const areas=Object.freeze({receive:'mail-receive',check:'mail-account-actions',refresh:'mail-account-actions',credentials:'mail-account-actions',reload:'mail-account-actions',forget:'mail-account-actions',unremember:'mail-account-actions',repair:'mail-account-actions','auto-receive':'mail-receive','fetch-connected':'mail-receive'});
 const continuations=new WeakMap();
 return Object.freeze({
  runOAuth(operation,{cancel,onError,onUncertain}={}){return createOAuthPendingSession({barrier,operation,cancel,onError,onUncertain}).opened},
  modalContinuation(fn){return typeof fn==='function'?continuations.get(fn)||null:null},
  runModal(kind,operation,{onError,onSettled=()=>{},beforeContinuation=()=>true,beforeModalClose=()=>true}={}){
   const area=areas[kind];
   if(!area||typeof operation!=='function'||typeof onError!=='function')return Promise.reject(new TypeError('Modal workflow and error reporter required'));
   const controller=new AbortController();let delivered=false,used=false,finish;
   const completion=new Promise(resolve=>finish=resolve);
   let deliver,reject;
   const result=new Promise((resolve,fail)=>{deliver=resolve;reject=fail});
   const task=barrier.run(area,async()=>{
    controller.signal.throwIfAborted();
    const next=await operation(controller.signal);
    if(controller.signal.aborted){delivered=true;deliver(false);return}
    if(typeof next!=='function'){delivered=true;deliver(next);return}
    delivered=true;
    const continuation=(...args)=>{
     if(used)return;used=true;
     try{
      if(!beforeContinuation()){finish();return}
      controller.signal.throwIfAborted();barrier.guardArea(area);
      Promise.resolve(next(...args)).then(finish,error=>{finish();onError(error)});
     }catch(error){finish();if(error.name!=='AbortError'&&!['migration-frozen','untracked'].includes(error.code))onError(error);}
    };
    continuations.set(continuation,Object.freeze({
     beforeClose(){
      if(controller.signal.aborted||used)return false;
      try{barrier.guardArea(area);return beforeModalClose()}catch{return false}
     },
     discard(){if(!used){used=true;finish()}}
    }));
    deliver(continuation);
    await completion;
   },{abort:()=>{controller.abort();if(delivered&&!used)finish()}});
   const settled=()=>{try{onSettled()}catch(error){onError(error)}};
   Promise.resolve(task).then(settled,error=>{settled();if(!delivered)reject(error)});
   return result;
  },
  run(kind,operation,{signal}={}){
   const area=areas[kind];
   if(!area||typeof operation!=='function')return Promise.reject(new TypeError('Unknown account workflow'));
   const controller=new AbortController();
   const abort=()=>controller.abort(signal?.reason);
   if(signal?.aborted)abort();else signal?.addEventListener('abort',abort,{once:true});
   let task;
   try{
    task=barrier.run(area,()=>{
     controller.signal.throwIfAborted();
     return operation(controller.signal);
    },{abort:()=>controller.abort()});
   }catch(error){task=Promise.reject(error)}
   return Promise.resolve(task).finally(()=>signal?.removeEventListener('abort',abort));
  }
 });
}
