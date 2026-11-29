// Remote status queue only. Local metadata/timers require separate audit.
export function createMailStatusSyncRunner({barrier}){
 if(!barrier||typeof barrier.run!=='function')throw new TypeError('Audited status writer barrier required');
 return Object.freeze({
  run(operation){
   const controller=new AbortController();
   return barrier.run('mail-status-sync',()=>{
    controller.signal.throwIfAborted();
    return operation(controller.signal);
   },{abort:()=>controller.abort()});
  }
 });
}
