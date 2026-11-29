export function createMailFlagRuntime({barrier}){
 if(!barrier||typeof barrier.guardArea!=='function'||typeof barrier.run!=='function')throw new TypeError('A reviewed legacy barrier is required');
 return Object.freeze({
  guard(){barrier.guardArea('mail-timers');},
  trackPreview(cancel){
   if(typeof cancel!=='function')throw new TypeError('A preview cancellation callback is required');
   barrier.guardArea('mail-timers');
   let release,done=false;
   const settled=new Promise(resolve=>release=resolve);
   const finish=()=>{if(!done){done=true;release();}};
   const task=barrier.run('mail-timers',()=>settled,{abort:()=>{finish();cancel();}});
   // A pause between registration and factory execution must also cancel the timer.
   task.catch(()=>{finish();cancel();});
   return finish;
  }
 });
}
