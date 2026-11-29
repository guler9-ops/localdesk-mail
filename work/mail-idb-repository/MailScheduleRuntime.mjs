export function createMailScheduleRuntime({barrier}){
 if(!barrier||typeof barrier.guardArea!=='function'||typeof barrier.run!=='function')throw new TypeError('A reviewed legacy barrier is required');
 return Object.freeze({
  guard(){barrier.guardArea('mail-timers');},
  trackTimer(cancel){
   if(typeof cancel!=='function')throw new TypeError('Timer cancellation required');
   barrier.guardArea('mail-timers');
   let release,done=false;
   const waiting=new Promise(resolve=>release=resolve);
   const finish=()=>{if(!done){done=true;release();}};
   barrier.run('mail-timers',()=>waiting,{abort:()=>{finish();cancel();}}).catch(()=>{finish();cancel();});
   return finish;
  },
  run(operation){
   const controller=new AbortController();
   return barrier.run('mail-timers',()=>operation(controller.signal),{abort:()=>controller.abort()});
  }
 });
}
