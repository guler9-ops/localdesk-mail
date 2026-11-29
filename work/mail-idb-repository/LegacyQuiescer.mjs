const error=(code,message)=>Object.assign(new Error(message),{code});

// Hooks must be wired to the real application's writer gate/job registry. No inferred
// timer IDs, forced form discard or claim of controlling an uncooperative old tab.
export function createLegacyQuiescer(hooks){
 const required=['pauseLegacyWrites','stopTimers','abortRequests','settleRequests','flushForms','verifyFlushedForms','acquireExclusiveLease','assertNoUnknownWriters'];
 if(required.some(name=>typeof hooks?.[name]!=='function'))throw error('integration','Complete legacy writer hooks required');
 let owned=false;
 return {begin(){
  if(owned)throw error('busy','Legacy quiescence session already exists');owned=true;
  let paused,resumeTimers,exclusive,requiredScope,formReceipt,phase='new';
  async function assertExclusive(){
   if(phase!=='frozen'||exclusive?.scope!==requiredScope||await exclusive?.assertHeld?.({scope:requiredScope})!==true||await hooks.assertNoUnknownWriters()!==true)throw error('exclusive','Writer exclusivity is not verified');
   if(await hooks.verifyFlushedForms(formReceipt)!==true)throw error('dirty-form','Flushed composer proof is no longer current');
   return true;
  }
  return {
   async freeze({authorityState='none',purpose='migration'}={}){
    if(phase!=='new')throw error('busy','Quiescence cannot be replayed');phase='freezing';
    paused=await hooks.pauseLegacyWrites();
    if(!paused||['resume','commit','flush'].some(name=>typeof paused[name]!=='function'))throw error('integration','Writer gate must support controlled flush, resume and committed retirement');
    resumeTimers=await hooks.stopTimers();if(typeof resumeTimers!=='function')throw error('integration','Timer stop must provide explicit pre-activation resume');
    if(!['migration','bind','rollback'].includes(purpose))throw error('integration','Unknown quiescence purpose');
    const scope=purpose==='rollback'?'all-mail-writers':'legacy-writers';
    requiredScope=scope;
    await hooks.abortRequests();await hooks.settleRequests();exclusive=await hooks.acquireExclusiveLease({scope,purpose});
    if(!exclusive||exclusive.scope!==scope||typeof exclusive.assertHeld!=='function'||typeof exclusive.release!=='function'||await exclusive.assertHeld()!==true)throw error('exclusive','No verified cross-tab writer lease for requested scope');
    if(await hooks.assertNoUnknownWriters()!==true)throw error('untracked','Untracked legacy writers prevent migration');
    if(!['none','active','rolledback'].includes(authorityState))throw error('integration','Unknown authority disposition');
    if(authorityState!=='none')await paused.commit('blocked');
    const target=authorityState==='active'?'idb':authorityState==='rolledback'?'blocked':'legacy';
    const formState=await paused.flush(authorization=>hooks.flushForms({authorization,target,scope,purpose}));
    if(formState?.clean!==true||await hooks.verifyFlushedForms(formState)!==true)throw error('dirty-form','Open forms or file reads have not been durably flushed');
    formReceipt=formState;
    exclusive.acceptFlushedForms?.(formState);
    phase='frozen';await assertExclusive();return true;
   },
   assertExclusive,
   async verifySourceSnapshot(snapshot){
    await assertExclusive();
    if(!snapshot?.sources||await hooks.verifyFlushedForms(formReceipt,{sources:snapshot.sources})!==true)throw error('dirty-form','Legacy stage snapshot does not match verified form flush');
    return true;
   },
   async cancelBeforeActivation(){
    if(phase==='finished')return;await exclusive?.release();await resumeTimers?.();await paused?.resume();phase='finished';owned=false;
   },
   async finish(mode){
    if(!['idb','blocked'].includes(mode))throw error('integration','Invalid quiescence disposition');if(phase==='finished')return;
    // Never restart legacy timers/writers once authority might be committed.
    await paused?.commit(mode);await exclusive?.release();phase='finished';owned=false;
   },
   get phase(){return phase;}
  };
 }};
}
