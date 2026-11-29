const fail=(code,message)=>Object.assign(new Error(message),{code});
export function createSourceParticipant({barrier,forms,stopTimers,target=()=> 'legacy'}){
 if(!barrier||typeof barrier.assertAuditBuild!=='function'||!forms||typeof stopTimers!=='function'||typeof target!=='function')throw fail('integration','Audited participant owners required');
 const handles=new WeakMap();let active=null,ownerReceipt=null;
 const quiet=()=>barrier.status().paused&&barrier.status().pending===0&&forms.status().frozen&&forms.status().pending===0&&barrier.assertNoUnknownWriters();
 return Object.freeze({
  isPaused:()=>barrier.status().paused,
  assertBuild(buildId){barrier.assertAuditBuild(buildId);return true;},
  isQuiesced:quiet,
  observeOwnerFlush(receipt){if(forms.verifyFlushedForms(receipt)!==true)throw fail('dirty-form','Original owner snapshot is not verified');ownerReceipt=receipt;},
  captureCurrent:()=>quiet()&&!!ownerReceipt&&forms.verifyFlushedForms(ownerReceipt)===true,
  async pause(request){
   if(active)throw fail('busy','Participant already paused');const gate=barrier.pauseLegacyWrites(),resumeTimers=await stopTimers();
   if(typeof resumeTimers!=='function')throw fail('integration','Participant timer resume callback missing');
   const handle=Object.freeze({});handles.set(handle,{gate,resumeTimers,request});active=handle;
   barrier.abortRequests();await barrier.settleRequests();await forms.settle();if(!quiet())throw fail('untracked','Unknown participant writers prevent source leasing');return handle;
  },
  async flush(handle,request){
   const state=handles.get(handle);if(handle!==active||!state||state.request.challenge!==request.challenge||!quiet())throw fail('source-conflict','Participant pause handle is stale');
   const receipt=await state.gate.flush(authorization=>forms.flushForms({authorization,target:target(),scope:request.scope,purpose:request.purpose}));
   if(receipt.clean!==true||forms.verifyFlushedForms(receipt)!==true)throw fail('dirty-form','Participant recovery could not be durably flushed');state.receipt=receipt;return receipt;
  },
  verify(receipt){return quiet()&&(forms.verifyParticipantFlushed?.(receipt)??forms.verifyFlushedForms(receipt))===true;},
  async resume(handle){const state=handles.get(handle);if(!state||handle!==active)throw fail('source-conflict','Cannot resume a different participant');await state.resumeTimers();state.gate.resume();active=null;handles.delete(handle);}
 });
}
