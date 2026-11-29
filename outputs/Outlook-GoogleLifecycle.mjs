// Tracks the complete LOCAL mail OAuth callback, including any vault commit.
// A failed callback outcome never implies that a durable write was rolled back.
export function googleMailLifecycle({cancel,now=Date.now,maxActive=20,maxTerminal=100,terminalTtl=30*60_000}){
 if(typeof cancel!=='function'||typeof now!=='function')throw new TypeError('OAuth cancellation and clock required');
 if(!Number.isSafeInteger(maxActive)||maxActive<1||maxActive>100||!Number.isSafeInteger(maxTerminal)||maxTerminal<1||maxTerminal>10_000||!Number.isSafeInteger(terminalTtl)||terminalTtl<1||terminalTtl>86_400_000)throw new TypeError('Invalid OAuth lifecycle limits');
 const active=new Map(),terminal=new Map();
 const valid=state=>typeof state==='string'&&/^[A-Za-z0-9_-]{43}$/.test(state);
 const requireState=state=>{if(!valid(state))throw Object.assign(new Error('Ungültige Google-Anmeldung.'),{code:'oauth-state'})};
 function prune(){for(const [state,item] of terminal)if(item.expires<=now())terminal.delete(state);while(terminal.size>maxTerminal)terminal.delete(terminal.keys().next().value)}
 function publicReceipt(value){
  const uuid=/^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i;
  if(value?.auth!=='google'||!['id','source','connectionRevision','connectionId'].every(key=>typeof value[key]==='string')||!uuid.test(value.id)||!/^[0-9a-f]{32}$/i.test(value.source)||!uuid.test(value.connectionRevision)||!uuid.test(value.connectionId))return null;
  return Object.freeze({id:value.id,source:value.source,connectionRevision:value.connectionRevision,connectionId:value.connectionId});
 }
 function record(state,outcome,commitReceipt){terminal.set(state,{outcome,...(commitReceipt?{commitReceipt}:{}),expires:now()+terminalTtl});prune()}
 return Object.freeze({
  complete(state,operation){
   requireState(state);prune();
   if(typeof operation!=='function')throw new TypeError('OAuth callback operation required');
   if(active.has(state)||terminal.has(state))throw Object.assign(new Error('Diese Google-Anmeldung wird bereits verarbeitet oder wurde abgeschlossen.'),{code:'oauth-replay'});
   if(active.size>=maxActive)throw Object.assign(new Error('Es werden zu viele Google-Anmeldungen verarbeitet.'),{code:'oauth-limit'});
   const job={promise:null};active.set(state,job);
   job.promise=Promise.resolve().then(operation).then(value=>{record(state,'completed',publicReceipt(value));return value},error=>{record(state,'failed');throw error}).finally(()=>active.delete(state));
   return job.promise;
  },
  async cancelAndSettle(state){
   requireState(state);prune();
   const cancelled=cancel(state);
   if(typeof cancelled!=='boolean')throw new TypeError('OAuth cancellation result must be boolean');
   const job=active.get(state);
   if(cancelled&&!job)record(state,'cancelled');
   if(job)await job.promise.catch(()=>{});
   const item=terminal.get(state),outcome=item?.outcome;
   // false alone cannot distinguish unknown state from an untracked committing
   // operation; never turn that ambiguity into an affirmative settlement ACK.
   return {cancelled,settled:cancelled||!!job||!!outcome,outcome:cancelled?'cancelled':outcome||'unknown',...(item?.commitReceipt?{commitReceipt:{...item.commitReceipt}}:{})};
  },
  proof(state){
   requireState(state);prune();
   if(active.has(state))return {settled:false,outcome:'pending'};
   const item=terminal.get(state);
   return {settled:!!item,outcome:item?.outcome||'unknown',...(item?.commitReceipt?{commitReceipt:{...item.commitReceipt}}:{})};
  },
  status(){return {active:active.size,terminal:terminal.size}}
 });
}
