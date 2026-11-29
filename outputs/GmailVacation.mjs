import {createHash,randomBytes} from 'node:crypto';import {digest,exact,fail,readJson,requestSignal} from './VacationWire.mjs';import {normalizeSettings,proposeSettings,fingerprint} from './VacationSettings.mjs';
const endpoint='https://gmail.googleapis.com/gmail/v1/users/me/settings/vacation',writers=new Map();
const clone=value=>structuredClone(value),proof=value=>{if(!digest(value))throw fail('Diese Bestätigung ist nicht verfügbar.','vacation-confirmation');return createHash('sha256').update(value).digest('hex')};
const outcome=row=>({state:row.state,source:clone(row.source),providerAccepted:row.state==='confirmed',currentStateObserved:row.state==='observed',currentStateAcknowledged:row.state==='acknowledged'});
const same=(a,b,probe=false)=>b&&['accountId','identity',...(probe?[]:['generation'])].every(key=>a[key]===b[key]);
function serial(identity,action){const previous=writers.get(identity)||Promise.resolve(),request=previous.then(action),settled=request.catch(()=>{});writers.set(identity,settled);settled.finally(()=>{if(writers.get(identity)===settled)writers.delete(identity)});return request}
export function createGmailVacation({resolveSource,journal,http=fetch,now=Date.now}){
 if(typeof resolveSource!=='function'||!journal?.get||!journal?.insert||!journal?.transition||!journal?.unresolved||!journal?.pending)throw fail('Der Abwesenheitsadapter ist noch nicht verbunden.','vacation-integration');
 const authenticate=owner=>{if(!digest(owner))throw fail('Diese Freigabe ist nicht verfügbar.','vacation-owner')};
 async function context(source,signal,{write=false,probe=false}={}){
  const value=await resolveSource(source,{write,signal,reconnectIdentityProbe:probe});
  if(!value||!same(source,value.source,probe)||!digest(value.providerIdentity)||typeof value.accessToken!=='string'||!/^[!-~]{1,5000}$/.test(value.accessToken)||write&&value.canWrite!==true)throw fail('Die Abwesenheitsfreigabe wurde geändert.','vacation-source');value.assertCurrent();return value;
 }
 async function get(ctx,signal){
  signal.throwIfAborted();ctx.assertCurrent();const response=await http(endpoint,{headers:{Authorization:'Bearer '+ctx.accessToken,'Cache-Control':'no-cache'},redirect:'error',signal});
  if(!response.ok){await response.body?.cancel?.().catch(()=>{});throw fail('Gmail konnte die Abwesenheitseinstellung nicht lesen.','vacation-provider')}const parsed=normalizeSettings(await readJson(response),{allowUnknown:true});ctx.assertCurrent();signal.throwIfAborted();return {...parsed,fingerprint:fingerprint(parsed.settings)};
 }
 const owned=async(confirmation,owner)=>{authenticate(owner);const row=await journal.get(proof(confirmation),owner);if(!row)throw fail('Diese Bestätigung ist nicht mehr verfügbar.','vacation-confirmation');return row};
 async function observe(id,owner,signal,{acknowledge=false,expectedFingerprint}={}){
  const initial=await journal.get(id,owner);if(!initial)throw fail('Dieser Abwesenheitsauftrag ist nicht verfügbar.','vacation-confirmation');
  return serial(initial.providerIdentity,async()=>{
   const row=await journal.get(id,owner);if(row.state!=='dispatching')return outcome(row);const request=requestSignal(signal);
   try{
    const ctx=await context(row.source,request.signal,{probe:true});if(ctx.providerIdentity!==row.providerIdentity)throw fail('Die Provideridentität wurde geändert.','vacation-source');const current=await get(ctx,request.signal);if(current.unsupported.length)throw fail('Zusätzliche Gmail-Einstellungen verhindern einen sicheren Abgleich.','vacation-unsupported');
    if(acknowledge){
     if(current.fingerprint!==expectedFingerprint)throw fail('Die aktuelle Abwesenheitsantwort wurde erneut geändert. Prüfen Sie sie zuerst.','vacation-conflict');ctx.assertCurrent();const updated=await journal.transition(id,owner,row.version,'acknowledged',current.fingerprint);return {...outcome(updated),observedSource:ctx.source,settings:current.settings,lateProviderWritePossible:true};
    }
    if(current.fingerprint===fingerprint(row.after)){ctx.assertCurrent();const updated=await journal.transition(id,owner,row.version,'observed',current.fingerprint);return {...outcome(updated),observedSource:ctx.source,settings:current.settings};}
    return {...outcome(row),observedSource:ctx.source,verificationRequired:true,currentStateMatches:false,settings:current.settings,fingerprint:current.fingerprint};
   }finally{request.close()}
  });
 }
 return Object.freeze({
  async read(source,owner,signal){authenticate(owner);const copy=clone(source),request=requestSignal(signal);try{const ctx=await context(copy,request.signal),current=await get(ctx,request.signal);return {source:ctx.source,...current,writable:current.unsupported.length===0,conditionalWrite:false}}finally{request.close()}},
  async prepare(input,owner,signal){
   authenticate(owner);if(!exact(input,['source','fingerprint','changes'])||!digest(input.fingerprint))throw fail('Prüfen Sie die Abwesenheitsänderung.','vacation-settings');const copy=clone(input);
   const request=requestSignal(signal);try{const ctx=await context(copy.source,request.signal,{write:true});return await serial(ctx.providerIdentity,async()=>{
     ctx.assertCurrent();request.signal.throwIfAborted();if(await journal.unresolved(ctx.providerIdentity))throw fail('Ein vorheriger Abwesenheitsauftrag ist noch unbestätigt. Prüfen Sie zuerst seinen Status.','vacation-uncertain');
     const current=await get(ctx,request.signal);if(current.unsupported.length)throw fail('Zusätzliche Gmail-Einstellungen dürfen nicht überschrieben werden.','vacation-unsupported');if(current.fingerprint!==copy.fingerprint)throw fail('Die serverseitige Abwesenheitsantwort wurde geändert. Laden Sie sie erneut.','vacation-conflict');
     const after=proposeSettings(current.settings,copy.changes),confirmation=randomBytes(32).toString('hex'),createdAt=now();ctx.assertCurrent();request.signal.throwIfAborted();
     const row={id:proof(confirmation),owner,providerIdentity:ctx.providerIdentity,version:1,state:'prepared',createdAt,expiresAt:createdAt+300000,source:ctx.source,beforeFingerprint:current.fingerprint,before:current.settings,after};
     await journal.insert(row);ctx.assertCurrent();request.signal.throwIfAborted();return {confirmation,recoveryId:row.id,expiresAt:row.expiresAt,source:ctx.source,before:current.settings,after,conditionalWrite:false,requiresLastWriterWinsAcknowledgement:true,htmlMayBeSanitized:!!after.responseBodyHtml};
   })}finally{request.close()}
  },
  async confirm(input,owner,signal){
   if(!exact(input,['confirmation','acknowledgeChange','acknowledgeLastWriterWins'])||input.acknowledgeChange!==true||input.acknowledgeLastWriterWins!==true)throw fail('Bestätigen Sie die Änderung und den fehlenden atomaren Konkurrenzschutz ausdrücklich.','vacation-confirmation');
   const initial=await owned(input.confirmation,owner);
   return serial(initial.providerIdentity,async()=>{
    const row=await owned(input.confirmation,owner);if(row.state!=='prepared'||row.expiresAt<=now())throw fail('Dieser Auftrag wurde bereits begonnen oder ist abgelaufen.','vacation-confirmation');const request=requestSignal(signal);
    try{
     if(await journal.unresolved(row.providerIdentity))throw fail('Ein vorheriger Auftrag ist noch unbestätigt. Es wurde nichts erneut gesendet.','vacation-uncertain');
     const ctx=await context(row.source,request.signal,{write:true});if(ctx.providerIdentity!==row.providerIdentity)throw fail('Die Provideridentität wurde geändert.','vacation-source');const current=await get(ctx,request.signal);
     if(current.unsupported.length||current.fingerprint!==row.beforeFingerprint){const changed=await journal.transition(row.id,owner,row.version,'conflict');return {...outcome(changed),settings:current.settings,fingerprint:current.fingerprint};}
     ctx.assertCurrent();request.signal.throwIfAborted();const dispatch=await journal.transition(row.id,owner,row.version,'dispatching');
     try{ctx.assertCurrent();request.signal.throwIfAborted()}catch{const stopped=await journal.transition(row.id,owner,dispatch.version,'rejected');return {...outcome(stopped),notDispatched:true}}
     let accepted=false;
     try{
      const response=await http(endpoint,{method:'PUT',headers:{Authorization:'Bearer '+ctx.accessToken,'Content-Type':'application/json'},body:JSON.stringify(row.after),redirect:'error',signal:request.signal});
      if(response.status===200){
       accepted=true;let actual;try{actual=normalizeSettings(await readJson(response),{allowUnknown:true})}catch{}
       const confirmed=await journal.transition(row.id,owner,dispatch.version,'confirmed');let sourceChanged=false;try{ctx.assertCurrent()}catch{sourceChanged=true}
       return {...outcome(confirmed),sourceChanged,...(actual?{settings:actual.settings,unsupported:actual.unsupported}:{}),refreshRequired:!actual,conditionalWrite:false};
      }
      await response.body?.cancel?.().catch(()=>{});
      if([400,401,403,404,409,412,429].includes(response.status)){const rejected=await journal.transition(row.id,owner,dispatch.version,'rejected');return {...outcome(rejected),providerStatus:response.status};}
      return {...outcome(dispatch),verificationRequired:true,requestMayHaveBeenAccepted:true};
     }catch{return {...outcome(dispatch),providerAccepted:accepted,verificationRequired:true,requestMayHaveBeenAccepted:true}}
    }finally{request.close()}
   });
  },
  async status(input,owner,signal){if(!exact(input,['confirmation','checkCurrent'])||input.checkCurrent!==undefined&&typeof input.checkCurrent!=='boolean')throw fail();const row=await owned(input.confirmation,owner);return input.checkCurrent===true?observe(row.id,owner,signal):{...outcome(row),verificationRequired:row.state==='dispatching'}},
  async pending(owner){authenticate(owner);return {items:await journal.pending(owner)}},
  async recover(input,owner,signal){authenticate(owner);if(!exact(input,['recoveryId','checkCurrent'])||!digest(input.recoveryId)||typeof input.checkCurrent!=='boolean')throw fail();const row=await journal.get(input.recoveryId,owner);if(!row)throw fail();return input.checkCurrent?observe(row.id,owner,signal):{...outcome(row),verificationRequired:row.state==='dispatching'}},
  async clarify(input,owner,signal){authenticate(owner);if(!exact(input,['recoveryId','fingerprint','acknowledgeUncertainOutcome','acknowledgeLastWriterWins'])||!digest(input.recoveryId)||!digest(input.fingerprint)||input.acknowledgeUncertainOutcome!==true||input.acknowledgeLastWriterWins!==true)throw fail('Prüfen und bestätigen Sie den aktuellen Serverzustand ausdrücklich.');return observe(input.recoveryId,owner,signal,{acknowledge:true,expectedFingerprint:input.fingerprint})},
  async cancel(input,owner){if(!exact(input,['confirmation']))throw fail();const row=await owned(input.confirmation,owner);if(row.state!=='prepared')throw fail('Ein bereits begonnener Serverauftrag kann nicht zurückgenommen werden.','vacation-uncertain');return outcome(await journal.transition(row.id,owner,row.version,'cancelled'))}
 });
}
