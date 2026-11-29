import {createHash,randomBytes} from 'node:crypto';
import{createGoogleSingleEditMethods}from'./GoogleSingleEditMethods.mjs';
import{createGoogleEditRecoveryMethods}from'./GoogleEditRecoveryMethods.mjs';
import {validateGoogleEditChanges} from './GoogleEditJournal.mjs';

const message='Die Google-Kalenderänderung konnte nicht sicher bestätigt werden. Prüfen Sie den aktuellen Termin, bevor Sie erneut ändern.';
const fail=text=>new Error(text||message);
const digest=value=>typeof value==='string'&&/^[a-f0-9]{64}$/.test(value);
const exact=(value,keys)=>!!value&&typeof value==='object'&&!Array.isArray(value)&&Object.keys(value).every(key=>keys.includes(key));
const fields=['summary','description','location','start','end'];
const activeDispatches=new Set();
const proof=confirmation=>{
 if(!digest(confirmation))throw fail('Diese Bestätigung ist ungültig. Bereiten Sie die Änderung erneut vor.');
 return createHash('sha256').update(confirmation).digest('hex');
};

async function resource(response){
 const limit=500_000,declared=response.headers?.get('content-length');
 if(declared!==null&&declared!==undefined&&(!/^\d+$/.test(declared)||Number(declared)>limit))throw fail();
 const reader=response.body?.getReader?.();if(!reader)throw fail();
 const chunks=[];let total=0,complete=false;
 try{
  for(;;){const part=await reader.read();if(part.done){complete=true;break}total+=part.value.byteLength;if(total>limit)throw fail();chunks.push(Buffer.from(part.value))}
 }finally{if(!complete)await reader.cancel().catch(()=>{});reader.releaseLock()}
 const bytes=Buffer.concat(chunks);
 if(bytes.subarray(0,3).equals(Buffer.from([239,187,191])))throw fail();
 try{
  const value=JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(bytes));
  if(!value||typeof value!=='object'||Array.isArray(value))throw fail();return value;
 }catch{throw fail()}
}

function requestSignal(signal){
 const controller=new AbortController(),timer=setTimeout(()=>controller.abort(),15000);
 const abort=()=>controller.abort();if(signal?.aborted)controller.abort();else signal?.addEventListener('abort',abort,{once:true});
 return {signal:controller.signal,close(){clearTimeout(timer);signal?.removeEventListener('abort',abort)}};
}

function sameSource(expected,current,{probe=false}={}){
 return current&&['accountId','identity','calendarId',...(Object.hasOwn(expected,'providerId')?['providerId']:[]),...(probe?[]:['generation'])].every(key=>expected[key]===current[key]);
}
function matchesChanges(event,changes,{allowMissingEmpty=false}={}){
 return Object.entries(changes).every(([key,value])=>{
  if(!['start','end'].includes(key))return (Object.hasOwn(event,key)||allowMissingEmpty)&&(event[key]??'')===value;
  const actual=event[key];
  if(value.date)return actual?.date===value.date;
  return typeof actual?.dateTime==='string'&&Date.parse(actual.dateTime)===Date.parse(value.dateTime)&&
   (value.timeZone===undefined||actual.timeZone===value.timeZone);
 });
}

// Existing-event updates only; create/delete/master-series need separate
// workflows. The paired browser is a full app principal. API-job instances
// must supply their synchronous, server-verified authorizeEvent policy and
// must never enable administrativeRecovery from client-controlled input.
export function createGoogleCalendarEdits({resolveCalendarSource,journal,http=fetch,now=Date.now,authorizeEvent=()=>true,administrativeRecovery=false,listEvents=null,claimMutationTarget=null}){
 if(typeof resolveCalendarSource!=='function'||!journal?.insert||!journal?.get||!journal?.transition||!journal?.pending)throw fail();
 if(typeof administrativeRecovery!=='boolean'||administrativeRecovery&&(!journal.getForAdministrativeRecovery||!journal.pendingForAdministrativeRecovery))throw fail();
 if(claimMutationTarget!==null&&typeof claimMutationTarget!=='function')throw fail(); // Server-owned family lock, never a tool-input option.
 const active=activeDispatches;
 const policyAllowed=(source,effects,phase)=>{
  try{
   const verdict=authorizeEvent({source:structuredClone(source),private:effects.private===true,phase});
   if(verdict&&typeof verdict.then==='function'){Promise.resolve(verdict).catch(()=>{});return false}
   return verdict===true;
  }catch{return false}
 };
 const checkPolicy=(source,effects,phase)=>{if(!policyAllowed(source,effects,phase))throw fail('Für diesen Google-Termin fehlt die Freigabe.')};
 const sourceCurrent=context=>{try{return context.assertCurrent?.()===true}catch{return false}};
 const current=context=>{if(!sourceCurrent(context))throw fail('Die Kalenderverbindung wurde geändert. Öffnen Sie den Termin erneut.')};
 const authenticate=owner=>{if(!digest(owner))throw fail('Diese Kalenderfreigabe ist nicht verfügbar.')};
 async function contextFor(source,signal,{write=true,probe=false}={}){
  const binding=Object.fromEntries(['accountId','identity','generation','calendarId','providerId'].filter(key=>Object.hasOwn(source,key)).map(key=>[key,source[key]]));
  const context=await resolveCalendarSource(binding,{write,signal,reconnectIdentityProbe:probe});
  if(!context||!sameSource(source,context.source,{probe})||typeof context.accessToken!=='string'||!context.accessToken||context.accessToken.length>5000||/[\x00-\x20\x7f]/.test(context.accessToken))throw fail();
  if(write&&(context.writable!==true||!['owner','writer'].includes(context.accessRole)))throw fail('Für diesen Google-Kalender fehlt die Schreibfreigabe.');
  current(context);return context;
 }
 function url(source,eventId,notify=false){
  if(typeof eventId!=='string'||!eventId||eventId.length>1024||/[\x00-\x1f\x7f]/.test(eventId)||['.','..'].includes(eventId))throw fail();
  const address=new URL('https://www.googleapis.com/calendar/v3/calendars/'+encodeURIComponent(source.providerId)+'/events/'+encodeURIComponent(eventId));
  if(notify!==null)address.searchParams.set('sendUpdates',notify?'all':'none');return address.href;
 }
 const headers=context=>({Authorization:'Bearer '+context.accessToken,'Cache-Control':'no-cache'});
 const outcome=row=>({state:row.state,recoveryId:row.id,providerAccepted:row.state==='confirmed',currentStateObserved:row.state==='observed',
  ...(row.state==='reviewed'?{manuallyReviewed:true}:{})});
 async function owned(confirmation,owner){authenticate(owner);const id=proof(confirmation),row=await journal.get(id,owner);if(!row)throw fail('Diese Bestätigung ist nicht mehr verfügbar.');return row}
 const publicSource=context=>Object.fromEntries(['accountId','identity','generation','calendarId'].map(key=>[key,context.source[key]]));
 const validSource=source=>exact(source,['accountId','identity','generation','calendarId'])&&digest(source.accountId)&&digest(source.identity)&&digest(source.generation)&&(source.calendarId==='primary'||digest(source.calendarId));
 function readable(event,context){
  const privateEvent=event.visibility==='private'||event.visibility==='confidential',redacted=privateEvent&&!['owner','writer'].includes(context.accessRole);
  const result={id:event.id,summary:redacted?'Beschäftigt':event.summary||'',description:redacted?'':event.description||'',location:redacted?'':event.location||'',
   start:datePart(event.start),end:datePart(event.end),private:privateEvent,redacted};
  if(typeof event.etag==='string'&&/^"[\x21\x23-\x7e]{1,254}"$/.test(event.etag))result.etag=event.etag;
  if(typeof event.transparency==='string')result.transparency=event.transparency;
  if(typeof event.recurringEventId==='string')result.recurringEventId=event.recurringEventId;
  if(typeof event.eventType==='string')result.eventType=event.eventType;
  if(typeof event.locked==='boolean')result.locked=event.locked;
  return result;
 }
 function validateSelection(input,withChanges=false){
  if(!exact(input,['source','eventId','etag',...(withChanges?['changes']:[])])||!validSource(input.source)||typeof input.etag!=='string'||!/^"[\x21\x23-\x7e]{1,254}"$/.test(input.etag)||
   withChanges&&(!exact(input.changes,fields)||!Object.keys(input.changes).length))throw fail('Prüfen Sie die ausgewählten Terminänderungen.');
 }
 async function readCurrent(input,signal,phase){
  const context=await contextFor(input.source,signal);
  signal.throwIfAborted();current(context);
  const response=await http(url(context.source,input.eventId,null),{headers:headers(context),redirect:'error',signal});
  if(!response.ok)throw fail('Der aktuelle Google-Termin konnte nicht gelesen werden.');
  const event=await resource(response);current(context);signal.throwIfAborted();
  if(event.id!==input.eventId||event.etag!==input.etag||event.status==='cancelled')throw fail('Der Termin wurde inzwischen geändert oder gelöscht. Öffnen Sie ihn erneut.');
  if(event.eventType!==undefined&&typeof event.eventType!=='string'||event.locked!==undefined&&typeof event.locked!=='boolean'||
   event.recurrence!==undefined&&!Array.isArray(event.recurrence)||event.recurringEventId!==undefined&&(typeof event.recurringEventId!=='string'||!event.recurringEventId||event.recurringEventId.length>1024)||
   event.attendeesOmitted!==undefined&&typeof event.attendeesOmitted!=='boolean')throw fail('Die Bearbeitbarkeit dieses Google-Termins konnte nicht bestätigt werden.');
  if(event.eventType&&event.eventType!=='default')throw fail('Dieser besondere Google-Termintyp ist noch nicht bearbeitbar.');
  if(event.locked===true)throw fail('Dieser Google-Termin ist gegen Änderungen gesperrt.');
  if(Array.isArray(event.recurrence)&&event.recurrence.length)throw fail('Eine ganze Google-Terminserie benötigt einen eigenen Bearbeitungsschritt.');
  if(event.attendees!==undefined&&!Array.isArray(event.attendees)||event.attendees?.length>10000)throw fail();
  for(const key of ['summary','description','location'])if(event[key]!==undefined&&typeof event[key]!=='string')throw fail();
  const effects={attendeeCount:event.attendees?.length||0,attendeesUnknown:event.attendeesOmitted===true,series:!!event.recurringEventId,
   private:event.visibility==='private'||event.visibility==='confidential'};
  checkPolicy(context.source,effects,phase);current(context);
  return {context,event,effects};
 }
 function datePart(value){
  if(typeof value?.date==='string'&&/^\d{4}-\d\d-\d\d$/.test(value.date)&&Number.isFinite(Date.parse(value.date+'T00:00:00Z'))&&new Date(value.date+'T00:00:00Z').toISOString().slice(0,10)===value.date)return {date:value.date};
  if(typeof value?.dateTime==='string'&&value.dateTime.length<=64&&/^\d{4}-\d\d-\d\dT/.test(value.dateTime)&&/(?:Z|[+-]\d\d:\d\d)$/.test(value.dateTime)&&Number.isFinite(Date.parse(value.dateTime))&&
   (value.timeZone===undefined||typeof value.timeZone==='string'&&value.timeZone.length<=100))return {dateTime:value.dateTime,...(value.timeZone!==undefined?{timeZone:value.timeZone}:{})};
  throw fail();
 }
 async function checkRow(row,owner,checkCurrent,signal){
  checkPolicy(row.source,row.effects,'status');
  if(row.state!=='dispatching'||checkCurrent!==true||active.has(row.id))return {...outcome(row),verificationRequired:row.state==='dispatching'};
  const request=requestSignal(signal);
  try{
   const context=await contextFor(row.source,request.signal,{write:false,probe:true});
   // A redacted reader view can omit a nonempty private field. Missing text
   // must not be mistaken for proof that a proposed empty value was applied.
   if(!['owner','writer'].includes(context.accessRole))return {...outcome(row),verificationRequired:true,currentStateReadable:false};
   const response=await http(url(context.source,row.source.eventId,null),{headers:headers(context),redirect:'error',signal:request.signal});
   if(!response.ok)throw fail();const event=await resource(response);current(context);request.signal.throwIfAborted();
   if(event.id!==row.source.eventId||event.status==='cancelled')throw fail();
   checkPolicy(context.source,{...row.effects,private:event.visibility==='private'||event.visibility==='confidential'},'status');
   current(context);
   if(matchesChanges(event,row.changes)){const observed=await journal.transition(row.id,owner,row.version,'observed');return outcome(observed)}
   return {...outcome(row),verificationRequired:true,currentStateMatches:false};
  }finally{request.close()}
 }
 const methods={
  async readEventForApi(input,owner,signal){
   authenticate(owner);
   if(!exact(input,['source','eventId','etag'])||!validSource(input.source)||input.etag!==undefined&&(typeof input.etag!=='string'||!/^"[\x21\x23-\x7e]{1,254}"$/.test(input.etag)))throw fail();
   const copy=structuredClone(input),request=requestSignal(signal);
   try{
    const context=await contextFor(copy.source,request.signal,{write:false});checkPolicy(context.source,{private:false},'read');request.signal.throwIfAborted();
    const response=await http(url(context.source,copy.eventId,null),{headers:headers(context),redirect:'error',signal:request.signal});
    if(!response.ok)throw fail('Der Google-Termin ist nicht verfügbar.');
    const event=await resource(response);current(context);request.signal.throwIfAborted();
    if(event.id!==copy.eventId||event.status==='cancelled'||copy.etag!==undefined&&event.etag!==copy.etag)throw fail('Der Termin wurde inzwischen geändert oder gelöscht.');
    checkPolicy(context.source,{private:event.visibility==='private'||event.visibility==='confidential'},'read');
    for(const key of ['summary','description','location'])if(event[key]!==undefined&&typeof event[key]!=='string')throw fail();
    current(context);return {source:publicSource(context),event:readable(event,context)};
   }finally{request.close()}
  },
  async listEventsForApi(input,owner,signal){
   authenticate(owner);
   if(!exact(input,['source','timeMin','timeMax'])||!validSource(input.source)||typeof listEvents!=='function')throw fail();
   const copy=structuredClone(input);
   validateGoogleEditChanges({start:{dateTime:copy.timeMin},end:{dateTime:copy.timeMax}});
   copy.timeMin=new Date(copy.timeMin).toISOString();copy.timeMax=new Date(copy.timeMax).toISOString();
   const request=requestSignal(signal);
   try{
    const context=await contextFor(copy.source,request.signal,{write:false});checkPolicy(context.source,{private:false},'read');request.signal.throwIfAborted();
    const events=await listEvents({id:context.source.accountId,calendarId:context.source.calendarId,timeMin:copy.timeMin,timeMax:copy.timeMax},request.signal);
    current(context);checkPolicy(context.source,{private:false},'read');request.signal.throwIfAborted();if(!Array.isArray(events)||events.length>2000)throw fail();
    const result=[];
    for(const event of events){
     if(!policyAllowed(context.source,{private:event.visibility==='private'||event.visibility==='confidential'},'read'))continue;
     const item=readable(event,context);delete item.description;
     result.push(item);
    }
    current(context);return {source:publicSource(context),events:result};
   }finally{request.close()}
  },
  async read(input,owner,signal){
   authenticate(owner);validateSelection(input);const copy=structuredClone(input),request=requestSignal(signal);
   try{
    const {context,event,effects}=await readCurrent(copy,request.signal,'read');
    const start=datePart(event.start),end=datePart(event.end);
    if(Boolean(start.date)!==Boolean(end.date)||(start.date?end.date<=start.date:Date.parse(end.dateTime)<=Date.parse(start.dateTime)))throw fail();
    return {source:publicSource(context),
     event:{id:event.id,etag:event.etag,summary:event.summary||'',description:event.description||'',location:event.location||'',start,end},effects};
   }finally{request.close()}
  },
  async prepare(input,owner,signal){
   authenticate(owner);
   validateSelection(input,true);
   validateGoogleEditChanges(input.changes);
   const copy=structuredClone(input),request=requestSignal(signal);
   try{
    const {context,event,effects}=await readCurrent(copy,request.signal,'prepare');
    if(matchesChanges(event,copy.changes))throw Object.assign(fail('Der aktuelle Termin enthält diese Angaben bereits. Es wird keine erneute Änderung vorbereitet.'),{code:'google-calendar-already-current'});
    if(matchesChanges(event,copy.changes,{allowMissingEmpty:true}))throw Object.assign(fail('In der aktuellen Anbieteransicht ist keine neue Änderung erkennbar. Prüfen Sie den Termin, bevor Sie fortfahren.'),{code:'google-calendar-no-visible-change'});
    const confirmation=randomBytes(32).toString('hex'),createdAt=now();
    const row={id:proof(confirmation),owner,version:1,state:'prepared',createdAt,expiresAt:createdAt+300000,
     source:{...context.source,eventId:copy.eventId,etag:copy.etag},changes:copy.changes,
     effects};
    if(Buffer.byteLength(JSON.stringify(row),'utf8')>64_000)throw fail('Diese Terminänderung ist zu umfangreich. Kürzen Sie die geänderten Texte.');
    // The durable journal validates all field/date/byte constraints before any mutation can be dispatched.
    await journal.insert(row);checkPolicy(row.source,effects,'prepare');current(context);request.signal.throwIfAborted();
    return {confirmation,recoveryId:row.id,expiresAt:row.expiresAt,effects:row.effects,
     before:Object.fromEntries(fields.filter(key=>Object.hasOwn(copy.changes,key)).map(key=>[key,event[key]??''])),after:structuredClone(copy.changes)};
   }finally{request.close()}
  },
  async confirm(input,owner,signal){
   if(!exact(input,['confirmation','acknowledgeChange','notifyParticipants'])||input.acknowledgeChange!==true||
    Object.hasOwn(input,'notifyParticipants')&&typeof input.notifyParticipants!=='boolean')throw fail('Bestätigen Sie die angezeigte Änderung ausdrücklich.');
   const row=await owned(input.confirmation,owner);
   if(row.state!=='prepared'||row.expiresAt<=now())throw fail('Diese Änderung wurde bereits gestartet oder ist abgelaufen. Prüfen Sie ihren Status.');
   const notify=row.effects.attendeeCount>0||row.effects.attendeesUnknown;
   if(notify&&input.notifyParticipants!==true)throw fail('Bestätigen Sie ausdrücklich, dass die Teilnehmer über die Änderung informiert werden.');
   const request=requestSignal(signal);let releaseTarget=null;
   try{
    checkPolicy(row.source,row.effects,'confirm');
    const context=await contextFor(row.source,request.signal);
    checkPolicy(row.source,row.effects,'confirm');request.signal.throwIfAborted();current(context);
    if(claimMutationTarget){releaseTarget=await claimMutationTarget({context,eventId:row.source.eventId,effects:structuredClone(row.effects),signal:request.signal});if(typeof releaseTarget!=='function')throw fail('Das gemeinsame Serienziel konnte nicht gesperrt werden.');checkPolicy(row.source,row.effects,'confirm');request.signal.throwIfAborted();current(context)}
    const dispatch=await journal.transition(row.id,owner,row.version,'dispatching');
    // From this point onward no error, cancellation or lost reply permits an automatic retry.
    if(request.signal.aborted||!sourceCurrent(context)||!policyAllowed(row.source,row.effects,'confirm')){
     const stopped=await journal.transition(row.id,owner,dispatch.version,'rejected');return {...outcome(stopped),notDispatched:true};
    }
    active.add(row.id);
    let providerAccepted=false;
    try{
     const response=await http(url(row.source,row.source.eventId,notify),{
      method:'PATCH',headers:{...headers(context),'Content-Type':'application/json','If-Match':row.source.etag},
      body:JSON.stringify(row.changes),redirect:'error',signal:request.signal});
     if(response.status===200){
      providerAccepted=true;
      const event=await resource(response).catch(()=>null);
      const confirmed=await journal.transition(row.id,owner,dispatch.version,'confirmed');
      return {...outcome(confirmed),sourceChanged:!sourceCurrent(context),refreshRequired:!event||event.id!==row.source.eventId};
     }
     await response.body?.cancel?.().catch(()=>{});
     if([400,401,403,404,409,412,429].includes(response.status)){
      const rejected=await journal.transition(row.id,owner,dispatch.version,response.status===412?'conflict':'rejected');
      return outcome(rejected);
     }
     return {...outcome(dispatch),verificationRequired:true};
    }catch{return {...outcome(dispatch),providerAccepted,verificationRequired:true}}
    finally{active.delete(row.id)}
   }finally{try{releaseTarget?.()}finally{request.close()}}
  },
  async status(input,owner,signal){
   if(!exact(input,['confirmation','checkCurrent'])||Object.hasOwn(input,'checkCurrent')&&typeof input.checkCurrent!=='boolean')throw fail();
   const row=await owned(input.confirmation,owner);
   return checkRow(row,owner,input.checkCurrent,signal);
  },
  async pending(owner){
   authenticate(owner);
   const items=administrativeRecovery?await journal.pendingForAdministrativeRecovery():await journal.pending(owner);
   return {items:items.filter(item=>policyAllowed(item.source,item.effects,'status')).map(item=>{
    if(!administrativeRecovery)return item;
    const {owner:recordOwner,...visible}=item;return {...visible,fromOtherPrincipal:recordOwner!==owner};
   })};
  },
  async recover(input,owner,signal){
   authenticate(owner);
   if(!exact(input,['recoveryId','checkCurrent'])||!digest(input.recoveryId)||typeof input.checkCurrent!=='boolean')throw fail();
   const row=administrativeRecovery?await journal.getForAdministrativeRecovery(input.recoveryId):await journal.get(input.recoveryId,owner);
   if(!row)throw fail('Diese Änderung ist nicht mehr verfügbar.');
   // A recovery ID can inspect an old unknown outcome, never confirm or resend it.
   return checkRow(row,row.owner,input.checkCurrent,signal);
  },
  async closeRecovery(input,owner){
   authenticate(owner);
   if(!administrativeRecovery||!exact(input,['recoveryId','acknowledgeUnconfirmed','acknowledgeNoRetry'])||!digest(input.recoveryId)||
    input.acknowledgeUnconfirmed!==true||input.acknowledgeNoRetry!==true)throw fail('Der unbestätigte Vorgang muss ausdrücklich und ohne erneutes Senden abgeschlossen werden.');
   const row=await journal.getForAdministrativeRecovery(input.recoveryId);
   if(!row||row.state!=='dispatching'||active.has(row.id))throw fail('Dieser Vorgang läuft noch oder ist bereits abgeschlossen. Prüfen Sie den Status.');
   checkPolicy(row.source,row.effects,'status');
   return outcome(await journal.transition(row.id,row.owner,row.version,'reviewed'));
  },
  async cancel(input,owner){
   if(!exact(input,['confirmation']))throw fail();const row=await owned(input.confirmation,owner);
   checkPolicy(row.source,row.effects,'cancel');
   if(row.state!=='prepared')throw fail('Eine bereits gestartete Änderung kann hier nicht zurückgenommen werden.');
   return outcome(await journal.transition(row.id,owner,row.version,'cancelled'));
  }
 };
 return Object.freeze({...methods,...createGoogleSingleEditMethods({methods,readCurrent,owned,authenticate,validateSelection,validateChanges:validateGoogleEditChanges}),...createGoogleEditRecoveryMethods({methods,journal,contextFor,checkPolicy,current,authenticate,validateSelection,administrativeRecovery,isActive:id=>active.has(id),now})});
}
