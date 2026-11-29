import {createHash,randomBytes} from 'node:crypto';
import {canonicalGoogleAttendeeEmail,googleOperationAttendees,validateGoogleOperationEvent} from './GoogleOperationJournal.mjs';
import {validateGoogleEditChanges} from './GoogleEditJournal.mjs';

const active=new Set(),digest=value=>typeof value==='string'&&/^[a-f0-9]{64}$/.test(value);
const exact=(value,keys)=>!!value&&typeof value==='object'&&!Array.isArray(value)&&Object.keys(value).every(key=>keys.includes(key));
const fail=(text='Der Google-Vorgang konnte nicht sicher bestätigt werden. Prüfen Sie seinen Status.')=>new Error(text);
const proof=value=>{if(!digest(value))throw fail('Ungültige Bestätigung.');return createHash('sha256').update(value).digest('hex')};
const validSource=source=>exact(source,['accountId','identity','generation','calendarId'])&&digest(source.accountId)&&digest(source.identity)&&digest(source.generation)&&(source.calendarId==='primary'||digest(source.calendarId));
const etag=value=>typeof value==='string'&&/^"[\x21\x23-\x7e]{1,254}"$/.test(value);
const id=value=>typeof value==='string'&&value.length>0&&value.length<=1024&&!/[\x00-\x1f\x7f]/.test(value);
const privateEvent=event=>['private','confidential'].includes(event.visibility);
const publicSource=source=>Object.fromEntries(['accountId','identity','generation','calendarId'].map(key=>[key,source[key]]));
async function resource(response){
 const reader=response.body?.getReader?.();if(!reader)throw fail();let total=0,complete=false;const chunks=[];
 try{for(;;){const part=await reader.read();if(part.done){complete=true;break}total+=part.value.byteLength;if(total>500000)throw fail('Die Google-Antwort ist zu groß.');chunks.push(Buffer.from(part.value))}}
 finally{if(!complete)await reader.cancel().catch(()=>{});reader.releaseLock()}
 const bytes=Buffer.concat(chunks);if(bytes.subarray(0,3).equals(Buffer.from([239,187,191])))throw fail();
 try{const value=JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(bytes));if(!exact(value,Object.keys(value)))throw fail();return value}catch{throw fail('Google hat keine gültigen Termindaten geliefert.')}
}
function independent(event){
 if(!id(event.id)||!etag(event.etag)||event.status==='cancelled'||event.eventType!==undefined&&event.eventType!=='default'||event.locked!==undefined&&event.locked!==false||event.recurrence!==undefined||event.recurringEventId!==undefined||event.originalStartTime!==undefined)throw fail('Hier sind ausschließlich unabhängige Standardtermine erlaubt, keine Serien oder Vorkommen.');
 if(event.attendees!==undefined&&!Array.isArray(event.attendees)||event.attendees?.length>10000||event.attendeesOmitted!==undefined&&typeof event.attendeesOmitted!=='boolean')throw fail();
 if(event.visibility!==undefined&&!['default','public','private','confidential'].includes(event.visibility)||event.summary!==undefined&&typeof event.summary!=='string'||!event.start||!event.end)throw fail();
 validateGoogleEditChanges({start:event.start,end:event.end});
 return {private:privateEvent(event),series:false,attendeeCount:event.attendees?.length||0,attendeesUnknown:event.attendeesOmitted===true};
}
function matches(event,payload){
 try{validateGoogleOperationEvent({summary:event.summary??'',description:event.description??'',location:event.location??'',start:event.start,end:event.end,visibility:privateEvent(event)?'private':'default'})}catch{return false}
 if(event.status==='cancelled'||event.recurrence!==undefined||event.recurringEventId!==undefined||event.originalStartTime!==undefined||event.eventType!==undefined&&event.eventType!=='default'||event.locked===true||event.attendeesOmitted===true||privateEvent(event)!==(payload.visibility==='private'))return false;
 const wanted=new Map((payload.attendees||[]).map(item=>[item.email.toLowerCase(),item.optional])),seen=new Set();
 if(event.attendees!==undefined&&!Array.isArray(event.attendees))return false;
 for(const attendee of event.attendees||[]){const email=canonicalGoogleAttendeeEmail(attendee?.email),key=email.toLowerCase();if(!email||seen.has(key)||attendee.optional!==undefined&&typeof attendee.optional!=='boolean')return false;seen.add(key);if(!wanted.has(key)){if(attendee.organizer===true)continue;return false}if(wanted.get(key)!==(attendee.optional===true))return false;wanted.delete(key)}
 if(wanted.size)return false;
 for(const key of ['summary','description','location'])if((event[key]??'')!==(payload[key]??''))return false;
 for(const key of ['start','end']){const a=event[key],b=payload[key];if(!a||!b)return false;if(b.date?a.date!==b.date:!a.dateTime||Date.parse(a.dateTime)!==Date.parse(b.dateTime)||b.timeZone!==undefined&&a.timeZone!==b.timeZone)return false}
 return true;
}
// New operations are deliberately separate from the immutable update-v1 journal.
// Callers must supply a server-owned principal and an explicit synchronous policy.
export function createGoogleCalendarOperations({resolveCalendarSource,journal,http=fetch,authorizeEvent=()=>false,administrativeRecovery=false,claimMutationTarget=null,now=Date.now,createIdentity}={}){
 if(claimMutationTarget!==null&&typeof claimMutationTarget!=='function')throw fail('Die gemeinsame Zielbindung fehlt.');
 if(typeof resolveCalendarSource!=='function'||!journal?.get||typeof authorizeEvent!=='function')throw fail('Die Google-Verbindung fehlt.');
 const authenticate=owner=>{if(!digest(owner))throw fail('Ein bestätigter Besitzer fehlt.')};
 const policy=(source,effects,phase,operation)=>{const value=authorizeEvent({source:publicSource(source),private:effects.private,phase,operation});if(value!==true){value?.catch?.(()=>{});throw fail('Diese Google-Quelle oder ihre privaten Details sind nicht freigegeben.')}};
 const outcome=row=>({state:row.state,operation:row.operation,recoveryId:row.id,eventId:row.source.eventId,providerAccepted:row.state==='confirmed',currentStateObserved:row.state==='observed',...(row.state==='reviewed'?{manuallyReviewed:true}:{}),...(row.association?{historicalAssociation:true,reviewedUnknown:true}:{})});
 const current=(context,signal)=>{signal?.throwIfAborted();if(context.assertCurrent?.()!==true)throw fail('Die Google-Verbindung wurde geändert.')};
 async function contextFor(source,effects,phase,signal,write=true,probe=false,operation){
  policy(source,effects,phase,operation);signal?.throwIfAborted();const context=await resolveCalendarSource(source,{write,signal,reconnectIdentityProbe:probe});
  current(context,signal);policy(source,effects,phase,operation);
  if(!context.source||['accountId','identity','calendarId',...(probe?[]:['generation'])].some(key=>context.source[key]!==source[key])||source.providerId!==undefined&&source.providerId!==context.source.providerId||!id(context.source.providerId)||write&&(!context.writable||!['owner','writer'].includes(context.accessRole)))throw fail('Die Google-Quelle oder Schreibfreigabe wurde geändert.');
  return context;
 }
 const url=(source,eventId,notify)=>{const value=new URL('https://www.googleapis.com/calendar/v3/calendars/'+encodeURIComponent(source.providerId)+'/events'+(eventId?'/'+encodeURIComponent(eventId):''));if(notify!==undefined)value.searchParams.set('sendUpdates',notify?'all':'none');return value.href};
 const headers=context=>({Authorization:'Bearer '+context.accessToken,'Cache-Control':'no-cache'});
 async function get(context,eventId,signal){const response=await http(url(context.source,eventId),{headers:headers(context),redirect:'error',signal});current(context,signal);if(!response.ok){await response.body?.cancel?.().catch(()=>{});return {status:response.status}}const event=await resource(response);current(context,signal);if(event.id!==eventId)throw fail('Google hat ein anderes Ziel zurückgegeben.');return {status:response.status,event}}
 async function owned(input,owner){authenticate(owner);const row=await journal.get(proof(input.confirmation),owner);if(!row)throw fail('Dieser Vorgang ist nicht verfügbar.');return row}
 async function prepare(operation,input,owner,signal){
  authenticate(owner);if(!exact(input,operation==='create'?['source','event']:['source','eventId','etag'])||!validSource(input.source))throw fail('Prüfen Sie die Google-Quelle.');
  const copy=structuredClone(input);let payload={},effects={private:false,series:false,attendeeCount:0,attendeesUnknown:false},preview;
  if(operation==='create'){validateGoogleOperationEvent(copy.event);payload=copy.event;if(Object.hasOwn(payload,'attendees'))payload.attendees=googleOperationAttendees(payload.attendees);effects.private=payload.visibility==='private';effects.attendeeCount=payload.attendees?.length||0}else if(!id(copy.eventId)||!etag(copy.etag))throw fail('Termin-ID und aktueller ETag sind erforderlich.');
  const context=await contextFor(copy.source,effects,'prepare',signal,true,false,operation);
  if(operation==='delete'){
   const read=await get(context,copy.eventId,signal);if(!read.event||read.event.etag!==copy.etag)throw fail('Der Termin wurde geändert oder gelöscht.');effects=independent(read.event);policy(context.source,effects,'prepare',operation);
   preview={id:read.event.id,etag:read.event.etag,summary:read.event.summary||'',start:read.event.start,end:read.event.end};
   if(typeof preview.summary!=='string'||Buffer.byteLength(JSON.stringify(preview))>64000)throw fail('Die Terminvorschau ist zu groß.');
  }
  current(context,signal);policy(context.source,effects,'prepare',operation);
  const identity=operation==='create'&&typeof createIdentity==='function'?createIdentity({owner,source:publicSource(context.source),event:structuredClone(payload)}):null;
  if(identity&&(!exact(identity,['confirmation','eventId','createdAt','expiresAt'])||Object.keys(identity).length!==4||!digest(identity.confirmation)||!digest(identity.eventId)||!Number.isSafeInteger(identity.createdAt)||identity.createdAt>now()||!Number.isSafeInteger(identity.expiresAt)||identity.expiresAt<=now()||identity.expiresAt-identity.createdAt>300000))throw fail('Die serverinterne Anlageidentität ist ungültig oder abgelaufen.');
  if(createIdentity!==undefined&&operation==='create'&&!identity)throw fail('Die serverinterne Anlageidentität fehlt.');
  const confirmation=identity?.confirmation||randomBytes(32).toString('hex'),createdAt=identity?.createdAt??now();
  const row={id:proof(confirmation),owner,version:1,operation,state:'prepared',createdAt,expiresAt:identity?.expiresAt??createdAt+300000,source:{...context.source,eventId:operation==='create'?(identity?.eventId||randomBytes(32).toString('hex')):copy.eventId,...(operation==='delete'?{etag:copy.etag}:{})},payload,effects};
  await journal.insert(row);current(context,signal);policy(row.source,effects,'prepare',operation);
  return {confirmation,recoveryId:row.id,operation,eventId:row.source.eventId,expiresAt:row.expiresAt,source:publicSource(row.source),effects:structuredClone(effects),...(operation==='create'?{after:structuredClone(payload)}:{before:preview})};
 }
 async function check(row,checkCurrent,signal){
  signal?.throwIfAborted();policy(row.source,row.effects,'status',row.operation);if(row.state!=='dispatching'||!checkCurrent||active.has(row.id))return {...outcome(row),verificationRequired:row.state==='dispatching'};
  const context=await contextFor(row.source,row.effects,'status',signal,false,true,row.operation);
  if(!['owner','writer'].includes(context.accessRole))return {...outcome(row),verificationRequired:true,currentStateReadable:false};
  const read=await get(context,row.source.eventId,signal);policy(row.source,row.effects,'status',row.operation);
  if(read.event)policy(row.source,{private:privateEvent(read.event)},'status',row.operation);
  const observed=row.operation==='create'?read.event&&matches(read.event,row.payload):[404,410].includes(read.status)||read.event?.status==='cancelled';
  if(observed)return outcome(await journal.transition(row.id,row.owner,row.version,'observed'));
  if(!read.event&&![404,410].includes(read.status))throw fail('Der Google-Zustand konnte nicht gelesen werden.');return {...outcome(row),verificationRequired:true,currentStateMatches:false};
 }
 const validCreateAssociation=input=>exact(input,['recoveryId','source','eventId','association','checkCurrent','acknowledgeUnconfirmed','acknowledgeNoRetry'])&&digest(input.recoveryId)&&validSource(input.source)&&digest(input.eventId)&&exact(input.association,['version','kind','scopeKey','originActivationId','bodyDigest','formDigest'])&&Object.keys(input.association).length===6&&input.association.version===1&&input.association.kind==='historical-create-unknown'&&digest(input.association.scopeKey)&&typeof input.association.originActivationId==='string'&&input.association.originActivationId.length>0&&input.association.originActivationId.length<=200&&digest(input.association.bodyDigest)&&digest(input.association.formDigest);
 async function createAssociationContext(input,owner,signal){authenticate(owner);if(!validCreateAssociation(input))throw fail();return contextFor(input.source,{private:true,series:false,attendeeCount:0,attendeesUnknown:true},'status',signal,false,true,'create')}
 const assertAssociationCurrent=(context,input,signal)=>{current(context,signal);policy(input.source,{private:true,series:false,attendeeCount:0,attendeesUnknown:true},'status','create')};
 const associationMatches=(row,input)=>row.operation==='create'&&['accountId','identity','calendarId'].every(k=>row.source[k]===input.source[k])&&row.source.eventId===input.eventId;
 const methods={
  prepareCreate:(input,owner,signal)=>prepare('create',input,owner,signal),prepareDelete:(input,owner,signal)=>prepare('delete',input,owner,signal),
  async confirm(input,owner,signal){
   if(!exact(input,['confirmation','acknowledgeChange','notifyParticipants'])||input.acknowledgeChange!==true||typeof input.notifyParticipants!=='boolean')throw fail('Bestätigen Sie Zieländerung und Teilnehmerbenachrichtigung ausdrücklich.');
   const row=await owned(input,owner);if(row.state!=='prepared'||row.expiresAt<=now())throw fail('Dieser Vorgang wurde bereits gestartet oder ist abgelaufen. Prüfen Sie den Status.');
   if((row.effects.attendeeCount||row.effects.attendeesUnknown)&&input.notifyParticipants!==true)throw fail('Bestätigen Sie die Benachrichtigung der Teilnehmer.');
   const context=await contextFor(row.source,row.effects,'confirm',signal,true,false,row.operation);
   if(row.operation==='delete'){const read=await get(context,row.source.eventId,signal);if(!read.event||read.event.etag!==row.source.etag)throw fail('Der Termin wurde inzwischen geändert oder gelöscht.');const effects=independent(read.event);policy(row.source,effects,'confirm',row.operation);if((effects.attendeeCount||effects.attendeesUnknown)&&!input.notifyParticipants)throw fail('Die Teilnehmerbenachrichtigung ist nicht bestätigt.')}
   current(context,signal);policy(row.source,row.effects,'confirm',row.operation);if(active.has(row.id))throw fail('Dieser Vorgang läuft bereits. Prüfen Sie seinen Status.');let release=null;if(row.operation==='delete'&&claimMutationTarget){release=await claimMutationTarget({context,eventId:row.source.eventId,effects:row.effects,signal});if(typeof release!=='function')throw fail('Die gemeinsame Zielbindung fehlt.');try{current(context,signal);policy(row.source,row.effects,'confirm',row.operation);if(active.has(row.id))throw fail('Dieser Vorgang läuft bereits.')}catch(error){release();throw error}}active.add(row.id);
   try{
    const dispatch=await journal.transition(row.id,owner,row.version,'dispatching');
    try{current(context,signal);policy(row.source,row.effects,'confirm',row.operation)}catch{return {...outcome(await journal.transition(row.id,owner,dispatch.version,'rejected')),notDispatched:true}}
    let providerAccepted=false;
    try{
     const response=await http(url(row.source,row.operation==='delete'?row.source.eventId:null,input.notifyParticipants),{method:row.operation==='create'?'POST':'DELETE',headers:{...headers(context),...(row.operation==='delete'?{'If-Match':row.source.etag}:{'Content-Type':'application/json'})},...(row.operation==='create'?{body:JSON.stringify({id:row.source.eventId,...row.payload})}:{}),redirect:'error',signal});
     if(row.operation==='create'&&[200,201].includes(response.status)){
      providerAccepted=true;let refreshRequired=true;
      try{const event=await resource(response);refreshRequired=event.id!==row.source.eventId||!matches(event,row.payload)}catch{}
      let sourceChanged=false;try{current(context,signal);policy(row.source,row.effects,'confirm',row.operation)}catch{sourceChanged=true}
      return {...outcome(await journal.transition(row.id,owner,dispatch.version,'confirmed')),refreshRequired,sourceChanged};
     }
     if(row.operation==='delete'&&response.status===204){providerAccepted=true;await response.body?.cancel?.().catch(()=>{});let sourceChanged=false;try{current(context,signal);policy(row.source,row.effects,'confirm',row.operation)}catch{sourceChanged=true}return {...outcome(await journal.transition(row.id,owner,dispatch.version,'confirmed')),sourceChanged}}
     await response.body?.cancel?.().catch(()=>{});
     if(row.operation==='delete'&&[404,410].includes(response.status))return outcome(await journal.transition(row.id,owner,dispatch.version,'observed'));
     if([400,401,403,404,409,412,429].includes(response.status))return outcome(await journal.transition(row.id,owner,dispatch.version,[409,412].includes(response.status)?'conflict':'rejected'));
     return {...outcome(dispatch),verificationRequired:true};
    }catch{return {...outcome(dispatch),providerAccepted,verificationRequired:true,...(providerAccepted?{refreshRequired:true}:{})}}
   }finally{active.delete(row.id);release?.()}
  },
  async status(input,owner,signal){if(!exact(input,['confirmation','checkCurrent'])||input.checkCurrent!==undefined&&typeof input.checkCurrent!=='boolean')throw fail();return check(await owned(input,owner),input.checkCurrent===true,signal)},
  async recover(input,owner,signal){if(Object.hasOwn(input||{},'association')){
   if(!exact(input,['recoveryId','source','eventId','association','checkCurrent'])||Object.keys(input).length!==5||input.checkCurrent!==true)throw fail();const context=await createAssociationContext(input,owner,signal),row=administrativeRecovery?await journal.getForAdministrativeRecovery(input.recoveryId):await journal.get(input.recoveryId,owner);assertAssociationCurrent(context,input,signal);
   if(!row)return {state:'missing',operation:'create',recoveryId:input.recoveryId,eventId:input.eventId,providerAccepted:false,verificationRequired:true,historicalAssociation:false,reviewedUnknown:true};
   if(!associationMatches(row,input))throw fail();const result=await check(row,true,signal);assertAssociationCurrent(context,input,signal);return {...result,expiredPrepared:row.state==='prepared'&&row.expiresAt<=now(),historicalAssociation:!!row.association,reviewedUnknown:!!row.association};
  }authenticate(owner);if(!exact(input,['recoveryId','checkCurrent'])||!digest(input.recoveryId)||typeof input.checkCurrent!=='boolean')throw fail();const row=administrativeRecovery?await journal.getForAdministrativeRecovery(input.recoveryId):await journal.get(input.recoveryId,owner);if(!row)throw fail('Dieser Vorgang ist nicht verfügbar.');return check(row,input.checkCurrent,signal)},
  async pending(owner){authenticate(owner);const result=administrativeRecovery?await journal.pendingForAdministrativeRecovery():await journal.pending(owner);return {items:result.filter(row=>{try{policy(row.source,row.effects,'status',row.operation);return true}catch{return false}}).map(row=>({recoveryId:row.recoveryId,operation:row.operation,eventId:row.eventId,createdAt:row.createdAt,source:publicSource(row.source),effects:{private:row.effects.private,series:row.effects.series,attendeeCount:row.effects.attendeeCount,attendeesUnknown:row.effects.attendeesUnknown},...(administrativeRecovery?{fromOtherPrincipal:row.owner!==owner}:{})}))}},
  async closeRecovery(input,owner,signal){if(Object.hasOwn(input||{},'association')){
   if(!administrativeRecovery||!exact(input,['recoveryId','source','eventId','association','acknowledgeUnconfirmed','acknowledgeNoRetry'])||Object.keys(input).length!==6||input.acknowledgeUnconfirmed!==true||input.acknowledgeNoRetry!==true)throw fail();const context=await createAssociationContext(input,owner,signal);if(active.has(input.recoveryId))throw fail();assertAssociationCurrent(context,input,signal);const row=await journal.reviewCreateAssociation({id:input.recoveryId,owner,source:{...context.source,generation:input.source.generation,eventId:input.eventId},association:input.association});assertAssociationCurrent(context,input,signal);return outcome(row);
  }authenticate(owner);if(!administrativeRecovery||!exact(input,['recoveryId','acknowledgeUnconfirmed','acknowledgeNoRetry'])||!digest(input.recoveryId)||input.acknowledgeUnconfirmed!==true||input.acknowledgeNoRetry!==true)throw fail();const row=await journal.getForAdministrativeRecovery(input.recoveryId);if(!row||row.state!=='dispatching'||active.has(row.id))throw fail();policy(row.source,row.effects,'status',row.operation);return outcome(await journal.transition(row.id,row.owner,row.version,'reviewed'))},
  async cancel(input,owner){if(!exact(input,['confirmation']))throw fail();const row=await owned(input,owner);policy(row.source,row.effects,'cancel',row.operation);return outcome(await journal.transition(row.id,owner,row.version,'cancelled'))}
 };
 const network=new Set(['prepareCreate','prepareDelete','confirm','status','recover','closeRecovery']);
 return Object.freeze(Object.fromEntries(Object.entries(methods).map(([name,method])=>[name,!network.has(name)?method:async(...args)=>{
  const external=args[2],controller=new AbortController(),abort=()=>controller.abort();if(external?.aborted)abort();else external?.addEventListener('abort',abort,{once:true});
  const timer=setTimeout(abort,15000);timer.unref?.();args[2]=controller.signal;
  try{const result=await method(...args);if(result?.providerAccepted!==true)controller.signal.throwIfAborted();return result}finally{clearTimeout(timer);external?.removeEventListener('abort',abort)}
 }])));
}
