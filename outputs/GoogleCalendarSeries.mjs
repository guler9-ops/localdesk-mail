import {randomBytes,createHash} from 'node:crypto';
import {readJson} from './FreeBusyWire.mjs';
import {googleSeriesMaster,googleSeriesHash,prepareGoogleSeriesText,googleSeriesObserved,validateGoogleSeriesChanges} from './GoogleSeriesPlan.mjs';
const activeDispatches=new Set(),targetLocks=new Map(),digest=value=>typeof value==='string'&&/^[a-f0-9]{64}$/.test(value);
const plain=value=>!!value&&typeof value==='object'&&!Array.isArray(value)&&Object.getPrototypeOf(value)===Object.prototype;
const exact=(value,keys)=>plain(value)&&Object.keys(value).every(key=>keys.includes(key));
const id=value=>typeof value==='string'&&value.length>0&&value.length<=1024&&!['.','..'].includes(value)&&!/[\x00-\x1f\x7f]/.test(value);
const etag=value=>typeof value==='string'&&/^"[\x21\x23-\x7e]{1,254}"$/.test(value);
const sourceView=source=>Object.fromEntries(['accountId','identity','generation','calendarId'].map(key=>[key,source[key]]));
const sourceValid=source=>exact(source,['accountId','identity','generation','calendarId'])&&['accountId','identity','generation'].every(key=>digest(source[key]))&&(source.calendarId==='primary'||digest(source.calendarId));
const fail=text=>Error(text||'Die Änderung der Seriengrundangaben konnte nicht sicher bestätigt werden. Prüfen Sie ihren Status vor einer neuen Änderung.');
export function claimGoogleSeriesTarget(source,masterId){
 if(!source||!['accountId','identity'].every(key=>digest(source[key]))||!(source.calendarId==='primary'||digest(source.calendarId))||!id(masterId))throw fail('Das Serienziel ist nicht sicher bestätigt.');
 const key=JSON.stringify([source.accountId,source.identity,source.calendarId,masterId]);if(targetLocks.has(key))throw fail('Diese Serie wird gerade in einem anderen Dialog geändert.');const token=Symbol();targetLocks.set(key,token);return ()=>{if(targetLocks.get(key)===token)targetLocks.delete(key)};
}
const tokenHash=token=>{if(!digest(token))throw fail('Die Serienbestätigung ist ungültig.');return createHash('sha256').update(token).digest('hex')};
const privateEvent=event=>['private','confidential'].includes(event.visibility);
function requestSignal(signal){const controller=new AbortController(),abort=()=>controller.abort(),timer=setTimeout(abort,20000);if(signal?.aborted)abort();else signal?.addEventListener('abort',abort,{once:true});return {signal:controller.signal,close(){clearTimeout(timer);signal?.removeEventListener('abort',abort)}}}
export function createGoogleCalendarSeries({journal,resolveCalendarSource,http=fetch,authorizeEvent=()=>false,administrativeRecovery=false,listConflicts=null,now=Date.now}={}){
 if(!journal?.insert||!journal?.get||!journal?.transition||!journal?.pending||typeof resolveCalendarSource!=='function'||listConflicts!==null&&typeof listConflicts!=='function'||typeof administrativeRecovery!=='boolean'||administrativeRecovery&&(!journal.getForAdministrativeRecovery||!journal.pendingForAdministrativeRecovery))throw fail('Die Serienanbindung ist nicht vollständig eingerichtet.');
 const reads=new Map(),prepared=new Map(),reviews=new Map();let preparing=0;
 const authenticate=owner=>{if(!digest(owner))throw fail('Der bestätigte Appbesitzer fehlt.')};
 const stableSource=(a,b)=>a&&b&&['accountId','identity','calendarId'].every(key=>a[key]===b[key]);
 const policy=(source,isPrivate,phase)=>{const verdict=authorizeEvent({source:sourceView(source),private:isPrivate,phase,operation:'series-master-text'});if(verdict!==true){verdict?.catch?.(()=>{});throw fail('Für diese Serie fehlt die aktuelle Freigabe.')}};
 const isCurrent=context=>{try{return context.assertCurrent?.()===true}catch{return false}};
 const current=(context,signal)=>{signal.throwIfAborted();if(!isCurrent(context))throw fail('Die Kalenderverbindung wurde geändert. Öffnen Sie die Serie erneut.')};
 const cleanup=()=>{for(const map of [reads,prepared,reviews])for(const [key,row]of map)if(row.expiresAt<=now())map.delete(key)};
 async function resolve(source,isPrivate,phase,signal,probe=false){
  policy(source,isPrivate,phase);signal.throwIfAborted();const context=await resolveCalendarSource(Object.fromEntries(['accountId','identity','generation','calendarId','providerId'].filter(key=>Object.hasOwn(source,key)).map(key=>[key,source[key]])),{write:!probe,reconnectIdentityProbe:probe,signal});current(context,signal);policy(source,isPrivate,phase);
  if(!context.source||!['accountId','identity','calendarId',...(probe?[]:['generation']),...(Object.hasOwn(source,'providerId')?['providerId']:[])].every(key=>source[key]===context.source[key])||!id(context.source.providerId)||typeof context.accessToken!=='string'||!context.accessToken||context.accessToken.length>5000||/[\x00-\x20\x7f]/.test(context.accessToken)||!['owner','writer'].includes(context.accessRole)||!probe&&context.writable!==true)throw fail('Die aktuelle eigene Google-Organisatorkopie mit passendem Recht fehlt.');return context;
 }
 const url=(source,eventId,sendUpdates)=>{if(!id(eventId)||!id(source.providerId))throw fail('Der Zielmaster ist ungültig.');const address=new URL('https://www.googleapis.com/calendar/v3/calendars/'+encodeURIComponent(source.providerId)+'/events/'+encodeURIComponent(eventId));if(sendUpdates!==undefined)address.searchParams.set('sendUpdates',sendUpdates);return address.href};
 const headers=context=>({Authorization:'Bearer '+context.accessToken,'Cache-Control':'no-cache'});
 async function get(context,eventId,signal,phase){
  current(context,signal);const response=await http(url(context.source,eventId),{headers:headers(context),signal,redirect:'error'});current(context,signal);
  if(!response.ok){await response.body?.cancel?.().catch(()=>{});throw fail('Der ausgewählte Serientermin ist nicht mehr vollständig lesbar.')}
  let event;try{event=await readJson(response,500000)}catch{throw fail('Die vollständigen Seriendaten sind zu groß oder nicht lesbar.')}
  current(context,signal);policy(context.source,privateEvent(event),phase);if(event.id!==eventId||!etag(event.etag)||event.status==='cancelled')throw fail('Der ausgewählte Serientermin wurde geändert oder gelöscht.');return event;
 }
 async function inspect(input,owner,signal,phase){
  authenticate(owner);if(!exact(input,['source','eventId','etag'])||!sourceValid(input.source)||!id(input.eventId)||!etag(input.etag))throw fail('Wählen Sie das aktuelle Vorkommen und seine Version.');
  const context=await resolve(input.source,false,phase,signal),selected=await get(context,input.eventId,signal,phase);if(selected.etag!==input.etag)throw fail('Das ausgewählte Vorkommen wurde geändert. Laden Sie es erneut.');
  let event,selection;
  if(Array.isArray(selected.recurrence)&&selected.recurrence.length){event=selected;selection={eventId:selected.id,etag:selected.etag,masterId:selected.id,originalStartTimeHash:googleSeriesHash(null)}}
  else{
   if(selected.recurrence!==undefined||!id(selected.recurringEventId)||!plain(selected.originalStartTime)||!['date','dateTime'].some(field=>typeof selected.originalStartTime[field]==='string'))throw fail('Dieses Vorkommen hat keinen tatsächlich bestätigten Serienmaster.');
   selection={eventId:selected.id,etag:selected.etag,masterId:selected.recurringEventId,originalStartTimeHash:googleSeriesHash(selected.originalStartTime)};event=await get(context,selection.masterId,signal,phase);
  }
  const master=googleSeriesMaster(event,context);policy(context.source,master.private,phase);current(context,signal);return {context,event,master,selection};
 }
 async function targetAvailable(inspected,owner,signal,phase='prepare'){
  const {context,master}=inspected,rows=journal.pendingForAdministrativeRecovery?await journal.pendingForAdministrativeRecovery():await journal.pending(owner);current(context,signal);policy(context.source,master.private,phase);
  if(rows.some(row=>stableSource(row.source,context.source)&&row.eventId===master.masterId))throw fail('Für diese Serie ist eine frühere Änderung noch ungeklärt. Prüfen Sie zuerst ihren Status.');
  if(typeof listConflicts!=='function')return;
  const updates=await listConflicts();current(context,signal);policy(context.source,master.private,phase);if(!Array.isArray(updates)||updates.length>100)throw fail('Frühere Änderungen konnten nicht sicher geprüft werden.');
  for(const row of updates){
   if(!stableSource(row.source,context.source))continue;
   if(row.eventId===master.masterId)throw fail('Für diesen Master ist eine frühere Änderung ungeklärt.');
   if(row.effects?.series!==true)continue;
   let selected;try{selected=await get(context,row.eventId,signal,phase)}catch{current(context,signal);throw fail('Ein ungeklärtes Vorkommen dieser Kalenderquelle lässt sich noch keiner anderen Serie sicher zuordnen. Prüfen Sie zuerst seinen Status.')}
   if(!id(selected.recurringEventId))throw fail('Der Elternmaster eines ungeklärten Vorkommens dieser Quelle ist nicht sicher bestätigt.');
   if(selected.recurringEventId===master.masterId)throw fail('Ein einzelnes Vorkommen dieser Serie hat noch eine ungeklärte Änderung. Prüfen Sie zuerst seinen Status.');
  }
 }
 const outcome=row=>({state:row.state,recoveryId:row.id,operation:'series-master-text',masterId:row.source.eventId,providerAccepted:row.state==='confirmed'?true:['prepared','cancelled','rejected','conflict'].includes(row.state)?false:null,currentStateObserved:row.state==='observed',...(row.state==='reviewed'?{manuallyReviewed:true}:{})});
 async function owned(confirmation,owner){authenticate(owner);const row=await journal.get(tokenHash(confirmation),owner);if(!row)throw fail('Dieser Serienvorgang ist nicht mehr verfügbar.');return row}
 async function check(row,probe,signal){
  policy(row.source,row.private,'status');if(row.state!=='dispatching'||!probe||activeDispatches.has(row.id))return {...outcome(row),verificationRequired:row.state==='dispatching'};
  const request=requestSignal(signal);try{
   const context=await resolve(row.source,row.private,'status',request.signal,true);let event;
   try{event=await get(context,row.source.eventId,request.signal,'status')}catch{request.signal.throwIfAborted();policy(row.source,row.private,'status');return {...outcome(row),verificationRequired:true,currentStateReadable:false}}
   current(context,request.signal);policy(context.source,privateEvent(event),'status');
   if(googleSeriesObserved(event,{...context,writable:true},row))return outcome(await journal.transition(row.id,row.owner,row.version,'observed'));
   return {...outcome(row),verificationRequired:true,currentStateMatches:false};
  }finally{request.close()}
 }
 return Object.freeze({
  async read(input,owner,signal){
   cleanup();const request=requestSignal(signal);try{
    const result=await inspect(input,owner,request.signal,'read'),source=sourceView(result.context.source),binding=JSON.stringify([owner,source,result.selection,result.master.snapshot]);let readId=[...reads].find(([,row])=>row.binding===binding)?.[0];
    if(!readId){
     // A newly loaded version replaces the old read capability for this exact
     // owner/selected resource; completed edits must not exhaust open forms.
     for(const [key,row] of reads)if(row.owner===owner&&row.selection.eventId===result.selection.eventId&&['accountId','identity','calendarId'].every(name=>row.source[name]===source[name]))reads.delete(key);
     if(reads.size>=50)throw fail('Es sind bereits viele Serienformulare offen. Warten Sie wenige Minuten.');readId=randomBytes(32).toString('hex');reads.set(readId,{owner,source,selection:result.selection,master:result.master,binding,expiresAt:now()+300000});
    }
    return {readId,source,selection:result.selection,expiresAt:reads.get(readId).expiresAt,event:{id:result.event.id,etag:result.event.etag,...Object.fromEntries(['summary','location','description'].map(field=>[field,result.event[field]??''])),start:result.event.start,end:result.event.end,recurrence:result.event.recurrence},effects:{master:true,exceptionsComplete:false,attendeeCount:result.master.attendeeCount,private:result.master.private}};
   }finally{request.close()}
  },
  async prepare(input,owner,signal){
   authenticate(owner);cleanup();if(!exact(input,['readId','changes','sendUpdates'])||!digest(input.readId)||!['none','all'].includes(input.sendUpdates))throw fail('Wählen Sie Serienänderung und Benachrichtigungen ausdrücklich.');validateGoogleSeriesChanges(input.changes);
   const read=reads.get(input.readId);if(!read||read.owner!==owner)throw fail('Dieses Serienformular gehört zu einer anderen oder abgelaufenen Sitzung.');if(prepared.size+preparing>=50)throw fail('Es sind bereits50 offene Serienvorschläge vorhanden.');preparing++;
   const request=requestSignal(signal);try{
    const result=await inspect({source:read.source,eventId:read.selection.eventId,etag:read.selection.etag},owner,request.signal,'prepare');if(JSON.stringify(result.selection)!==JSON.stringify(read.selection)||result.master.snapshot!==read.master.snapshot)throw fail('Die Serie wurde seit dem Öffnen verändert. Öffnen Sie sie erneut.');
    await targetAvailable(result,owner,request.signal);const plan=prepareGoogleSeriesText(result.event,result.context,input.changes),confirmation=randomBytes(32).toString('hex'),createdAt=now(),title=Array.from(result.event.summary||'(Ohne Titel)'),row={id:tokenHash(confirmation),owner,operation:'series-master-text',version:1,state:'prepared',createdAt,expiresAt:createdAt+300000,source:{...result.context.source,eventId:result.master.masterId,etag:result.master.etag},selection:result.selection,master:plan.master,changes:plan.changes,targetLabel:{summary:title.slice(0,500).join(''),truncated:title.length>500},private:plan.master.private,sendUpdates:input.sendUpdates};
    if(Buffer.byteLength(JSON.stringify(row))>64000)throw fail('Der Serienvorschlag ist zu umfangreich. Kürzen Sie die bewusst geänderten Texte.');
    await journal.insert(row);policy(row.source,row.private,'prepare');current(result.context,request.signal);prepared.set(row.id,{owner,expiresAt:row.expiresAt});
    return {confirmation,recoveryId:row.id,operation:row.operation,source:sourceView(row.source),masterId:row.source.eventId,expiresAt:row.expiresAt,before:plan.before,after:plan.changes,sendUpdates:row.sendUpdates,effects:{master:true,exceptionsComplete:false,attendeeCount:row.master.attendeeCount,private:row.private}};
   }finally{preparing--;request.close()}
  },
  async confirm(input,owner,signal){
   cleanup();if(!exact(input,['confirmation','acknowledgeSeries'])||input.acknowledgeSeries!==true)throw fail('Bestätigen Sie ausdrücklich die gezeigten Seriengrundangaben.');const row=await owned(input.confirmation,owner),ticket=prepared.get(row.id);
   if(!ticket||ticket.owner!==owner||row.state!=='prepared'||row.expiresAt<=now())throw fail('Diese Serienbestätigung ist abgelaufen, gestartet oder stammt aus einer früheren App-Sitzung. Prüfen Sie ihren Status.');
   const releaseTarget=claimGoogleSeriesTarget(row.source,row.source.eventId);
   const request=requestSignal(signal);try{
    policy(row.source,row.private,'confirm');const inspected=await inspect({source:sourceView(row.source),eventId:row.selection.eventId,etag:row.selection.etag},owner,request.signal,'confirm');
    if(inspected.context.source.providerId!==row.source.providerId||JSON.stringify(inspected.selection)!==JSON.stringify(row.selection)||inspected.master.snapshot!==row.master.snapshot||inspected.master.etag!==row.source.etag)throw fail('Die Serie oder ihr ausgewähltes Vorkommen wurde verändert. Öffnen Sie sie erneut.');
    await targetAvailable(inspected,owner,request.signal,'confirm');current(inspected.context,request.signal);policy(row.source,row.private,'confirm');const dispatch=await journal.transition(row.id,owner,row.version,'dispatching');prepared.delete(row.id);
    if(request.signal.aborted||!isCurrent(inspected.context)){const rejected=await journal.transition(row.id,owner,dispatch.version,'rejected');return {...outcome(rejected),notDispatched:true}}
    try{policy(row.source,row.private,'confirm')}catch{const rejected=await journal.transition(row.id,owner,dispatch.version,'rejected');return {...outcome(rejected),notDispatched:true}}
    activeDispatches.add(row.id);let accepted=null,receipt=dispatch;
    try{
     const response=await http(url(row.source,row.source.eventId,row.sendUpdates),{method:'PATCH',headers:{...headers(inspected.context),'Content-Type':'application/json','If-Match':row.source.etag},body:JSON.stringify(row.changes),redirect:'error',signal:request.signal});
     if(response.status===200){
      accepted=true;try{receipt=await journal.transition(row.id,owner,dispatch.version,'confirmed')}catch{}
      let event;try{event=await readJson(response,500000)}catch{}
      return {...outcome(receipt),providerAccepted:true,currentStateObserved:false,receiptPersisted:receipt.state==='confirmed',sourceChanged:!isCurrent(inspected.context),refreshRequired:!event||!googleSeriesObserved(event,inspected.context,row),verificationRequired:receipt.state!=='confirmed'};
     }
     await response.body?.cancel?.().catch(()=>{});
     if([400,401,403,404,409,412,429].includes(response.status)){receipt=await journal.transition(row.id,owner,dispatch.version,response.status===412?'conflict':'rejected');return outcome(receipt)}
     return {...outcome(dispatch),verificationRequired:true};
    }catch{return {...outcome(receipt),providerAccepted:accepted,verificationRequired:true,refreshRequired:accepted===true}}
    finally{activeDispatches.delete(row.id)}
   }finally{request.close();releaseTarget()}
  },
  async claimOccurrenceTarget(context,eventId,signal){
   current(context,signal);const event=await get(context,eventId,signal,'confirm');if(!id(event.recurringEventId))throw fail('Der Elternmaster dieses Vorkommens ist nicht bestätigt.');const release=claimGoogleSeriesTarget(context.source,event.recurringEventId);
   try{const rows=await journal.pendingForAdministrativeRecovery(),other=listConflicts?await listConflicts():[];current(context,signal);policy(context.source,privateEvent(event),'confirm');if(!Array.isArray(other)||other.length>100)throw fail('Frühere Serienänderungen konnten nicht vollständig geprüft werden.');if([...rows,...other].some(row=>stableSource(row.source,context.source)&&row.eventId===event.recurringEventId))throw fail('Für diese Serie ist eine Masteränderung noch ungeklärt. Prüfen Sie zuerst ihren Status.');return release}catch(error){release();throw error}
  },
  async status(input,owner,signal){if(!exact(input,['confirmation','checkCurrent'])||input.checkCurrent!==undefined&&typeof input.checkCurrent!=='boolean')throw fail();return check(await owned(input.confirmation,owner),input.checkCurrent===true,signal)},
  async recover(input,owner,signal){authenticate(owner);if(!exact(input,['recoveryId','checkCurrent'])||!digest(input.recoveryId)||typeof input.checkCurrent!=='boolean')throw fail();const row=administrativeRecovery?await journal.getForAdministrativeRecovery(input.recoveryId):await journal.get(input.recoveryId,owner);if(!row)throw fail('Dieser Serienvorgang fehlt.');return check(row,input.checkCurrent,signal)},
  async pending(owner){authenticate(owner);const rows=administrativeRecovery?await journal.pendingForAdministrativeRecovery():await journal.pending(owner);return {items:rows.filter(row=>{try{policy(row.source,row.private,'status');return true}catch{return false}}).map(row=>({recoveryId:row.recoveryId,masterId:row.eventId,createdAt:row.createdAt,source:sourceView(row.source),...(administrativeRecovery?{fromOtherPrincipal:row.owner!==owner}:{})}))}},
  async cancel(input,owner){if(!exact(input,['confirmation']))throw fail();const row=await owned(input.confirmation,owner);policy(row.source,row.private,'cancel');if(row.state!=='prepared')throw fail('Eine gestartete Serienänderung kann nicht als abgebrochen erklärt werden.');prepared.delete(row.id);return outcome(await journal.transition(row.id,owner,row.version,'cancelled'))},
  async recoveryPreview(input,owner){authenticate(owner);cleanup();if(!administrativeRecovery||!exact(input,['recoveryId'])||!digest(input.recoveryId))throw fail();const row=await journal.getForAdministrativeRecovery(input.recoveryId);if(!row||row.state!=='dispatching'||activeDispatches.has(row.id))throw fail('Der Serienvorgang ist nicht zum manuellen Abschluss verfügbar.');policy(row.source,row.private,'status');for(const [key,review] of reviews)if(review.owner===owner&&review.id===row.id)reviews.delete(key);if(reviews.size>=50)throw fail('Es sind bereits viele Statusprüfungen offen.');const reviewId=randomBytes(32).toString('hex'),expiresAt=now()+300000;reviews.set(reviewId,{owner,id:row.id,version:row.version,expiresAt});return {reviewId,expiresAt,recoveryId:row.id,source:sourceView(row.source),providerCalendar:row.source.providerId,masterId:row.source.eventId,originalTitle:row.targetLabel.summary,originalTitleTruncated:row.targetLabel.truncated,changedFields:Object.keys(row.changes),...(Object.hasOwn(row.changes,'summary')?{plannedTitle:row.changes.summary}:{}),providerAccepted:null}},
  async closeRecovery(input,owner){authenticate(owner);cleanup();if(!administrativeRecovery||!exact(input,['reviewId','acknowledgeUnconfirmed','acknowledgeNoRetry'])||!digest(input.reviewId)||input.acknowledgeUnconfirmed!==true||input.acknowledgeNoRetry!==true)throw fail('Prüfen und bestätigen Sie das konkret gezeigte ursprüngliche Serienziel ohne Wiederholung.');const review=reviews.get(input.reviewId);if(!review||review.owner!==owner||activeDispatches.has(review.id))throw fail('Die Zielprüfung ist abgelaufen. Öffnen Sie den Status erneut.');const row=await journal.getForAdministrativeRecovery(review.id);if(!row||row.state!=='dispatching'||row.version!==review.version)throw fail();policy(row.source,row.private,'status');const result=await journal.transition(row.id,row.owner,row.version,'reviewed');reviews.delete(input.reviewId);return outcome(result)}
 });
}
