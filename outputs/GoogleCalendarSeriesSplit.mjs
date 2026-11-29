import {randomBytes,createHash} from 'node:crypto';
import {readJson} from './FreeBusyWire.mjs';
import {googleSeriesHash,googleSeriesMaster} from './GoogleSeriesPlan.mjs';
import {prepareGoogleSeriesSplit,googleSeriesSplitRule} from './GoogleSeriesSplitPlan.mjs';
import {googleSplitPatternProfile,googleSplitPatternDates,prepareGoogleSplitPattern,googleSplitPatternCreationHash} from './GoogleSeriesSplitPatterns.mjs';
import {inspectGoogleSeriesSplit} from './GoogleSeriesSplitReader.mjs';
import {googleSeriesSplitState} from './GoogleSeriesSplitJournal.mjs';
import {claimGoogleSeriesTarget} from './GoogleCalendarSeries.mjs';
const active=new Set(),executing=new Set();
const plain=value=>!!value&&typeof value==='object'&&!Array.isArray(value)&&Object.getPrototypeOf(value)===Object.prototype;
const exact=(value,keys)=>plain(value)&&Object.keys(value).every(key=>keys.includes(key));
const digest=value=>typeof value==='string'&&/^[a-f0-9]{64}$/.test(value);
const id=value=>typeof value==='string'&&value.length>0&&value.length<=1024&&!/[\x00-\x1f\x7f]/.test(value);
const etag=value=>typeof value==='string'&&/^"[\x21\x23-\x7e]{1,254}"$/.test(value);
const view=source=>Object.fromEntries(['accountId','identity','generation','calendarId'].map(key=>[key,source[key]]));
const validSource=source=>exact(source,['accountId','identity','generation','calendarId'])&&['accountId','identity','generation'].every(key=>digest(source[key]))&&(source.calendarId==='primary'||digest(source.calendarId));
const sameSource=(a,b)=>['accountId','identity','calendarId'].every(key=>a?.[key]===b?.[key]);
const privateEvent=event=>['private','confidential'].includes(event?.visibility);
// DATE has no event zone in the resolved source contract: require the impact
// acknowledgement conservatively from its earliest possible civil-day start.
const pastBoundary=(row,at)=>Date.parse(row.selected.start.dateTime||row.selected.start.date+'T00:00:00Z')-(row.selected.start.date?14*3600000:0)<at;
const fail=text=>Error(text||'Die Aufteilung dieser Serie ist nicht sicher verfügbar. Prüfen Sie den gespeicherten Vorgang, bevor Sie eine weitere Änderung beginnen.');
const hashToken=value=>{if(!digest(value))throw fail();return createHash('sha256').update(value).digest('hex')};
const creationHash=googleSplitPatternCreationHash;
const patternOptions=master=>{try{googleSeriesSplitRule(master?.recurrence?.[0]);return null}catch{return {profileFor:googleSplitPatternProfile,datesFor:googleSplitPatternDates}}};
function claimFamily(row){const releases=[];try{for(const eventId of [row.master.id,row.plan.newEvent.id,'create:'+creationHash(row.plan.newEvent)].sort())releases.push(claimGoogleSeriesTarget(row.source,eventId));return ()=>{for(const release of releases.reverse())release()}}catch(error){for(const release of releases.reverse())release();throw error}}
const outcome=row=>({recoveryId:row.id,operation:'series-split',state:googleSeriesSplitState(row),masterId:row.source.eventId,newMasterId:row.plan.newEvent.id,steps:Object.fromEntries(['trim','create'].map(key=>[key,{state:row.steps[key].state,providerAccepted:row.steps[key].providerAccepted,currentStateObserved:row.steps[key].verified}]))});
function requestSignal(signal){const controller=new AbortController(),abort=()=>controller.abort(),timer=setTimeout(abort,60000);if(signal?.aborted)abort();else signal?.addEventListener('abort',abort,{once:true});return {signal:controller.signal,close(){clearTimeout(timer);signal?.removeEventListener('abort',abort)}}}
export function createGoogleCalendarSeriesSplit({journal,resolveCalendarSource,http=fetch,authorizeEvent=()=>false,listConflicts=null,listCreationConflicts=null,administrativeRecovery=false,now=Date.now}={}){
 if(!journal?.insert||!journal?.advance||!journal?.get||typeof resolveCalendarSource!=='function'||listConflicts!==null&&typeof listConflicts!=='function'||listCreationConflicts!==null&&typeof listCreationConflicts!=='function'||typeof administrativeRecovery!=='boolean')throw fail();
 const reads=new Map(),tickets=new Map(),resumes=new Map(),reviews=new Map();let preparing=0;
 const ownerCheck=owner=>{if(!digest(owner))throw fail('Der bestätigte Appbesitzer fehlt.')};
 const current=(context,signal)=>{signal?.throwIfAborted();if(context.assertCurrent?.()!==true)throw fail('Die Kalenderverbindung wurde geändert. Öffnen Sie den Termin erneut.')};
 const policy=(source,isPrivate,phase)=>{const result=authorizeEvent({source:view(source),private:isPrivate,phase,operation:'series-split'});if(result!==true){result?.catch?.(()=>{});throw fail('Die aktuelle Freigabe für diese Serienaufteilung fehlt.')}};
 const clean=()=>{for(const map of [reads,tickets,resumes,reviews])for(const [key,value]of map)if(value.expiresAt<=now())map.delete(key)};
 const url=(source,eventId,notify)=>{if(!id(source.providerId)||eventId!==undefined&&!id(eventId))throw fail();const result=new URL('https://www.googleapis.com/calendar/v3/calendars/'+encodeURIComponent(source.providerId)+'/events'+(eventId===undefined?'':'/'+encodeURIComponent(eventId)));if(notify!==undefined)result.searchParams.set('sendUpdates',notify);return result.href};
 const headers=context=>({Authorization:'Bearer '+context.accessToken,'Cache-Control':'no-cache'});
 async function resolve(source,isPrivate,phase,signal,probe=false){
  policy(source,isPrivate,phase);signal.throwIfAborted();const context=await resolveCalendarSource(view(source),{write:!probe,reconnectIdentityProbe:probe,signal});current(context,signal);policy(source,isPrivate,phase);
  if(!context.source||!['accountId','identity','calendarId',...(probe?[]:['generation'])].every(key=>context.source[key]===source[key])||!id(context.source.providerId)||source.providerId!==undefined&&context.source.providerId!==source.providerId||typeof context.accessToken!=='string'||!context.accessToken||context.accessToken.length>5000||/[\x00-\x20\x7f]/.test(context.accessToken)||!['owner','writer'].includes(context.accessRole)||!probe&&context.writable!==true)throw fail('Die bestätigte eigene Kalenderquelle mit Schreibrecht fehlt.');return context;
 }
 async function get(context,eventId,signal,phase){
  current(context,signal);const response=await http(url(context.source,eventId),{method:'GET',headers:headers(context),signal,redirect:'error'});current(context,signal);
  if(response.status!==200||response.redirected){await response.body?.cancel?.().catch(()=>{});throw fail('Der konkrete Serientermin ist nicht vollständig lesbar.')}
  const event=await readJson(response,500000);current(context,signal);policy(context.source,privateEvent(event),phase);if(!plain(event)||event.id!==eventId||!etag(event.etag)||event.status!=='confirmed')throw fail('Der Serientermin wurde geändert oder gelöscht.');return event;
 }
 async function inspect(input,signal,phase){
  if(!exact(input,['source','eventId','etag'])||!validSource(input.source)||!id(input.eventId)||!etag(input.etag))throw fail('Wählen Sie ein bestätigtes Vorkommen mit aktueller Version.');
  const context=await resolve(input.source,false,phase,signal),selected=await get(context,input.eventId,signal,phase);if(selected.etag!==input.etag||!id(selected.recurringEventId)||!plain(selected.originalStartTime))throw fail('Wählen Sie ein unverändertes Vorkommen nach dem ersten Termin.');
  const master=await get(context,selected.recurringEventId,signal,phase),pattern=patternOptions(master),proof=await inspectGoogleSeriesSplit({master,selected,context,request:(address,options)=>http(address,{...options,headers:headers(context)}),authorize:()=>{policy(context.source,privateEvent(master),phase);return true},signal,...(pattern||{})});
  current(context,signal);return {context,master,selected,proof,pattern};
 }
 async function available(value,signal,phase,ignoreId){
  const rows=[...await journal.conflicts(),...(listConflicts?await listConflicts():[])];current(value.context,signal);policy(value.context.source,privateEvent(value.master),phase);
  if(rows.length>250)throw fail('Frühere Vorgänge konnten nicht vollständig geprüft werden.');
  for(const row of rows){if(row.recoveryId===ignoreId||!sameSource(row.source,value.context.source))continue;const eventId=row.eventId||row.source?.eventId;if(eventId===value.master.id)throw fail('Für diese Serie ist bereits eine Änderung ungeklärt.');if(row.effects?.series!==true)continue;let child;try{child=await get(value.context,eventId,signal,phase)}catch{current(value.context,signal);throw fail('Ein früheres ungeklärtes Vorkommen dieser Quelle hat keinen sicher bestätigten Elternmaster.')}if(!id(child.recurringEventId)||child.recurringEventId===value.master.id)throw fail('Für diese Serie ist eine frühere Vorkommensänderung ungeklärt.')}
 }
 const freshMatch=(value,row)=>googleSeriesHash(value.master)===googleSeriesHash(row.master)&&googleSeriesHash(value.selected)===googleSeriesHash(row.selected)&&value.context.source.providerId===row.source.providerId;
 async function owned(token,owner){ownerCheck(owner);const row=await journal.get(hashToken(token),owner);if(!row)throw fail('Dieser gespeicherte Serienvorgang fehlt.');return row}
 async function availableCreation(row,context,signal,phase){if(!listCreationConflicts)return;const rows=await listCreationConflicts(row.source,creationHash(row.plan.newEvent));current(context,signal);policy(row.source,row.private,phase);if(!Array.isArray(rows)||rows.length>200)throw fail();if(rows.some(other=>sameSource(other.source,row.source)))throw fail('Eine inhaltlich gleiche frühere Serienanlage ist ungeklärt oder noch nicht quittiert. Prüfen Sie zuerst deren ursprüngliche ID. Diese Aufteilung wird nicht als neue ID wiederholt.');}
 const safeOutcome=(row,extra={})=>{const acceptance=extra.knownAcceptance||{};let value;try{policy(row.source,row.private,'status');value={...outcome(row),canManuallyReview:!row.closed&&(googleSeriesSplitState(row)==='partial'||['trim','create'].some(key=>row.steps[key].providerAccepted===null))}}catch{value={operation:'series-split',detailsUnavailable:true,steps:Object.fromEntries(['trim','create'].map(key=>[key,{providerAccepted:row.steps[key].providerAccepted}]))}}for(const key of ['trim','create'])if(acceptance[key]===true)value.steps[key].providerAccepted=true;return {...value,...extra}};
 async function onlyMaster(context,event,signal,phase){
  const tokens=new Set(),rows=[],address=url(context.source);let token,total=0;
  for(let page=0;page<20;page++){
   const target=new URL(address);for(const [key,value]of Object.entries({iCalUID:event.iCalUID,singleEvents:'false',showDeleted:'true',maxResults:'250',fields:'nextPageToken,items(id,etag,status,recurringEventId,originalStartTime)'}))target.searchParams.set(key,value);if(token)target.searchParams.set('pageToken',token);
   current(context,signal);policy(context.source,privateEvent(event),phase);const response=await http(target.href,{method:'GET',headers:headers(context),signal,redirect:'error'});current(context,signal);if(response.status!==200||response.redirected)throw fail('Die Ausnahmen konnten nach dem ersten Schritt nicht vollständig geprüft werden.');const data=await readJson(response,500000);current(context,signal);policy(context.source,privateEvent(event),phase);total+=Buffer.byteLength(JSON.stringify(data));
   if(!plain(data)||data.error!==undefined||data.items!==undefined&&!Array.isArray(data.items)||total>4000000)throw fail();
   for(const item of data.items||[]){if(!plain(item)||item.id!==event.id||item.etag!==event.etag||item.status!=='confirmed'||item.recurringEventId!==undefined||item.originalStartTime!==undefined||rows.length)throw fail('Nach der Kürzung wurden Ausnahmen oder abweichende Seriendaten gefunden. Der zweite Schritt wurde nicht begonnen.');rows.push(item)}
   if(data.nextPageToken===undefined){if(rows.length!==1)throw fail();return}
   if(!id(data.nextPageToken)||tokens.has(data.nextPageToken))throw fail();tokens.add(data.nextPageToken);token=data.nextPageToken;
  }throw fail('Die vollständige Serienprüfung benötigt zu viele Seiten.');
 }
 function matchesTrim(event,row){
  if(event.id!==row.master.id||event.iCalUID!==row.master.iCalUID)return false;
  const ignore=new Set(['etag','updated','sequence','htmlLink']);
  const original={...row.master,recurrence:row.plan.oldChanges.recurrence};
  for(const key of new Set([...Object.keys(event),...Object.keys(original)]))if(!ignore.has(key)&&googleSeriesHash(event[key]??null)!==googleSeriesHash(original[key]??null))return false;return true;
 }
 function matchesCreate(event,row,context){
  try{googleSeriesMaster(event,{...context,writable:true})}catch{return false}
  if(event.id!==row.plan.newEvent.id||!id(event.iCalUID)||event.attendees?.length||event.attendeesOmitted===true||['conferenceData','attachments','extendedProperties'].some(key=>event[key]!==undefined))return false;
  return Object.entries(row.plan.newEvent).every(([key,value])=>['start','end'].includes(key)?googleSeriesHash(event[key])===googleSeriesHash(value):googleSeriesHash(event[key])===googleSeriesHash(value));
 }
 async function verify(context,row,which,signal,phase){
  const event=await get(context,which==='trim'?row.master.id:row.plan.newEvent.id,signal,phase);if(which==='trim'?!matchesTrim(event,row):!matchesCreate(event,row,context))return null;await onlyMaster(context,event,signal,phase);
  if(which==='trim'&&row.plan.protocol===2){const proof=await inspectGoogleSeriesSplit({master:event,selected:row.selected,context:{...context,writable:true},request:(address,options)=>http(address,{...options,headers:headers(context)}),authorize:()=>{policy(context.source,privateEvent(event),phase);return true},signal,profileFor:googleSplitPatternProfile,datesFor:googleSplitPatternDates,prefixOnly:true});if(proof.prefixCount!==row.plan.prefixProof.count||proof.prefixSnapshotHash!==row.plan.prefixProof.hash)return null}
  current(context,signal);policy(row.source,row.private,phase);return event;
 }
 async function dispatch(row,which,context,signal){
  current(context,signal);policy(row.source,row.private,'confirm');let receipt=await journal.advance(row.id,row.owner,row.version,which,'dispatching'),accepted=null;
  try{current(context,signal);policy(row.source,row.private,'confirm')}catch{receipt=await journal.advance(row.id,row.owner,receipt.version,which,'rejected');return {row:receipt,notDispatched:true}}
  active.add(row.id);
  try{
   const response=await http(url(row.source,which==='trim'?row.master.id:undefined,'none'),{method:which==='trim'?'PATCH':'POST',headers:{...headers(context),'Content-Type':'application/json',...(which==='trim'?{'If-Match':row.source.etag}:{})},body:JSON.stringify(which==='trim'?row.plan.oldChanges:row.plan.newEvent),signal,redirect:'error'});
   if((which==='trim'?response.status===200:[200,201].includes(response.status))&&!response.redirected){
    accepted=true;try{receipt=await journal.advance(row.id,row.owner,receipt.version,which,'confirmed')}catch{}await response.body?.cancel?.().catch(()=>{});
    return {row:receipt,knownAccepted:true,receiptPersisted:receipt.steps[which].state==='confirmed'};
   }
   await response.body?.cancel?.().catch(()=>{});if([400,401,403,404,409,412,429].includes(response.status)){accepted=false;receipt=await journal.advance(row.id,row.owner,receipt.version,which,response.status===412?'conflict':'rejected');return {row:receipt}}
   return {row:receipt,verificationRequired:true};
  }catch{return {row:receipt,...(accepted===true?{knownAccepted:true,receiptPersisted:receipt.steps[which].state==='confirmed'}:{}),verificationRequired:true}}finally{active.delete(row.id)}
 }
 return Object.freeze({
  async read(input,owner,signal){
   ownerCheck(owner);clean();const request=requestSignal(signal);try{const value=await inspect(input,request.signal,'read');await available(value,request.signal,'read');if(reads.size>=50)throw fail('Es sind bereits viele Serienformulare offen.');const readId=randomBytes(32).toString('hex'),expiresAt=now()+300000;reads.set(readId,{owner,input:structuredClone(input),master:googleSeriesHash(value.master),selected:googleSeriesHash(value.selected),proof:googleSeriesHash(value.proof),expiresAt});
    return {readId,expiresAt,source:view(value.context.source),master:{id:value.master.id,etag:value.master.etag,summary:value.master.summary||'',description:value.master.description||'',location:value.master.location||'',recurrence:value.master.recurrence},selected:{id:value.selected.id,start:value.selected.start,end:value.selected.end},...(value.pattern?{protocol:2,range:googleSplitPatternProfile(value.master,value.context).rule.end}:{}),effects:{prefixCount:value.proof.prefixCount,providerPrefixComplete:true,providerFutureComplete:false,nonAtomic:true,personalOnly:true}};
   }finally{request.close()}
  },
  async prepare(input,owner,signal){
   ownerCheck(owner);clean();if(!exact(input,['readId','changes','sendUpdates'])||!digest(input.readId)||input.sendUpdates!=='none')throw fail('Prüfen Sie die Änderungen und die ausdrücklich gewählte Aufteilung ohne Gäste.');const read=reads.get(input.readId);if(!read||read.owner!==owner)throw fail('Dieses Formular ist abgelaufen oder gehört zu einer anderen Sitzung.');if(journal.preparedIds){const live=new Set(await journal.preparedIds());for(const key of tickets.keys())if(!live.has(key))tickets.delete(key)}if(tickets.size+preparing>=50)throw fail('Es sind bereits50 Vorschläge offen.');preparing++;const request=requestSignal(signal);
   try{const value=await inspect(read.input,request.signal,'prepare');if(googleSeriesHash(value.master)!==read.master||googleSeriesHash(value.selected)!==read.selected||googleSeriesHash(value.proof)!==read.proof)throw fail('Die Serie oder die Aufteilungsgrenze wurde seit dem Öffnen geändert.');await available(value,request.signal,'prepare');
    const newId=randomBytes(32).toString('hex'),plan=(value.pattern?prepareGoogleSplitPattern:prepareGoogleSeriesSplit)(value.master,value.selected,value.context,value.proof.prefixCount,input.changes,newId),confirmation=randomBytes(32).toString('hex'),createdAt=now(),step={state:'notDispatched',providerAccepted:false,verified:false,etag:null};if(plan.protocol===2)plan.prefixProof={count:value.proof.prefixCount,hash:value.proof.prefixSnapshotHash};
    const row={id:hashToken(confirmation),owner,version:1,createdAt,expiresAt:createdAt+300000,source:{...value.context.source,eventId:value.master.id,etag:value.master.etag},master:value.master,selected:value.selected,plan,planHash:googleSeriesHash(plan),sendUpdates:'none',private:plan.private,closed:false,steps:{trim:{...step},create:{...step}}};await journal.insert(row);current(value.context,request.signal);policy(row.source,row.private,'prepare');tickets.set(row.id,{owner,readId:input.readId,expiresAt:row.expiresAt,proof:read.proof});
    return {confirmation,recoveryId:row.id,expiresAt:row.expiresAt,source:view(row.source),oldTitle:row.master.summary||'(Ohne Titel)',oldMasterId:row.master.id,newMasterId:newId,splitDay:plan.splitDay,prefixCount:plan.prefixCount,...(plan.protocol===2?{protocol:2,range:plan.range,originalRule:row.master.recurrence,prefixRule:plan.oldChanges.recurrence}:{remainingCount:plan.remainingCount}),newEvent:plan.newEvent,effects:{twoSeparateWrites:true,nonAtomic:true,pastBoundary:pastBoundary(row,now()),pastBoundaryConservative:row.selected.start.date!==undefined,untilLastMayChange:plan.effects?.untilLastMayChange===true,noGuests:true,providerFutureComplete:false,sendUpdates:'none'}};
   }finally{preparing--;request.close()}
  },
  async confirm(input,owner,signal){
   ownerCheck(owner);clean();if(!exact(input,['confirmation','acknowledgeTwoSteps','acknowledgePast','acknowledgeExceptionsRace','acknowledgeUntilChange','acknowledgePatternRange'])||input.acknowledgeTwoSteps!==true||input.acknowledgeExceptionsRace!==true)throw fail('Bestätigen Sie ausdrücklich zwei getrennte Änderungen und das Risiko gleichzeitig geänderter Ausnahmen.');
   let row=await owned(input.confirmation,owner);const ticket=tickets.get(row.id);if(!ticket||ticket.owner!==owner||row.closed||googleSeriesSplitState(row)!=='prepared'||row.expiresAt<=now())throw fail('Diese Vorschau ist abgelaufen oder bereits gestartet. Verwenden Sie den gespeicherten Status.');
   if(pastBoundary(row,now())&&input.acknowledgePast!==true)throw fail('Bestätigen Sie ausdrücklich auch die Änderung bereits begonnener Termine ab dieser Grenze; bei Ganztag vorsorglich ab dem frühesten möglichen Tagesbeginn.');
   if(row.plan.effects?.untilLastMayChange===true&&input.acknowledgeUntilChange!==true)throw fail('Bestätigen Sie ausdrücklich, dass die unveränderte UNTIL-Grenze bei neuer Uhrzeit eine andere letzte Instanz ergeben kann.');
   if(row.plan.protocol===2&&input.acknowledgePatternRange!==true)throw fail('Bestätigen Sie das tatsächlich gezeigte Muster und die Endeart dieser Teilserie. Eine alte Anzahlvorschau reicht dafür nicht.');
   const release=claimFamily(row),request=requestSignal(signal);executing.add(row.id);try{
    const value=await inspect({source:view(row.source),eventId:row.selected.id,etag:row.selected.etag},request.signal,'confirm');if(!freshMatch(value,row)||googleSeriesHash(value.proof)!==ticket.proof)throw fail('Die Serie oder ihre Ausnahmen wurde vor der Bestätigung geändert.');await available(value,request.signal,'confirm',row.id);await availableCreation(row,value.context,request.signal,'confirm');
    const first=await dispatch(row,'trim',value.context,request.signal);row=first.row;tickets.delete(row.id);reads.delete(ticket.readId);
    if(!first.knownAccepted||!first.receiptPersisted)return safeOutcome(row,{verificationRequired:true,...(first.knownAccepted?{knownAcceptance:{trim:true}}:{})});
    let observed;try{observed=await verify(value.context,row,'trim',request.signal,'confirm')}catch{return safeOutcome(row,{verificationRequired:true})}
    if(!observed)return safeOutcome(row,{verificationRequired:true});
    try{row=await journal.advance(row.id,owner,row.version,'trim','observed',{etag:observed.etag})}catch{return safeOutcome(row,{verificationRequired:true})}
    // Re-read immediately before the independent second write; master ETag cannot lock external exception creation.
    try{const again=await verify(value.context,row,'trim',request.signal,'confirm');if(!again||again.etag!==observed.etag)return safeOutcome(row,{verificationRequired:true})}catch{return safeOutcome(row,{verificationRequired:true})}
    await availableCreation(row,value.context,request.signal,'confirm');const second=await dispatch(row,'create',value.context,request.signal);row=second.row;
    if(!second.knownAccepted||!second.receiptPersisted)return safeOutcome(row,{verificationRequired:true,...(second.knownAccepted?{knownAcceptance:{create:true}}:{})});
    try{const created=await verify(value.context,row,'create',request.signal,'confirm');if(created)row=await journal.advance(row.id,owner,row.version,'create','observed',{etag:created.etag})}catch{}
    return safeOutcome(row,{verificationRequired:!row.steps.create.verified});
   }catch(error){if(row.steps.trim.state!=='notDispatched')return safeOutcome(row,{verificationRequired:true});throw error}finally{executing.delete(row.id);request.close();release()}
  },
  async recover(input,owner,signal){
   ownerCheck(owner);if(!exact(input,['recoveryId','checkCurrent'])||!digest(input.recoveryId)||typeof input.checkCurrent!=='boolean')throw fail();let row=administrativeRecovery?await journal.getForAdministrativeRecovery(input.recoveryId):await journal.get(input.recoveryId,owner);if(!row)throw fail('Dieser Vorgang gehört nicht zur aktuellen Verbindung.');policy(row.source,row.private,'status');
   if(!input.checkCurrent||row.closed||active.has(row.id)||executing.has(row.id))return safeOutcome(row,{verificationRequired:!row.steps.trim.verified||!row.steps.create.verified});
   const request=requestSignal(signal);try{const context=await resolve(row.source,row.private,'status',request.signal,true);
    for(const which of ['trim','create'])if(['dispatching','confirmed'].includes(row.steps[which].state)){
     let event;try{event=await verify(context,row,which,request.signal,'status')}catch{current(context,request.signal);policy(row.source,row.private,'status');continue}
     if(event)row=await journal.advance(row.id,row.owner,row.version,which,'observed',{etag:event.etag});
    }return safeOutcome(row,{verificationRequired:!row.steps.trim.verified||!row.steps.create.verified,canPrepareContinuation:row.steps.trim.verified&&row.steps.create.state==='notDispatched'});
   }finally{request.close()}
  },
  async prepareContinuation(input,owner,signal){
   ownerCheck(owner);clean();if(!exact(input,['recoveryId'])||!digest(input.recoveryId))throw fail();let row=await journal.get(input.recoveryId,owner);if(!row||row.closed||active.has(row.id)||executing.has(row.id)||!row.steps.trim.verified||row.steps.create.state!=='notDispatched')throw fail('Nur der nachweislich noch nie gestartete zweite Schritt kann neu bestätigt werden.');if(resumes.size>=50)throw fail('Es sind bereits viele Fortsetzungen offen.');
   const request=requestSignal(signal);try{const probe=await resolve(row.source,row.private,'status',request.signal,true),context=await resolve(probe.source,row.private,'prepare',request.signal),event=await verify(context,row,'trim',request.signal,'prepare');if(!event)throw fail('Die gespeicherte Kürzung ist nicht mehr unverändert vorhanden.');await available({context,master:row.master},request.signal,'prepare',row.id);
    const confirmation=randomBytes(32).toString('hex'),expiresAt=now()+300000;resumes.set(hashToken(confirmation),{owner,id:row.id,version:row.version,source:{...view(context.source),providerId:context.source.providerId},etag:event.etag,expiresAt});
    return {confirmation,expiresAt,recoveryId:row.id,source:view(context.source),oldMasterId:row.master.id,newMasterId:row.plan.newEvent.id,oldTitle:row.master.summary||'(Ohne Titel)',splitDay:row.plan.splitDay,newEvent:row.plan.newEvent,...(row.plan.protocol===2?{protocol:2,range:row.plan.range,originalRule:row.master.recurrence,prefixRule:row.plan.oldChanges.recurrence}:{}),effects:{untilLastMayChange:row.plan.effects?.untilLastMayChange===true,onlyNeverDispatchedCreate:true,trimAlreadyObserved:true,trimProviderAccepted:row.steps.trim.providerAccepted,nonAtomic:true,pastBoundary:pastBoundary(row,now()),pastBoundaryConservative:row.selected.start.date!==undefined,noGuests:true,sendUpdates:'none'}};
   }finally{request.close()}
  },
  async confirmContinuation(input,owner,signal){
   ownerCheck(owner);clean();if(!exact(input,['confirmation','acknowledgeOnlySecondStep','acknowledgeExceptionsRace','acknowledgePast','acknowledgeUntilChange','acknowledgePatternRange'])||input.acknowledgeOnlySecondStep!==true||input.acknowledgeExceptionsRace!==true)throw fail('Bestätigen Sie ausdrücklich nur die noch nie gestartete Neuanlage und die gezeigte Ausnahmengrenze.');const key=hashToken(input.confirmation),ticket=resumes.get(key);if(!ticket||ticket.owner!==owner)throw fail('Diese Fortsetzungsbestätigung ist abgelaufen.');let row=await journal.get(ticket.id,owner);if(!row||row.closed||row.version!==ticket.version||!row.steps.trim.verified||row.steps.create.state!=='notDispatched')throw fail('Der gespeicherte Vorgang wurde zwischenzeitlich verändert.');
   if(pastBoundary(row,now())&&input.acknowledgePast!==true)throw fail('Bestätigen Sie ausdrücklich auch bereits begonnene Termine der neuen Teilserie.');
   if(row.plan.effects?.untilLastMayChange===true&&input.acknowledgeUntilChange!==true)throw fail('Bestätigen Sie die mögliche Änderung der letzten UNTIL-Instanz bei neuer Uhrzeit.');
   if(row.plan.protocol===2&&input.acknowledgePatternRange!==true)throw fail('Bestätigen Sie auch bei der Fortsetzung das gezeigte Muster und die Endeart.');
   const release=claimFamily(row),request=requestSignal(signal);executing.add(row.id);try{const context=await resolve(ticket.source,row.private,'confirm',request.signal),event=await verify(context,row,'trim',request.signal,'confirm');if(!event||event.etag!==ticket.etag)throw fail('Die gekürzte Serie wurde seit der Fortsetzungsvorschau verändert.');await available({context,master:row.master},request.signal,'confirm',row.id);const again=await verify(context,row,'trim',request.signal,'confirm');if(!again||again.etag!==ticket.etag)throw fail('Die Serie wurde vor dem zweiten Schritt geändert.');
    await availableCreation(row,context,request.signal,'confirm');const result=await dispatch(row,'create',context,request.signal);resumes.delete(key);row=result.row;if(!result.knownAccepted||!result.receiptPersisted)return safeOutcome(row,{verificationRequired:true,...(result.knownAccepted?{knownAcceptance:{create:true}}:{})});
    try{const created=await verify(context,row,'create',request.signal,'confirm');if(created)row=await journal.advance(row.id,owner,row.version,'create','observed',{etag:created.etag})}catch{}return safeOutcome(row,{verificationRequired:!row.steps.create.verified});
   }finally{executing.delete(row.id);request.close();release()}
  },
  async pending(owner){ownerCheck(owner);const rows=await journal.pending(administrativeRecovery?undefined:owner);return {items:rows.filter(row=>{try{policy(row.source,row.private,'status');return true}catch{return false}}).map(row=>({recoveryId:row.id,source:view(row.source),masterId:row.master.id,newMasterId:row.plan.newEvent.id,originalTitle:row.master.summary||'(Ohne Titel)',splitDay:row.plan.splitDay,createdAt:row.createdAt,state:googleSeriesSplitState(row),...(administrativeRecovery?{fromOtherPrincipal:row.owner!==owner}:{})}))}},
  async cancel(input,owner){ownerCheck(owner);if(!exact(input,['confirmation']))throw fail();const row=await owned(input.confirmation,owner);policy(row.source,row.private,'cancel');if(googleSeriesSplitState(row)!=='prepared'||executing.has(row.id))throw fail('Ein begonnener Zweischrittablauf kann nicht als nie gestartet abgebrochen werden.');const release=claimFamily(row);try{const result=await journal.close(row.id,owner,row.version);const ticket=tickets.get(row.id);if(ticket)reads.delete(ticket.readId);tickets.delete(row.id);return safeOutcome(result)}finally{release()}},
  async recoveryPreview(input,owner){
   ownerCheck(owner);clean();if(!administrativeRecovery||!exact(input,['recoveryId'])||!digest(input.recoveryId))throw fail();const row=await journal.getForAdministrativeRecovery(input.recoveryId);if(!row||row.closed||['prepared','rejected'].includes(googleSeriesSplitState(row))||googleSeriesSplitState(row)==='complete'&&!['trim','create'].some(key=>row.steps[key].providerAccepted===null)||active.has(row.id)||executing.has(row.id))throw fail('Dieser Vorgang ist nicht zum manuellen Abschluss verfügbar.');policy(row.source,row.private,'status');if(reviews.size>=50)throw fail('Es sind bereits viele Abschlussvorschauen offen.');const reviewId=randomBytes(32).toString('hex'),expiresAt=now()+300000;reviews.set(reviewId,{owner,id:row.id,version:row.version,expiresAt});
   return {reviewId,expiresAt,recoveryId:row.id,source:view(row.source),providerCalendar:row.source.providerId,oldMasterId:row.master.id,newMasterId:row.plan.newEvent.id,oldTitle:row.master.summary||'(Ohne Titel)',newTitle:row.plan.newEvent.summary||'(Ohne Titel)',splitDay:row.plan.splitDay,steps:outcome(row).steps,effects:{manualClosureOnly:true,noProviderAction:true,doesNotProveAcceptance:true,noContinuationAfterClosure:true}};
  },
  async closeRecovery(input,owner){
   ownerCheck(owner);clean();if(!administrativeRecovery||!exact(input,['reviewId','acknowledgeConcreteTargets','acknowledgeNoRetry'])||!digest(input.reviewId)||input.acknowledgeConcreteTargets!==true||input.acknowledgeNoRetry!==true)throw fail('Prüfen Sie die beiden gezeigten Serien und bestätigen Sie den Abschluss ohne erneute Ausführung.');const ticket=reviews.get(input.reviewId);if(!ticket||ticket.owner!==owner||active.has(ticket.id)||executing.has(ticket.id))throw fail();const row=await journal.getForAdministrativeRecovery(ticket.id);if(!row||row.version!==ticket.version||row.closed)throw fail('Der Vorgang wurde inzwischen geändert.');policy(row.source,row.private,'status');const release=claimFamily(row);try{const result=await journal.close(row.id,row.owner,row.version);reviews.delete(input.reviewId);return safeOutcome(result,{manuallyReviewed:true})}finally{release()}
  },
  async claimCreationTarget(context,payload,signal){
   const semanticHash=creationHash(payload),release=claimGoogleSeriesTarget(context.source,'create:'+semanticHash);try{const rows=await journal.creationConflicts(context.source,semanticHash);current(context,signal);policy(context.source,privateEvent(payload),'confirm');if(rows.length)throw fail('Eine inhaltlich gleiche Serienanlage gehört zu einer unbestätigten Aufteilung. Prüfen Sie die gespeicherte ursprüngliche Aufteilung; eine neue ID ist kein sicherer Wiederholungsweg.');return release}catch(error){release();throw error}
  },
 });
}
