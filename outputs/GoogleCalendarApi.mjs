import {createHash,createHmac,randomBytes,timingSafeEqual} from 'node:crypto';
import {validateGoogleEditChanges} from './GoogleEditJournal.mjs';
import {validateGoogleOperationEvent} from './GoogleOperationJournal.mjs';

const names=['google_calendar_sources','google_calendar_read','google_calendar_update_prepare','google_calendar_update_confirm','google_calendar_update_status','google_calendar_create_prepare','google_calendar_create_confirm','google_calendar_create_status','google_calendar_delete_prepare','google_calendar_delete_confirm','google_calendar_delete_status','google_calendar_rsvp_prepare','google_calendar_rsvp_confirm','google_calendar_rsvp_status'];
const object=value=>!!value&&typeof value==='object'&&!Array.isArray(value);
const exact=(value,keys)=>object(value)&&Object.keys(value).every(key=>keys.includes(key));
const hash=value=>createHash('sha256').update(typeof value==='string'?value:JSON.stringify(value)).digest('hex');
const digest=value=>typeof value==='string'&&/^[a-f0-9]{64}$/.test(value);
const sourceKey=value=>JSON.stringify([value.accountId,value.identity,value.calendarId]);
const validSource=value=>exact(value,['accountId','identity','generation','calendarId'])&&digest(value.accountId)&&digest(value.identity)&&digest(value.generation)&&(value.calendarId==='primary'||digest(value.calendarId));
const sources=value=>Array.isArray(value)&&value.length<=50&&value.every(row=>exact(row,['accountId','identity','calendarId'])&&digest(row.accountId)&&digest(row.identity)&&(row.calendarId==='primary'||digest(row.calendarId)))&&new Set(value.map(sourceKey)).size===value.length;
const error=(text,status=403)=>Object.assign(new Error(text),{status});
const bounded=value=>{if(Buffer.byteLength(JSON.stringify(value))>450000)throw error('Diese Google-Antwort ist für die API zu groß. Verwenden Sie eine kleinere Abfrage.',413);return value};
export const googleApiPrincipal=id=>{if(typeof id!=='string'||!/^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/.test(id))throw error('Google-API benötigt einen verwalteten Zugang.');return hash(['google-calendar-api-owner-v1','managed',id])};
const publicSource=value=>Object.fromEntries(['accountId','identity','generation','calendarId'].map(key=>[key,value[key]]));
export function validGoogleApiPrepareEnvelope(value){
 if(exact(value,['action','input'])&&value.action==='google_calendar_create_prepare'&&exact(value.input,['source','event'])&&validSource(value.input.source)){try{validateGoogleOperationEvent(value.input.event,{allowAttendees:false});return true}catch{return false}}
 if(!exact(value,['action','input'])||value.action!=='google_calendar_update_prepare'||!exact(value.input,['source','eventId','etag','changes'])||!validSource(value.input.source)||typeof value.input.eventId!=='string'||!value.input.eventId||value.input.eventId.length>1024||/[\x00-\x1f\x7f]/.test(value.input.eventId)||typeof value.input.etag!=='string'||!/^"[\x21\x23-\x7e]{1,254}"$/.test(value.input.etag))return false;
 try{validateGoogleEditChanges(value.input.changes);return true}catch{return false}
}
function publicEvent(event,list=false,metadataOnly=false){
 if(!object(event)||typeof event.id!=='string'||!event.id||event.id.length>1024||!object(event.start)||!object(event.end))throw error('Keine gültige Google-Terminantwort erhalten.',502);
 for(const field of ['summary','description','location'])if(event[field]!==undefined&&typeof event[field]!=='string')throw error('Ungültige Google-Textantwort.',502);
 const result=Object.fromEntries(['id','etag','summary','location','start','end','private','redacted','transparency','recurringEventId','eventType','locked',...(list?[]:['description'])].filter(key=>Object.hasOwn(event,key)).map(key=>[key,structuredClone(event[key])]));
 if(list){delete result.location;if(typeof result.summary==='string'&&result.summary.length>500){result.summary=result.summary.slice(0,500);result.summaryTruncated=true}}
 if(metadataOnly)for(const key of ['summary','description','location'])delete result[key];
 return result;
}
function metadata(value){
 if(!object(value)||typeof value.state!=='string'||!['prepared','dispatching','confirmed','observed','rejected','conflict','cancelled','reviewed'].includes(value.state))throw error('Keine gültige Google-Statusantwort erhalten.',502);
 return {...Object.fromEntries(['state','recoveryId','providerAccepted','currentStateObserved','verificationRequired','currentStateReadable','currentStateMatches','sourceChanged','refreshRequired','notDispatched','manuallyReviewed'].filter(key=>key==='state'||(key==='recoveryId'?digest(value[key]):typeof value[key]==='boolean')).map(key=>[key,value[key]])),...(['create','delete'].includes(value.operation)?{operation:value.operation}:{}),...(typeof value.eventId==='string'&&value.eventId.length>0&&value.eventId.length<=1024&&!/[\x00-\x1f\x7f]/.test(value.eventId)?{eventId:value.eventId}:{})};
}

// Every dependency below is a server-owned callback. No clientScope or owner
// received from a tool caller can establish an API principal.
export function createGoogleCalendarApiOwner({lookupJob,currentClient,clientSession,journal,operationsJournal,rsvpJournal,resolveCalendarSource,resolveRsvpSource,listEvents,listSources,createEdits,createOperations,createRsvp,now=Date.now}={}){
 if(![lookupJob,currentClient,clientSession,resolveCalendarSource,listSources,createEdits].every(value=>typeof value==='function')||!journal?.get)throw error('Die Google-API-Anbindung fehlt.');
 const intents=new Map(),active=new Map();let cursorKey=randomBytes(32),preparing=0;
 const reservePrepare=()=>{if(intents.size+preparing>=50)throw error('Zu viele offene Google-Vergleiche. Warten Sie fünf Minuten.',429);preparing++;return ()=>{preparing--}};
 const cleanup=()=>{for(const [key,row] of intents)if(row.expiresAt<=now())intents.delete(key)};
 const cursorMac=(payload,binding)=>createHmac('sha256',cursorKey).update(JSON.stringify(binding)).update(payload).digest();
 function encodeCursor(row,binding){
  const payload=Buffer.alloc(43);payload[0]=1;payload.writeUInt16BE(row.offset,1);payload.writeBigUInt64BE(BigInt(row.expiresAt),3);Buffer.from(row.snapshot,'hex').copy(payload,11);
  return Buffer.concat([payload,cursorMac(payload,binding)]).toString('base64url');
 }
 function decodeCursor(token,binding){
  if(typeof token!=='string'||!/^[A-Za-z0-9_-]{100}$/.test(token))throw error('Die Google-Folgeseite ist ungültig.',409);
  const bytes=Buffer.from(token,'base64url'),payload=bytes.subarray(0,43);
  if(bytes.length!==75||bytes.toString('base64url')!==token||payload[0]!==1||!timingSafeEqual(bytes.subarray(43),cursorMac(payload,binding)))throw error('Die Google-Folgeseite gehört zu einer anderen Abfrage oder Freigabe.',409);
  const offset=payload.readUInt16BE(1),expiresAt=Number(payload.readBigUInt64BE(3));
  if(offset<1||offset>=2000||!Number.isSafeInteger(expiresAt)||expiresAt<=now()||expiresAt>now()+300000)throw error('Die Google-Folgeseite ist abgelaufen.',409);
  return {offset,expiresAt,snapshot:payload.subarray(11).toString('hex')};
 }
 function actor(jobId){
  if(typeof jobId!=='string'||!/^[a-f0-9]{32}$/.test(jobId))throw error('Ungültige API-Auftragskennung.');
  const job=lookupJob(jobId),client=job&&currentClient(job.client?.id);
  if(!job||job.id!==jobId||!job.claimed||!names.includes(job.action)||!job.response||typeof job.response.once!=='function'||!client||client!==job.client||client.paused||!client.actions?.includes(job.action)||!digest(job.googleApiClaimSession)||clientSession(client)!==job.googleApiClaimSession||job.response.destroyed||job.response.writableEnded)throw error('Der API-Auftrag ist beendet oder seine Zugangsrechte wurden geändert.');
  if(!sources(client.googleCalendarSources||[]))throw error('Die Google-Quellfreigabe dieses Zugangs ist ungültig.');
  return {job,client,session:job.googleApiClaimSession,principal:googleApiPrincipal(client.id)};
 }
 function validateApproval(value){
  if(!exact(value,['v','enabled','policyRevision','actions','sources','privateDetails'])||value.v!==1||value.enabled!==true||typeof value.policyRevision!=='string'||!/^[a-f0-9-]{36}$/.test(value.policyRevision)||!sources(value.sources)||typeof value.privateDetails!=='boolean'||!Array.isArray(value.actions)||value.actions.some(action=>!names.includes(action))||new Set(value.actions).size!==value.actions.length)throw error('Die globale Google-Freigabe ist nicht gültig. Speichern Sie die KI-Freigaben erneut.');
  return structuredClone(value);
 }
 async function execute(jobId,globalDecision,signal){
  cleanup();const initial=actor(jobId),approval=validateApproval(globalDecision),input=structuredClone(initial.job.input??{}),inputText=JSON.stringify(input),stamp=hash(approval);
  if(active.has(jobId)){const prior=active.get(jobId);if(prior.stamp!==stamp||prior.session!==initial.session)throw error('Dieser Auftrag läuft mit einer anderen Freigabe.',409);return prior.promise}
  const controller=new AbortController(),abort=()=>controller.abort();if(signal?.aborted)abort();else signal?.addEventListener('abort',abort,{once:true});initial.job.response?.once?.('close',abort);
  const timeout=setTimeout(abort,55000);timeout.unref?.();
  const state={stamp,session:initial.session,controller,promise:null};active.set(jobId,state);
  function current(){
   if(controller.signal.aborted||active.get(jobId)!==state)throw error('Die globale Google-Freigabe wurde beendet.');
   const latest=actor(jobId);if(latest.job!==initial.job||latest.principal!==initial.principal||latest.session!==initial.session||JSON.stringify(latest.job.input??{})!==inputText)throw error('Der ursprüngliche API-Auftrag wurde geändert.');return latest;
  }
  function allowedSource(source){
   const {client}=current();return approval.sources.some(row=>sourceKey(row)===sourceKey(source))&&(client.googleCalendarSources||[]).some(row=>sourceKey(row)===sourceKey(source));
  }
  function requireAction(name){const {client}=current();if(!approval.actions.includes(name)||!client.actions.includes(name))throw error('Diese Google-Aktion ist nicht gemeinsam freigegeben.')}
  function policy({source,private:privateEvent}){
   try{if(!allowedSource(source))return false;const {client}=current();return !privateEvent||approval.privateDetails===true&&client.googleCalendarPrivateDetails===true}catch{return false}
  }
  const resolver=async(source,options)=>{current();if(!allowedSource(source))throw error('Die Google-Quelle ist nicht gemeinsam freigegeben.');const signal=options?.signal?AbortSignal.any([controller.signal,options.signal]):controller.signal;signal.throwIfAborted();const context=await (initial.job.action.startsWith('google_calendar_rsvp_')?resolveRsvpSource:resolveCalendarSource)(source,{...options,signal});current();signal.throwIfAborted();return {...context,assertCurrent(){current();signal.throwIfAborted();if(!allowedSource(context.source))throw error('Die Google-Quellfreigabe wurde geändert.');return context.assertCurrent()}}};
  const run=async()=>{
   requireAction(initial.job.action);
   const edits=createEdits({journal,resolveCalendarSource:resolver,listEvents,authorizeEvent:policy,administrativeRecovery:false});
   if(!object(input))throw error('Ungültiger Google-API-Aufruf.',400);
   const owner=initial.principal;
   const rsvpStage=/^google_calendar_rsvp_(prepare|confirm|status)$/.exec(initial.job.action)?.[1];
   if(rsvpStage){
    if(typeof createRsvp!=='function'||typeof resolveRsvpSource!=='function'||!rsvpJournal?.get)throw error('Eigene Google-Teilnehmerantworten sind nicht verfügbar.',503);
    const rsvp=createRsvp({journal:rsvpJournal,resolveCalendarSource:resolver,authorizeEvent:event=>event.operation==='rsvp'&&policy(event),administrativeRecovery:false});
    if(rsvpStage==='prepare'){
     requireAction('google_calendar_read');
     if(!exact(input,['source','eventId','etag','responseStatus','sendUpdates'])||!validSource(input.source)||input.source.calendarId!=='primary'||!allowedSource(input.source)||!['accepted','tentative','declined'].includes(input.responseStatus)||!['none','all'].includes(input.sendUpdates))throw error('Wählen Sie eine freigegebene Einladung im eigenen Hauptkalender, Antwort und Benachrichtigungen.',400);
     const releasePrepare=reservePrepare();try{
      const value=await rsvp.prepare(input,owner,controller.signal);current();
      if(!digest(value.confirmation)||!digest(value.recoveryId)||!Number.isSafeInteger(value.expiresAt)||value.expiresAt<=now()||value.expiresAt>now()+300000||!validSource(value.source)||JSON.stringify(publicSource(value.source))!==JSON.stringify(publicSource(input.source))||!object(value.self)||typeof value.self.email!=='string'||!['needsAction','accepted','tentative','declined'].includes(value.self.responseStatus)||value.target!==input.responseStatus||value.sendUpdates!==input.sendUpdates)throw error('Keine gültige eigene Antwortvorschau erhalten.',502);
      intents.set(hash(value.confirmation),{principal:owner,session:initial.session,stamp,source:structuredClone(input.source),expiresAt:value.expiresAt,operation:'rsvp'});
      return bounded({operation:'rsvp',confirmation:value.confirmation,recoveryId:value.recoveryId,expiresAt:value.expiresAt,source:publicSource(value.source),event:publicEvent(value.event,true),ownAccountEmail:value.self.email,ownResponse:value.self.responseStatus,target:value.target,sendUpdates:value.sendUpdates,organizerIsOther:true});
     }finally{releasePrepare()}
    }
    if(rsvpStage==='confirm'){
     requireAction('google_calendar_read');requireAction('google_calendar_rsvp_prepare');
     if(!exact(input,['confirmation','acknowledgeResponse'])||!digest(input.confirmation)||input.acknowledgeResponse!==true)throw error('Bestätigen Sie die gezeigte eigene Teilnehmerantwort ausdrücklich.',400);
     const intent=intents.get(hash(input.confirmation));if(!intent||intent.operation!=='rsvp'||intent.principal!==owner||intent.session!==initial.session||intent.stamp!==stamp||!allowedSource(intent.source))throw error('Diese eigene Antwort gehört zu einer anderen Operation oder früheren Session. Bereiten Sie sie erneut vor.',409);
     const value=await rsvp.confirm(input,owner,controller.signal);intents.delete(hash(input.confirmation));current();return {...metadata(value),operation:'rsvp'};
    }
    if(!exact(input,['confirmation','recoveryId','checkCurrent'])||input.confirmation!==undefined&&input.recoveryId!==undefined||input.checkCurrent!==undefined&&typeof input.checkCurrent!=='boolean')throw error('Ungültige eigene Antwort-Statusabfrage.',400);
    if(input.checkCurrent===true)requireAction('google_calendar_read');let value;
    if(Object.hasOwn(input,'confirmation')){if(!digest(input.confirmation))throw error('Ungültige Bestätigung.',400);value=await rsvp.status({confirmation:input.confirmation,checkCurrent:input.checkCurrent===true},owner,controller.signal)}
    else if(Object.hasOwn(input,'recoveryId')){if(!digest(input.recoveryId))throw error('Ungültige Wiederherstellungskennung.',400);value=await rsvp.recover({recoveryId:input.recoveryId,checkCurrent:input.checkCurrent===true},owner,controller.signal)}
    else{if(input.checkCurrent)throw error('Wählen Sie eine konkrete eigene Antwort.',400);value=await rsvp.pending(owner)}current();
    if(value.items){if(!Array.isArray(value.items)||value.items.length>50)throw error('Ungültige eigene Antwortliste.',502);return bounded({operation:'rsvp',items:value.items.filter(row=>validSource(row.source)&&allowedSource(row.source)&&digest(row.recoveryId)).map(row=>({recoveryId:row.recoveryId,createdAt:row.createdAt,source:publicSource(row.source)}))})}
    return {...metadata(value),operation:'rsvp'};
   }
   const operationMatch=/^google_calendar_(create|delete)_(prepare|confirm|status)$/.exec(initial.job.action);
   if(operationMatch){
    const [,operation,stage]=operationMatch;
    if(typeof createOperations!=='function'||!operationsJournal?.get)throw error('Die Google-Anlage oder Löschung ist nicht verfügbar.',503);
    const operations=createOperations({journal:operationsJournal,resolveCalendarSource:resolver,authorizeEvent:event=>event.operation===operation&&policy(event),administrativeRecovery:false});
    if(stage==='prepare'){
     if(operation==='delete')requireAction('google_calendar_read');
     if(!exact(input,operation==='create'?['source','event']:['source','eventId','etag'])||!validSource(input.source)||!allowedSource(input.source))throw error('Wählen Sie die exakte freigegebene Google-Quelle.',400);
     if(operation==='create')validateGoogleOperationEvent(input.event,{allowAttendees:false});
     const releasePrepare=reservePrepare();try{
     const value=await operations[operation==='create'?'prepareCreate':'prepareDelete'](input,owner,controller.signal);current();
     if(value.operation!==operation||!digest(value.confirmation)||!digest(value.recoveryId)||!Number.isSafeInteger(value.expiresAt)||value.expiresAt<=now()||value.expiresAt>now()+300000||!validSource(value.source)||JSON.stringify(publicSource(value.source))!==JSON.stringify(publicSource(input.source)))throw error('Keine gültige Google-Vorbereitung erhalten.',502);
     intents.set(hash(value.confirmation),{principal:owner,session:initial.session,stamp,source:structuredClone(input.source),expiresAt:value.expiresAt,operation});
     return bounded(Object.fromEntries(['confirmation','recoveryId','operation','eventId','expiresAt','source','effects',operation==='create'?'after':'before'].map(key=>[key,structuredClone(value[key])])));
     }finally{releasePrepare()}
    }
    if(stage==='confirm'){
     requireAction('google_calendar_'+operation+'_prepare');if(operation==='delete')requireAction('google_calendar_read');
     if(!exact(input,['confirmation','acknowledgeChange','notifyParticipants'])||!digest(input.confirmation)||input.acknowledgeChange!==true||typeof input.notifyParticipants!=='boolean')throw error('Bestätigen Sie den vorbereiteten Vorgang und die Benachrichtigungswahl ausdrücklich.',400);
     const intent=intents.get(hash(input.confirmation));if(!intent||intent.operation!==operation||intent.principal!==owner||intent.session!==initial.session||intent.stamp!==stamp||!allowedSource(intent.source))throw error('Dieser Google-Vergleich gehört zu einer anderen Operation oder früheren API-Session. Bereiten Sie ihn erneut vor.',409);
     const value=await operations.confirm(input,owner,controller.signal);intents.delete(hash(input.confirmation));current();return metadata(value);
    }
    if(!exact(input,['confirmation','recoveryId','checkCurrent'])||input.confirmation!==undefined&&input.recoveryId!==undefined||input.checkCurrent!==undefined&&typeof input.checkCurrent!=='boolean')throw error('Ungültige Google-Statusabfrage.',400);
    if(input.checkCurrent===true)requireAction('google_calendar_read');let value;
    if(Object.hasOwn(input,'confirmation')){if(!digest(input.confirmation))throw error('Ungültige Bestätigung.',400);value=await operations.status({confirmation:input.confirmation,checkCurrent:input.checkCurrent===true},owner,controller.signal)}
    else if(Object.hasOwn(input,'recoveryId')){if(!digest(input.recoveryId))throw error('Ungültige Wiederherstellungskennung.',400);value=await operations.recover({recoveryId:input.recoveryId,checkCurrent:input.checkCurrent===true},owner,controller.signal)}
    else{if(input.checkCurrent)throw error('Wählen Sie einen konkreten Vorgang.',400);value=await operations.pending(owner)}current();
    if(value.items){if(!Array.isArray(value.items)||value.items.length>50)throw error('Ungültige Google-Vorgangsliste.',502);return bounded({items:value.items.filter(row=>row.operation===operation&&validSource(row.source)&&allowedSource(row.source)&&digest(row.recoveryId)).map(row=>({recoveryId:row.recoveryId,operation,eventId:row.eventId,createdAt:row.createdAt,source:publicSource(row.source),effects:{private:row.effects?.private===true,series:false,attendeeCount:Number.isSafeInteger(row.effects?.attendeeCount)?row.effects.attendeeCount:0,attendeesUnknown:row.effects?.attendeesUnknown===true}}))})}
    if(value.operation!==operation)throw error('Dieser Vorgang gehört zu einer anderen Operation.');return metadata(value);
   }
   if(initial.job.action==='google_calendar_sources'){
    if(Object.keys(input).length)throw error('Die Quellenliste erwartet keine Eingabefelder.',400);
    const allowed=approval.sources.filter(source=>(current().client.googleCalendarSources||[]).some(row=>sourceKey(row)===sourceKey(source)));
    const result=await listSources(allowed,{signal:controller.signal,assertCurrent:current});current();
    if(!Array.isArray(result?.items)||result.items.length>50)throw error('Keine gültige Google-Quellenliste erhalten.',502);
    return bounded({items:result.items.filter(row=>validSource(row.source)&&allowedSource(row.source)).map(row=>({source:publicSource(row.source),label:typeof row.label==='string'?row.label.slice(0,400):'Google-Kalender',writable:row.writable===true}))});
   }
   if(initial.job.action==='google_calendar_read'){
    if(!exact(input,['source','eventId','timeMin','timeMax','cursor','limit','textField','textOffset','textLimit','etag'])||!validSource(input.source)||!allowedSource(input.source))throw error('Wählen Sie eine gemeinsam freigegebene Google-Quelle.',400);
    if(Object.hasOwn(input,'eventId')){
     if(Object.keys(input).some(key=>!['source','eventId','textField','textOffset','textLimit','etag'].includes(key)))throw error('Verwenden Sie entweder Termin-ID oder Zeitraum.',400);
     const section=['textField','textOffset','textLimit'].some(key=>Object.hasOwn(input,key));
     if(!section&&Object.hasOwn(input,'etag'))throw error('ETag gehört zu einem ausdrücklich gewählten Textabschnitt.',400);
     const offset=Object.hasOwn(input,'textOffset')?input.textOffset:0,limit=Object.hasOwn(input,'textLimit')?input.textLimit:16000;
     if(section&&(!['summary','description','location'].includes(input.textField)||!Number.isSafeInteger(offset)||offset<0||offset>500000||!Number.isSafeInteger(limit)||limit<1||limit>16000||offset>0&&!Object.hasOwn(input,'etag')))throw error('Wählen Sie Textfeld, gültigen Zeichenbeginn und höchstens 16000 Zeichen. Folgestücke benötigen den ursprünglichen ETag.',400);
     const value=await edits.readEventForApi({source:input.source,eventId:input.eventId,...(Object.hasOwn(input,'etag')?{etag:input.etag}:{})},owner,controller.signal);current();
     if(!section){const result={source:publicSource(value.source),event:publicEvent(value.event)};if(Buffer.byteLength(JSON.stringify(result))>450000)throw error('Dieser vollständige Google-Termin ist zu groß. Lesen Sie seine Textfelder ausdrücklich mit textField, textOffset und textLimit in Abschnitten.',413);return result}
     const text=value.event[input.textField]??'';
     if(typeof text!=='string'||/[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/u.test(text))throw error('Google hat ungültigen Unicode-Text geliefert.',502);
     const chars=Array.from(text),etag=value.event.etag;
     if(offset>chars.length)throw error('Der Zeichenbeginn liegt hinter dem vollständigen Text.',400);
     if(typeof etag!=='string'||!/^"[\x21\x23-\x7e]{1,254}"$/.test(etag))throw error('Für sichere Google-Textabschnitte fehlt ein gültiger ETag. Laden Sie den Termin erneut.',409);
     const part=chars.slice(offset,offset+limit),nextOffset=offset+part.length<chars.length?offset+part.length:null;
     return bounded({source:publicSource(value.source),event:publicEvent(value.event,false,true),textSection:{field:input.textField,offset,length:part.length,totalLength:chars.length,nextOffset,text:part.join('')}});
    }
    if(['textField','textOffset','textLimit','etag'].some(key=>Object.hasOwn(input,key)))throw error('Textabschnitte sind nur mit einer einzelnen Termin-ID verfügbar.',400);
    const {timeMin,timeMax}=input,limit=input.limit??50;
    try{validateGoogleEditChanges({start:{dateTime:timeMin},end:{dateTime:timeMax}})}catch{throw error('Wählen Sie einen gültigen Zeitraum mit Zeitzone.',400)}
    if(Date.parse(timeMax)-Date.parse(timeMin)>31*86400000||!Number.isSafeInteger(limit)||limit<1||limit>50)throw error('Wählen Sie einen gültigen Zeitraum bis31Tage und höchstens50Treffer.',400);
    const binding=[owner,initial.session,stamp,publicSource(input.source),timeMin,timeMax];
    const cursor=Object.hasOwn(input,'cursor')?decodeCursor(input.cursor,binding):null;
    const value=await edits.listEventsForApi({source:input.source,timeMin,timeMax},owner,controller.signal);current();if(!Array.isArray(value.events)||value.events.length>2000)throw error('Die Google-Liste ist ungültig.',502);
    const rows=value.events.map(event=>publicEvent(event,true)).sort((a,b)=>String(a.start.dateTime||a.start.date).localeCompare(String(b.start.dateTime||b.start.date))||a.id.localeCompare(b.id));if(new Set(rows.map(row=>row.id)).size!==rows.length)throw error('Die Google-Liste enthält doppelte Termin-IDs.',502);
    const snapshot=hash(rows),offset=cursor?.offset||0;if(cursor&&cursor.snapshot!==snapshot)throw error('Die Google-Liste wurde geändert. Beginnen Sie die Abfrage erneut.',409);
    const items=rows.slice(offset,offset+limit),hasMore=offset+items.length<rows.length;let nextCursor=null;
    if(hasMore)nextCursor=encodeCursor({snapshot,offset:offset+items.length,expiresAt:cursor?.expiresAt??now()+300000},binding);
    return bounded({source:publicSource(value.source),items,total:rows.length,nextCursor});
   }
   if(initial.job.action==='google_calendar_update_prepare'){
    requireAction('google_calendar_read');if(!exact(input,['source','eventId','etag','changes'])||!validSource(input.source)||!allowedSource(input.source))throw error('Ungültiger Google-Vergleich.',400);
    validateGoogleEditChanges(input.changes);
    const proof=await edits.readEventForApi({source:input.source,eventId:input.eventId,etag:input.etag},owner,controller.signal);current();if(proof.event.recurringEventId||proof.event.redacted||proof.event.locked||proof.event.eventType&&proof.event.eventType!=='default')throw error('Die API bearbeitet hier nur unabhängige freigegebene Standardtermine.',409);
    const releasePrepare=reservePrepare();try{
    const value=await edits.prepare(input,owner,controller.signal);current();if(!digest(value.confirmation)||!Number.isSafeInteger(value.expiresAt)||value.expiresAt<=now()||value.expiresAt-now()>300000)throw error('Keine gültige Google-Vorbereitung erhalten.',502);
    intents.set(hash(value.confirmation),{principal:owner,session:initial.session,stamp,source:structuredClone(input.source),expiresAt:value.expiresAt,operation:'update'});return bounded(Object.fromEntries(['confirmation','expiresAt','before','after','effects'].map(key=>[key,structuredClone(value[key])])));
    }finally{releasePrepare()}
   }
   if(initial.job.action==='google_calendar_update_confirm'){
    requireAction('google_calendar_read');requireAction('google_calendar_update_prepare');
    if(!exact(input,['confirmation','acknowledgeChange','notifyParticipants'])||!digest(input.confirmation)||input.acknowledgeChange!==true)throw error('Bestätigen Sie nur die gezeigte Google-Änderung ausdrücklich.',400);
    const intent=intents.get(hash(input.confirmation));if(!intent||intent.operation!=='update'||intent.principal!==owner||intent.session!==initial.session||intent.stamp!==stamp||!allowedSource(intent.source))throw error('Dieser Google-Vergleich ist abgelaufen oder gehört zu einer früheren API-Session. Bereiten Sie ihn erneut vor.',409);
    const result=await edits.confirm(input,owner,controller.signal);intents.delete(hash(input.confirmation));current();return metadata(result);
   }
   if(!exact(input,['confirmation','recoveryId','checkCurrent'])||input.confirmation!==undefined&&input.recoveryId!==undefined||input.checkCurrent!==undefined&&typeof input.checkCurrent!=='boolean')throw error('Ungültige Google-Statusabfrage.',400);
   if(input.checkCurrent===true)requireAction('google_calendar_read');
   let result;
   if(input.confirmation!==undefined){if(!digest(input.confirmation))throw error('Ungültige Bestätigung.',400);result=await edits.status({confirmation:input.confirmation,checkCurrent:input.checkCurrent===true},owner,controller.signal)}
   else if(input.recoveryId!==undefined){if(!digest(input.recoveryId))throw error('Ungültige Wiederherstellungskennung.',400);result=await edits.recover({recoveryId:input.recoveryId,checkCurrent:input.checkCurrent===true},owner,controller.signal)}
   else{if(input.checkCurrent)throw error('Wählen Sie zuerst einen konkreten ungeklärten Vorgang.',400);result=await edits.pending(owner)}
   current();
   if(result.items){if(!Array.isArray(result.items)||result.items.length>50)throw error('Ungültige Google-Vorgangsliste.',502);return bounded({items:result.items.filter(row=>validSource(row.source)&&allowedSource(row.source)&&digest(row.recoveryId)).map(row=>({recoveryId:row.recoveryId,createdAt:row.createdAt,source:publicSource(row.source),effects:{private:row.effects?.private===true,attendeeCount:Number.isSafeInteger(row.effects?.attendeeCount)?row.effects.attendeeCount:0,attendeesUnknown:row.effects?.attendeesUnknown===true,series:row.effects?.series===true}}))})}
   return metadata(result);
  };
  state.promise=Promise.resolve().then(run).finally(()=>{clearTimeout(timeout);signal?.removeEventListener('abort',abort);initial.job.response?.off?.('close',abort);if(active.get(jobId)===state)active.delete(jobId)});return state.promise;
 }
 return Object.freeze({execute,invalidate(){for(const state of active.values())state.controller.abort();intents.clear();cursorKey=randomBytes(32)}});
}
