import {readJson} from './FreeBusyWire.mjs';
import {googleSeriesHash} from './GoogleSeriesPlan.mjs';
const fail=text=>{throw Error(text||'Die vorhandenen Serienausnahmen konnten nicht vollständig geprüft werden. Es wurde nichts geändert.')};
const plain=value=>!!value&&typeof value==='object'&&!Array.isArray(value)&&Object.getPrototypeOf(value)===Object.prototype;
const safe=value=>typeof value==='string'&&value.length>0&&value.length<=1024&&!/[\x00-\x1f\x7f]/.test(value);
const etag=value=>typeof value==='string'&&/^"[\x21\x23-\x7e]{1,254}"$/.test(value);
const day=value=>typeof value==='string'&&/^(?!0000)\d{4}-\d\d-\d\d$/.test(value)&&Number.isFinite(Date.parse(value+'T00:00:00Z'))&&new Date(value+'T00:00:00Z').toISOString().slice(0,10)===value;
export function googleExceptionSlot(value){
 if(!plain(value)||Object.keys(value).some(key=>!['date','dateTime','timeZone'].includes(key)))fail();
 if(value.date!==undefined){if(!day(value.date)||value.dateTime!==undefined||value.timeZone!==undefined)fail();return {type:'date',value:value.date,key:'D:'+value.date}}
 if(typeof value.dateTime!=='string'||!/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.000)?(?:Z|[+-]\d\d:\d\d)$/.test(value.dateTime)||!day(value.dateTime.slice(0,10))||Number(value.dateTime.slice(11,13))>23||Number(value.dateTime.slice(14,16))>59||Number(value.dateTime.slice(17,19))>59||!Number.isFinite(Date.parse(value.dateTime))||value.timeZone!==undefined&&!safe(value.timeZone))fail();
 const instant=Date.parse(value.dateTime);return {type:'instant',value:instant,key:'T:'+instant};
}
const metaFields='nextPageToken,items(id,etag,status,iCalUID,recurringEventId,originalStartTime)';
// Effective values are archived, never interpreted as proof of an override bit.
const readableKeys=new Set(['id','etag','status','iCalUID','recurringEventId','originalStartTime','kind','htmlLink','created','updated','creator','organizer','sequence','summary','description','location','start','end','endTimeUnspecified','visibility','transparency','colorId','reminders','guestsCanInviteOthers','guestsCanModify','guestsCanSeeOtherGuests','anyoneCanAddSelf','eventType']);
export function validateGoogleExceptionValues(event){
 for(const key of ['summary','description','location'])if(event[key]!==undefined&&(typeof event[key]!=='string'||Buffer.from(event[key]).toString('utf8')!==event[key]||/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/.test(event[key])))fail();
 if(event.visibility!==undefined&&!['default','public','private','confidential'].includes(event.visibility)||event.transparency!==undefined&&!['opaque','transparent'].includes(event.transparency)||event.colorId!==undefined&&(typeof event.colorId!=='string'||!/^\d{1,20}$/.test(event.colorId)))fail();
 for(const key of ['guestsCanInviteOthers','guestsCanModify','guestsCanSeeOtherGuests','anyoneCanAddSelf'])if(event[key]!==undefined&&typeof event[key]!=='boolean')fail();
 if(Object.hasOwn(event,'start')!==Object.hasOwn(event,'end'))fail();for(const key of ['start','end'])if(event[key]!==undefined){googleExceptionSlot(event[key]);if(event[key].timeZone!==undefined)try{new Intl.DateTimeFormat('en',{timeZone:event[key].timeZone})}catch{fail()}}
 if(event.reminders!==undefined){const value=event.reminders;if(!plain(value)||Object.keys(value).some(key=>!['useDefault','overrides'].includes(key))||typeof value.useDefault!=='boolean'||value.overrides!==undefined&&(!Array.isArray(value.overrides)||value.overrides.length>5||value.useDefault&&value.overrides.length||value.overrides.some(item=>!plain(item)||Object.keys(item).some(key=>!['method','minutes'].includes(key))||!['email','popup'].includes(item.method)||!Number.isSafeInteger(item.minutes)||item.minutes<0||item.minutes>40320)))fail()}
}
export async function readGoogleSplitExceptions({master,selected,context,request,authorize,signal,validateSelected=true}={}){
 const current=()=>{signal?.throwIfAborted();if(context?.assertCurrent?.()!==true)fail('Die Kalenderverbindung wurde geändert. Öffnen Sie die Serie erneut.')};
 const allow=(event,unknownPrivate=false)=>{current();const answer=authorize?.({event,private:unknownPrivate||['private','confidential'].includes(event?.visibility),unknownHistory:unknownPrivate});if(answer!==true){answer?.catch?.(()=>{});fail('Die erforderliche Freigabe für private oder unbekannte Serienausnahmen fehlt.')}};
 if(!plain(master)||!safe(master.id)||!safe(master.iCalUID)||!etag(master.etag)||master.status!=='confirmed'||!safe(context?.source?.providerId)||typeof request!=='function'||!plain(selected)||selected.recurringEventId!==master.id||selected.iCalUID!==master.iCalUID||!etag(selected.etag)||!['confirmed','tentative'].includes(selected.status))fail();
 const boundary=googleExceptionSlot(selected.originalStartTime),base='https://www.googleapis.com/calendar/v3/calendars/'+encodeURIComponent(context.source.providerId)+'/events';
 let bytes=0;
 async function load(address,allowGone=false){current();const response=await request(address,{method:'GET',redirect:'error',signal});current();if(allowGone&&[404,410].includes(response?.status)&&!response.redirected){await response.body?.cancel?.().catch(()=>{});return null}if(response?.status!==200||response.redirected){await response?.body?.cancel?.().catch(()=>{});fail('Die vollständige Serieninventur ist beim Anbieter nicht verfügbar.')}const value=await readJson(response,500000);current();bytes+=Buffer.byteLength(JSON.stringify(value));if(bytes>16*1024*1024||!plain(value)||value.error!==undefined)fail();return value}
 const ids=new Set(),tokens=new Set(),relevant=[],metadata=[];let token,completed=false,seenMaster=false;
 allow(master);
 for(let page=0;page<64;page++){
  const url=new URL(base);for(const [key,value]of Object.entries({singleEvents:'false',showDeleted:'true',maxResults:'250',fields:metaFields}))url.searchParams.set(key,value);if(token!==undefined)url.searchParams.set('pageToken',token);
  const data=await load(url.href);if(data.items!==undefined&&!Array.isArray(data.items)||data.items?.length>1000)fail();allow(master);
  for(const item of data.items||[]){
   if(!plain(item)||!safe(item.id)||ids.has(item.id)||ids.size>=20000)fail();ids.add(item.id);
   if(item.id===master.id){if(seenMaster||item.etag!==master.etag||item.iCalUID!==master.iCalUID||item.status!=='confirmed'||item.recurringEventId!==undefined)fail();seenMaster=true;metadata.push(item);continue}
   if(item.recurringEventId!==master.id)continue;
   if(relevant.length>=200||!['confirmed','tentative','cancelled'].includes(item.status))fail();
   const slot=googleExceptionSlot(item.originalStartTime);if(slot.type!==boundary.type||item.iCalUID!==undefined&&item.iCalUID!==master.iCalUID)fail();relevant.push(item);metadata.push(item);
  }
  if(data.nextPageToken===undefined){completed=true;break}if(!safe(data.nextPageToken)||tokens.has(data.nextPageToken))fail('Die Serieninventur enthält einen wiederholten Seitenzeiger.');tokens.add(data.nextPageToken);token=data.nextPageToken;
 }
 if(!completed||!seenMaster)fail();
 const slots=new Set(),exceptions=[];let archiveBytes=0;
 for(const item of relevant){
  const slot=googleExceptionSlot(item.originalStartTime);if(slots.has(slot.key))fail('Mehrere Serienausnahmen beanspruchen denselben ursprünglichen Termin.');slots.add(slot.key);
  let raw,completeness;
  if(item.status==='cancelled'){
   // No ETag/UID/visibility inheritance: the minimal documented identity is
   // separate from a fully readable event. Unknown history needs private grant.
   allow(item,true);const detail=await load(base+'/'+encodeURIComponent(item.id),true);allow(item,true);
   if(detail&&(detail.id!==item.id||detail.status!=='cancelled'||detail.recurringEventId!==master.id||googleSeriesHash(detail.originalStartTime)!==googleSeriesHash(item.originalStartTime)||detail.iCalUID!==undefined&&detail.iCalUID!==master.iCalUID||item.etag!==undefined&&detail.etag!==item.etag))fail('Die Löschidentität wurde während der Inventur geändert.');
   raw=structuredClone(detail||item);if(['attendees','attendeesOmitted','conferenceData','attachments','extendedProperties'].some(key=>raw[key]!==undefined)||Object.keys(raw).some(key=>!readableKeys.has(key)))fail('Diese gelöschte Ausnahme enthält nicht unterstützte Teilnehmer- oder Zusatzdaten.');completeness='cancellationIdentity';
  }else{
   allow(master);raw=await load(base+'/'+encodeURIComponent(item.id));
   if(raw.id!==item.id||raw.recurringEventId!==master.id||raw.iCalUID!==master.iCalUID||raw.status!==item.status||!etag(raw.etag)||item.etag!==raw.etag||googleSeriesHash(raw.originalStartTime)!==googleSeriesHash(item.originalStartTime))fail('Eine Serienausnahme wurde während der Inventur geändert.');
   allow(raw);
   if(Object.keys(raw).some(key=>!readableKeys.has(key))||raw.eventType!==undefined&&raw.eventType!=='default'||raw.endTimeUnspecified===true||!plain(raw.start)||!plain(raw.end)||raw.organizer?.self!==true||raw.organizer.email!==(context.source.providerId==='primary'?context.accountEmail:context.source.providerId))fail('Diese Ausnahme enthält nicht vollständig unterstützte Inhalte oder eine fremde Organisatorbindung.');
   const start=googleExceptionSlot(raw.start),end=googleExceptionSlot(raw.end);if(start.type!==slot.type||end.type!==slot.type||end.value<=start.value)fail();completeness='effectiveSnapshot';
  }
  validateGoogleExceptionValues(raw);if(raw.originalStartTime?.timeZone!==undefined&&raw.originalStartTime.timeZone!==master.start?.timeZone)fail();archiveBytes+=Buffer.byteLength(JSON.stringify(raw));if(archiveBytes>4*1024*1024)fail('Die vollständigen Ausnahmeinhalte überschreiten die sichere Archivgröße.');
  exceptions.push({oldId:item.id,oldParent:master.id,original:structuredClone(item.originalStartTime),slot,partition:slot.value<boundary.value?'prefix':'tail',status:item.status,completeness,unknownHistory:completeness==='cancellationIdentity',raw,hash:googleSeriesHash(raw)});
 }
 const chosen=exceptions.find(row=>row.oldId===selected.id);if(validateSelected&&chosen&&(chosen.hash!==googleSeriesHash(selected)))fail('Das ausgewählte Vorkommen wurde geändert.');
 if(validateSelected&&!chosen){
  if(selected.status!=='confirmed'||Object.keys(selected).some(key=>!readableKeys.has(key)))fail('Das gewählte Vorkommen enthält eine nicht inventarisierte Ausnahme.');
  for(const key of ['summary','description','location','visibility','transparency','colorId','reminders','guestsCanInviteOthers','guestsCanModify','guestsCanSeeOtherGuests','anyoneCanAddSelf'])if(Object.hasOwn(selected,key)&&googleSeriesHash(selected[key])!==googleSeriesHash(master[key]??(['summary','description','location'].includes(key)?'':key==='visibility'?'default':key==='transparency'?'opaque':null)))fail('Die effektiven Angaben des gewählten Vorkommens sind nicht durch die Serieninventur belegt.');
 }
 current();allow(master);for(const item of exceptions)allow(item.raw,item.unknownHistory);exceptions.sort((a,b)=>a.slot.value<b.slot.value?-1:a.slot.value>b.slot.value?1:a.oldId.localeCompare(b.oldId));
 return {boundary,exceptions,requiresUnknownHistoryAcknowledgement:exceptions.some(row=>row.unknownHistory),inventoryHash:googleSeriesHash(metadata.sort((a,b)=>a.id.localeCompare(b.id))),snapshotHash:googleSeriesHash(exceptions),providerFutureComplete:false};
}
