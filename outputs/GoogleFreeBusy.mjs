import {digest,exact,fail,readJson,requestSignal} from './FreeBusyWire.mjs';
import {canonicalGoogleAttendeeEmail} from './GoogleOperationJournal.mjs';
import {validateGoogleEditChanges} from './GoogleEditJournal.mjs';
const endpoint='https://www.googleapis.com/calendar/v3/freeBusy';
const object=value=>!!value&&typeof value==='object'&&!Array.isArray(value);
function instant(value){try{validateGoogleEditChanges({start:{dateTime:value},end:{dateTime:new Date(Date.parse(value)+1).toISOString()}});return new Date(value).toISOString()}catch{throw fail('Wählen Sie einen gültigen Zeitpunkt mit Zeitzone.','freebusy-range')}}
export function validateGoogleFreeBusyInput(input){
 if(!exact(input,['source','timeMin','timeMax','timeZone','attendees'])||!exact(input.source,['accountId','identity','generation'])||!['accountId','identity','generation'].every(key=>digest(input.source[key])))throw fail('Wählen Sie das aktuelle Verfügbarkeitskonto.','freebusy-source');
 const timeMin=instant(input.timeMin),timeMax=instant(input.timeMax);if(Date.parse(timeMax)<=Date.parse(timeMin)||Date.parse(timeMax)-Date.parse(timeMin)>31*86400000)throw fail('Der Abfragezeitraum muss größer als null und höchstens 31 Tage sein.','freebusy-range');
 if(typeof input.timeZone!=='string'||input.timeZone.length>100)throw fail('Wählen Sie eine gültige Zeitzone.','freebusy-range');try{new Intl.DateTimeFormat('de-DE',{timeZone:input.timeZone}).format()}catch{throw fail('Die Zeitzone ist nicht bekannt.','freebusy-range')}
 if(!Array.isArray(input.attendees)||input.attendees.length<1||input.attendees.length>50)throw fail('Wählen Sie 1 bis 50 einzelne Teilnehmeradressen. Gruppen werden nicht aufgelöst.','freebusy-attendees');
 const attendees=input.attendees.map(canonicalGoogleAttendeeEmail);if(attendees.some(value=>!value)||new Set(attendees.map(value=>value.toLowerCase())).size!==attendees.length)throw fail('Teilnehmeradressen müssen gültig und eindeutig sein.','freebusy-attendees');
 return {...structuredClone(input),timeMin,timeMax,attendees};
}
const knownReasons=new Set(['notFound','internalError','groupTooBig','tooManyCalendarsRequested']);
export function googleFreeBusyResult(data,input){
 if(!object(data)||data.kind!=='calendar#freeBusy'||!object(data.calendars)||!data.timeMin||!data.timeMax||instant(data.timeMin)!==input.timeMin||instant(data.timeMax)!==input.timeMax||data.groups!==undefined&&!object(data.groups))throw fail('Google hat den angeforderten Zeitraum nicht vollständig bestätigt. Alle nicht bestätigten Verfügbarkeiten bleiben unbekannt.','freebusy-coverage');
 const rows=input.attendees.map(id=>{
  const unknown=reason=>({id,status:'unknown',reason});
  if(Object.keys(data.groups||{}).some(key=>key.toLowerCase()===id.toLowerCase()))return unknown('groupUnsupported');
  const calendar=Object.hasOwn(data.calendars,id)?data.calendars[id]:null;
  if(!object(calendar))return unknown('missing');
  if(calendar.errors!==undefined&&(!Array.isArray(calendar.errors)||calendar.errors.length))return unknown(Array.isArray(calendar.errors)&&knownReasons.has(calendar.errors[0]?.reason)?calendar.errors[0].reason:'providerError');
  if(!Array.isArray(calendar.busy)||calendar.busy.length>2000)return unknown('invalid');
  const busy=[];try{for(const interval of calendar.busy){if(!exact(interval,['start','end']))return unknown('invalid');const start=instant(interval.start),end=instant(interval.end);if(Date.parse(end)<=Date.parse(start)||Date.parse(end)<=Date.parse(input.timeMin)||Date.parse(start)>=Date.parse(input.timeMax))return unknown('invalid');busy.push({start:Date.parse(start)<Date.parse(input.timeMin)?input.timeMin:start,end:Date.parse(end)>Date.parse(input.timeMax)?input.timeMax:end})}}catch{return unknown('invalid')}
  busy.sort((a,b)=>a.start.localeCompare(b.start)||a.end.localeCompare(b.end));const merged=[];for(const interval of busy){const prior=merged.at(-1);if(prior&&interval.start<=prior.end){if(interval.end>prior.end)prior.end=interval.end}else merged.push(interval)}
  return {id,status:'known',busy:merged};
 });return {source:input.source,timeMin:input.timeMin,timeMax:input.timeMax,timeZone:input.timeZone,attendees:rows,complete:rows.every(row=>row.status==='known')};
}
export function createGoogleFreeBusy({resolveSource,http=fetch,now=Date.now}){
 if(typeof resolveSource!=='function')throw fail('Die Verfügbarkeitsfreigabe fehlt.','freebusy-config');
 return Object.freeze({async query(value,owner,signal){
  if(!digest(owner))throw fail('Die gekoppelte App ist nicht bestätigt.','freebusy-owner');const input=validateGoogleFreeBusyInput(value),request=requestSignal(signal,20000);
  try{request.signal.throwIfAborted();const context=await resolveSource(input.source,{signal:request.signal});request.signal.throwIfAborted();context.assertCurrent();if(!context.source||['accountId','identity','generation'].some(key=>input.source[key]!==context.source[key]))throw fail('Die Verfügbarkeitsverbindung wurde geändert.','freebusy-source');
   const response=await http(endpoint,{method:'POST',headers:{Authorization:'Bearer '+context.accessToken,'Content-Type':'application/json'},body:JSON.stringify({timeMin:input.timeMin,timeMax:input.timeMax,timeZone:'UTC',groupExpansionMax:0,calendarExpansionMax:50,items:input.attendees.map(id=>({id}))}),redirect:'error',signal:request.signal});request.signal.throwIfAborted();context.assertCurrent();
   if(!response.ok){await response.body?.cancel?.().catch(()=>{});throw fail(response.status===401||response.status===403?'Google hat den Verfügbarkeitszugriff nicht bestätigt. Geben Sie diesen Zugriff ausdrücklich erneut frei; die Teilnehmer bleiben unbekannt.':'Google konnte die Verfügbarkeiten nicht bestätigen. Die Teilnehmer bleiben unbekannt.','freebusy-provider')}
   const data=await readJson(response,500000);request.signal.throwIfAborted();context.assertCurrent();const result=googleFreeBusyResult(data,input);context.assertCurrent();return {...result,queriedAt:now()};
  }finally{request.close()}
 }});
}
