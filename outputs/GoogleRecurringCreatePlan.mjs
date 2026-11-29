import {validateGoogleOperationEvent,googleOperationAttendees,canonicalGoogleAttendeeEmail} from './GoogleOperationJournal.mjs';
import {googleSeriesHash} from './GoogleSeriesPlan.mjs';
import {googleSeriesTimingChoices} from './GoogleSeriesTimingPlan.mjs';
import {calendarRelativeGroupDay} from './CalendarRelativeGroups.mjs';
const plain=value=>!!value&&typeof value==='object'&&!Array.isArray(value)&&Object.getPrototypeOf(value)===Object.prototype;
const exact=(value,keys)=>plain(value)&&Object.keys(value).every(key=>keys.includes(key));
const fail=message=>{throw Error(message||'Die Wiederholung ist nicht eindeutig bestätigt. Prüfen Sie Muster, Starttag und Endart.')};
const integer=value=>Number.isInteger(value)&&value>=1&&value<=2147483647;
const frequencies={daily:'DAILY',weekly:'WEEKLY',monthly:'MONTHLY',yearly:'YEARLY'},weekdays=['SU','MO','TU','WE','TH','FR','SA'],formatters=new Map(),dayEnds=new Map();
function formatter(zone){if(typeof zone!=='string'||zone.length>100)fail('Wählen Sie eine gültige IANA-Terminzone.');try{if(!formatters.has(zone))formatters.set(zone,new Intl.DateTimeFormat('en-CA',{timeZone:zone,year:'numeric',month:'2-digit',day:'2-digit',hour:'2-digit',minute:'2-digit',second:'2-digit',hourCycle:'h23'}));return formatters.get(zone)}catch{fail('Wählen Sie eine gültige IANA-Terminzone.')}}
function wall(stamp,zone){const p=Object.fromEntries(formatter(zone).formatToParts(new Date(stamp)).filter(p=>p.type!=='literal').map(p=>[p.type,p.value]));return p.year.padStart(4,'0')+'-'+p.month+'-'+p.day+'T'+p.hour+':'+p.minute+':'+p.second}
export function validGoogleRecurringDay(day){return typeof day==='string'&&/^(?!0000)\d{4}-\d\d-\d\d$/.test(day)&&Number.isFinite(Date.parse(day+'T00:00:00Z'))&&new Date(Date.parse(day+'T00:00:00Z')).toISOString().slice(0,10)===day}
// Search real UTC seconds backwards. This deliberately does not assume a
// 24-hour local day, a monotonic local date, minute-aligned historic offsets,
// or that local midnight/23:59:59 exists. IANA offsets fit inside +/-24h.
// At most 259200 seconds are inspected; no recurrence expansion is involved.
export function lastGoogleRecurringDayInstant(day,zone){
 if(!validGoogleRecurringDay(day))fail('Das Serienenddatum ist ungültig.');formatter(zone);const key=zone+'|'+day;if(dayEnds.has(key))return dayEnds.get(key);const naive=Date.parse(day+'T00:00:00Z'),last=naive+2*86400000-1000,first=naive-86400000;
 for(let stamp=last;stamp>=first;stamp-=1000)if(wall(stamp,zone).slice(0,10)===day){const result=new Date(stamp).toISOString();if(!/^\d{4}-/.test(result))fail('Das UTC-Ende liegt außerhalb des unterstützten Datumsformats.');if(dayEnds.size>=256)dayEnds.delete(dayEnds.keys().next().value);dayEnds.set(key,result.replace('.000Z','Z'));return dayEnds.get(key)}
 fail('Der gewählte Kalendertag existiert in dieser IANA-Zone nicht. Wählen Sie einen anderen Endtag.');
}
function ordinal(day){return Math.ceil(Number(day.slice(-2))/7)}
function lastWeekday(day){return new Date(Date.parse(day+'T00:00:00Z')+7*86400000).toISOString().slice(0,7)!==day.slice(0,7)}
function lastMonthDay(day){return new Date(Date.parse(day+'T00:00:00Z')+86400000).toISOString().slice(0,7)!==day.slice(0,7)}
function eventParts(event){
 validateGoogleOperationEvent(event);const dateOnly=event.start.date!==undefined;
 if(dateOnly){if(!validGoogleRecurringDay(event.start.date)||!validGoogleRecurringDay(event.end.date)||event.start.timeZone!==undefined||event.end.timeZone!==undefined)fail('Ganztägige Serien benötigen reine Kalenderdaten mit exklusivem Enddatum.');return {day:event.start.date,allDay:true}}
 const zone=event.start.timeZone;if(!zone||zone!==event.end.timeZone)fail('Eine Google-Serie benötigt dieselbe ausdrückliche IANA-Zone für Beginn und Ende.');formatter(zone);
 for(const endpoint of [event.start,event.end]){const precision=endpoint.dateTime.match(/\.(\d+)(?:Z|[+-]\d\d:\d\d)$/)?.[1];if(precision&&/[1-9]/.test(precision))fail('Für neue Google-Serien wählen Sie bitte ganze Sekunden. Bruchteile werden nicht still gerundet; die Wiederholungsgrenze verwendet RFC-Sekunden.');const stamp=Date.parse(endpoint.dateTime),local=wall(stamp,zone),fraction=((stamp%1000)+1000)%1000;if(!validGoogleRecurringDay(local.slice(0,10))||!googleSeriesTimingChoices(local,zone).some(choice=>choice.instant+fraction===stamp))fail('Die erste Uhrzeit passt nicht zu ihrer IANA-Zone. Eine nicht vorhandene Uhrzeit wird nicht verschoben.');}
 return {day:wall(Date.parse(event.start.dateTime),zone).slice(0,10),allDay:false,zone};
}
export function serializeGoogleRecurringWizard(wizard,parts){
 if(!exact(wizard,['frequency','interval','weekdays','monthPattern','relativeGroup','end'])||!Object.hasOwn(frequencies,wizard.frequency)||!integer(wizard.interval)||!Array.isArray(wizard.weekdays)||wizard.weekdays.length>7||new Set(wizard.weekdays).size!==wizard.weekdays.length||wizard.weekdays.some(day=>!Number.isInteger(day)||day<0||day>6)||!['date','monthEnd','ordinal','last','relativeGroup'].includes(wizard.monthPattern)||!validGoogleRecurringDay(parts.day))fail();
 const day=parts.day,dayNumber=Number(day.slice(-2)),weekday=new Date(day+'T00:00:00Z').getUTCDay(),monthly=['monthly','yearly'].includes(wizard.frequency);
 if(wizard.frequency!=='weekly'&&wizard.weekdays.length||!monthly&&wizard.monthPattern!=='date'||wizard.frequency==='weekly'&&wizard.weekdays.length&&!wizard.weekdays.includes(weekday))fail('Wählen Sie eine zum ersten Serientag passende Wiederholung.');
 const pattern=wizard.monthPattern;if(monthly&&(pattern==='monthEnd'&&!lastMonthDay(day)||pattern==='ordinal'&&ordinal(day)>4||pattern==='last'&&!lastWeekday(day)))fail('Monatsende und ordinaler beziehungsweise letzter Wochentag müssen zum Startdatum passen.');
 if(pattern==='relativeGroup'?(!monthly||calendarRelativeGroupDay(day.slice(0,7),wizard.relativeGroup)!==day):wizard.relativeGroup!==undefined)fail('Die relative Monatsgruppe muss zum Beginn passen. Es wird kein Datum verschoben.');
 let rule='RRULE:FREQ='+frequencies[wizard.frequency]+';INTERVAL='+wizard.interval;
 if(wizard.frequency==='weekly')rule+=';WKST=MO;BYDAY='+(wizard.weekdays.length?[...wizard.weekdays].sort((a,b)=>(a+6)%7-(b+6)%7):[weekday]).map(day=>weekdays[day]).join(',');
 if(wizard.frequency==='yearly')rule+=';BYMONTH='+Number(day.slice(5,7));
 if(monthly)rule+=pattern==='relativeGroup'?';BYDAY='+({day:'MO,TU,WE,TH,FR,SA,SU',weekday:'MO,TU,WE,TH,FR',weekend:'SA,SU'}[wizard.relativeGroup.type])+';BYSETPOS='+wizard.relativeGroup.position:pattern==='date'?';BYMONTHDAY='+dayNumber:pattern==='monthEnd'?';BYMONTHDAY=-1':';BYDAY='+(pattern==='last'?-1:ordinal(day))+weekdays[weekday];
 const end=wizard.end;if(!plain(end))fail('Wählen Sie eine eindeutige Endart.');
 if(end.type==='none'){if(!exact(end,['type']))fail()}
 else if(end.type==='count'){if(!exact(end,['type','count'])||!integer(end.count))fail('Die Terminanzahl muss eine positive ganze Zahl sein.');rule+=';COUNT='+end.count}
 else if(end.type==='date'){if(!exact(end,['type','date'])||!validGoogleRecurringDay(end.date)||end.date<day)fail('Das Serienenddatum muss am oder nach dem ersten Serientag liegen.');rule+=';UNTIL='+(parts.allDay?end.date.replaceAll('-',''):lastGoogleRecurringDayInstant(end.date,parts.zone).replaceAll('-','').replaceAll(':',''))}
 else fail('Wählen Sie ohne Ende, Terminanzahl oder Enddatum.');return [rule];
}
export function prepareGoogleRecurringCreate(event,wizard){
 const parts=eventParts(event),recurrence=serializeGoogleRecurringWizard(wizard,parts),payload=structuredClone(event);if(payload.attendees)payload.attendees=googleOperationAttendees(payload.attendees);payload.recurrence=recurrence;
 if(Buffer.byteLength(JSON.stringify({payload,wizard}))>60000)fail('Die Serienangaben sind zu groß. Kürzen Sie bewusst Notizen oder Teilnehmerliste; es wird nichts still weggelassen.');
 return {payload,wizard:structuredClone(wizard),parts,calculation:{v:1,tzVersion:process.versions.tz||'unknown',icuVersion:process.versions.icu||'unknown'},semanticHash:googleRecurringSemanticHash(payload),effects:{series:true,private:payload.visibility==='private',attendeeCount:payload.attendees?.length||0,attendeesUnknown:false,unbounded:wizard.end.type==='none',providerInstancesObserved:false}};
}
// Historical intents retain the original resolved day and UTC cutoff. A read
// must never recalculate them against newer TZDB rules or expand the future.
export function validateStoredGoogleRecurringCreate(payload,wizard,parts,calculation){
 if(!plain(payload)||!Array.isArray(payload.recurrence)||payload.recurrence.length!==1||!exact(parts,['day','allDay','zone'])||!validGoogleRecurringDay(parts.day)||typeof parts.allDay!=='boolean'||!exact(calculation,['v','tzVersion','icuVersion'])||calculation.v!==1||!['tzVersion','icuVersion'].every(key=>typeof calculation[key]==='string'&&/^[A-Za-z0-9._-]{1,100}$/.test(calculation[key])))fail('Die ursprüngliche Serienberechnung ist nicht vollständig gespeichert.');
 const {recurrence,...base}=payload;validateGoogleOperationEvent(base);
 if(parts.allDay){if(payload.start.date!==parts.day||parts.zone!==undefined||payload.end.date===undefined)fail()}
 else{if(!parts.zone||parts.zone!==payload.start.timeZone||parts.zone!==payload.end.timeZone||!payload.start.dateTime)fail();for(const endpoint of [payload.start,payload.end])if(/[1-9]/.test(endpoint.dateTime.match(/\.(\d+)(?:Z|[+-]\d\d:\d\d)$/)?.[1]||''))fail();const first=Date.parse(parts.day+'T00:00:00Z'),stamp=Date.parse(payload.start.dateTime);if(stamp<first-86400000||stamp>=first+2*86400000)fail()}
 let expected;
 if(wizard?.end?.type==='date'&&!parts.allDay){
  if(!exact(wizard.end,['type','date'])||!validGoogleRecurringDay(wizard.end.date)||wizard.end.date<parts.day)fail();const prefix=serializeGoogleRecurringWizard({...wizard,end:{type:'none'}},parts)[0],actual=recurrence[0];if(typeof actual!=='string'||!actual.startsWith(prefix+';UNTIL='))fail();const cutoff=actual.slice(prefix.length+7);if(!/^\d{8}T\d{6}Z$/.test(cutoff))fail();const date=cutoff.slice(0,4)+'-'+cutoff.slice(4,6)+'-'+cutoff.slice(6,8),iso=date+'T'+cutoff.slice(9,11)+':'+cutoff.slice(11,13)+':'+cutoff.slice(13,15)+'Z',stamp=Date.parse(iso),endDay=Date.parse(wizard.end.date+'T00:00:00Z');if(!validGoogleRecurringDay(date)||!Number.isFinite(stamp)||new Date(stamp).toISOString().replace('.000Z','Z')!==iso||stamp<endDay-86400000||stamp>=endDay+2*86400000)fail();expected=[prefix+';UNTIL='+cutoff];
 }else expected=serializeGoogleRecurringWizard(wizard,parts);
 if(googleSeriesHash(recurrence)!==googleSeriesHash(expected))fail('Die gespeicherte Regel passt nicht zum ursprünglichen Assistenten.');
 return {effects:{series:true,private:payload.visibility==='private',attendeeCount:payload.attendees?.length||0,attendeesUnknown:false,unbounded:wizard.end.type==='none',providerInstancesObserved:false}};
}
function instantKey(value){const match=typeof value==='string'&&value.match(/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.(\d+))?(?:Z|[+-]\d\d:\d\d)$/),stamp=Date.parse(value);if(!match||!Number.isFinite(stamp))fail('Die genaue Terminzeit ist nicht lesbar.');return Math.floor(stamp/1000)+'|'+(match[1]||'').replace(/0+$/,'')}
export function googleRecurringSemanticHash(payload){return googleSeriesHash({...payload,description:payload.description??'',location:payload.location??'',attendees:(payload.attendees||[]).map(item=>({email:item.email.toLowerCase(),optional:item.optional})).sort((a,b)=>a.email<b.email?-1:a.email>b.email?1:0),...Object.fromEntries(['start','end'].map(key=>[key,payload[key].date?{date:payload[key].date}:{dateTime:instantKey(payload[key].dateTime),timeZone:payload[key].timeZone}]))})}
export function googleRecurringCreateObserved(event,row){
 try{
  if(!plain(event)||event.id!==row.source.eventId||event.status!=='confirmed'||typeof event.etag!=='string'||!/^"[\x21\x23-\x7e]{1,254}"$/.test(event.etag)||event.recurringEventId!==undefined||event.originalStartTime!==undefined||event.eventType!==undefined&&event.eventType!=='default'||event.locked===true||event.attendeesOmitted===true||!Array.isArray(event.recurrence)||event.recurrence.length!==1||!row.expectedOrganizer||event.organizer?.self!==true||canonicalGoogleAttendeeEmail(event.organizer.email).toLowerCase()!==row.expectedOrganizer.toLowerCase())return false;
  validateGoogleOperationEvent({summary:event.summary??'',description:event.description??'',location:event.location??'',visibility:['private','confidential'].includes(event.visibility)?'private':'default',start:event.start,end:event.end});
  // Exact rule comparison is deliberately conservative: an unexplained
  // provider-normalized rule is not silently treated as the requested rule.
  const wanted=row.payload;if(googleSeriesHash(event.recurrence)!==googleSeriesHash(wanted.recurrence)||(['private','confidential'].includes(event.visibility))!==(wanted.visibility==='private'))return false;
  for(const key of ['summary','description','location'])if((event[key]??'')!==(wanted[key]??''))return false;
  for(const key of ['start','end']){const a=event[key],b=wanted[key];if(!a||!b)return false;if(b.date?a.date!==b.date:!a.dateTime||instantKey(a.dateTime)!==instantKey(b.dateTime)||a.timeZone!==b.timeZone)return false}
  const guests=new Map((wanted.attendees||[]).map(item=>[item.email.toLowerCase(),item.optional])),seen=new Set();if(event.attendees!==undefined&&!Array.isArray(event.attendees))return false;
  for(const item of event.attendees||[]){const email=canonicalGoogleAttendeeEmail(item?.email).toLowerCase();if(!email||seen.has(email)||item.optional!==undefined&&typeof item.optional!=='boolean')return false;seen.add(email);if(!guests.has(email)){if(item.organizer===true&&email===row.expectedOrganizer.toLowerCase())continue;return false}if(guests.get(email)!==(item.optional===true))return false;guests.delete(email)}return guests.size===0;
 }catch{return false}
}
