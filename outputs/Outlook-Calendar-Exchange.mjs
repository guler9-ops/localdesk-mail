import {createConfirmedCopies} from './Outlook-Calendar-Confirmed-Copies.mjs';
import {unboundedSerializationAuthority} from './Outlook-Calendar-Serialization-Authority.mjs';
export class CalendarICSUnsupported extends Error {}
const own=(o,k)=>Object.hasOwn(o,k),fail=m=>{throw new CalendarICSUnsupported(m)},DAY=86400000,LAST='2100-12-31',days=['SU','MO','TU','WE','TH','FR','SA'];
const validStamp=value=>{if(typeof value!=='string'||!/^\d{8}T\d{6}Z$/.test(value))return false;const iso=value.replace(/^(\d{4})(\d\d)(\d\d)T(\d\d)(\d\d)(\d\d)Z$/,'$1-$2-$3T$4:$5:$6.000Z'),at=Date.parse(iso);return Number.isFinite(at)&&new Date(at).toISOString()===iso};
const utc=ms=>new Date(ms).toISOString().replace(/[-:]|\.\d{3}/g,''),wall=value=>value.replace(/[-:]/g,'');
const unfold=text=>text.replace(/\r\n[ \t]/g,'').replace(/\r\n/g,'\n').split('\n').filter(Boolean),name=line=>line.split(/[;:]/,1)[0];
const freeze=o=>{if(o&&typeof o==='object'){for(const x of Object.values(o))freeze(x);Object.freeze(o)}return o};
const shift=(day,n)=>new Date(Date.parse(day+'T00:00:00Z')+n*DAY).toISOString().slice(0,10),bound=r=>['localTimeZone','localStartFold','localEndFold'].some(k=>own(r,k));
function recordJSON(raw){if(typeof raw!=='string')fail('Original JSON required');const r=JSON.parse(raw);if(!r||typeof r!=='object'||Array.isArray(r))fail('Record object required');return r}
function guard(r,localOwnership){
 if(localOwnership!==true||!own(r,'localTimeZone')||!r.time||r.allDay===true||['organizer','externalUid'].some(k=>own(r,k)&&r[k]!=='')||['googleKey','davKey','birthdayContactId','provider','accountId','source','sourceTaskId','sourceMailId','birthday'].some(k=>own(r,k)))fail('Only confirmed owned local timed bindings; no provider/source/birthday flags');
}
export function createBoundCalendarICS({ICAL,timing,engine,membership,callbacks,resource,legacyLines,legacyFile,foldLines,getCurrentParent=null}){
 if(resource.dataId!==engine.dataId||typeof resource.prefix!=='string'||!membership||typeof callbacks?.matchesRecurrence!=='function'||typeof callbacks?.validateRecurrence!=='function'||![legacyLines,legacyFile,foldLines].every(f=>typeof f==='function'))fail('Verified Graph3 resources, nominal membership and original callbacks required');
 const definition=zone=>{const text=resource.definitions[zone];if(typeof text!=='string')fail('Unknown pinned timezone');const lines=unfold(text),from=lines.indexOf('BEGIN:VTIMEZONE'),to=lines.indexOf('END:VTIMEZONE');if(from<0||to<from||lines.filter(x=>x==='BEGIN:VTIMEZONE').length!==1)fail('Incomplete trusted definition');return lines.slice(from,to+1)};
 function alarm(r,occurrences){
  if(r.reminder===''||r.reminder==null)return [];
  if(!['string','number'].includes(typeof r.reminder)||typeof r.reminder==='string'&&!/^-?\d+(?:\.\d+)?$/.test(r.reminder)||r.reminderCalendarDays!==undefined&&!Number.isInteger(r.reminderCalendarDays))fail('Typed numeric alarm lead and integer calendar days required');
  const minutes=Number(r.reminder),days=r.reminderCalendarDays??0,residual=(minutes-days*1440)*60000;
  if(!Number.isFinite(minutes)||Math.abs(minutes)>525600||!Number.isInteger(days)||days<0||days>365||(days&&minutes<days*1440)||!Number.isSafeInteger(residual)||residual%1000)fail('Alarm must be exactly representable in RFC integral seconds; subsecond reminders are unsupported, never rounded');
  for(const occurrence of occurrences){const deadline=timing.deadline(occurrence,{from:r.reminderFromEnd?'end':'start',minutes,calendarDays:days});if(deadline.at%1000)fail('Alarm UTC precision is not representable');}
  const seconds=Math.abs(residual/1000),trigger=days?'-P'+days+'D'+(seconds?'T'+seconds+'S':''):(minutes<0?'':'-')+'PT'+seconds+'S';
  // Keep original text escaping, but never use its rounded alarm timing.
  const old=legacyLines({...r,reminder:'0'},'20000101T000000Z'),description=old.slice(old.indexOf('BEGIN:VALARM')+1,old.indexOf('END:VALARM')).find(x=>x.startsWith('DESCRIPTION:'))||'DESCRIPTION:';
  return ['BEGIN:VALARM','ACTION:DISPLAY',description,'TRIGGER'+(r.reminderFromEnd?';RELATED=END':'')+':'+trigger,'END:VALARM'];
 }
 function ruleText(r,until=null){
  // Same original local pattern mapping, with nominal UTC calendar labels rather than host-zone helpers.
  return 'RRULE:FREQ='+r.repeat.toUpperCase()+(r.repeatInterval>1?';INTERVAL='+r.repeatInterval:'')+
   (r.repeat==='weekly'&&r.repeatDays?.length?';BYDAY='+r.repeatDays.map(day=>days[day]).join(','):'')+
   (r.repeatRelativeGroup?(r.repeat==='yearly'?';BYMONTH='+Number(r.date.slice(5,7)):'')+';BYDAY='+({day:'MO,TU,WE,TH,FR,SA,SU',weekday:'MO,TU,WE,TH,FR',weekend:'SA,SU'}[r.repeatRelativeGroup.type])+';BYSETPOS='+r.repeatRelativeGroup.position:'')+
   (r.repeatMonthWeekday?(r.repeat==='yearly'?';BYMONTH='+Number(r.date.slice(5,7)):'')+';BYDAY='+(r.repeatMonthWeekday==='last'?-1:Math.ceil(Number(r.date.slice(-2))/7))+days[new Date(r.date+'T00:00:00Z').getUTCDay()]:'')+
   (r.repeatMonthEnd?(r.repeat==='yearly'?';BYMONTH='+Number(r.date.slice(5,7)):'')+';BYMONTHDAY=-1':'')+
   (r.repeatCount?';COUNT='+r.repeatCount:r.repeatUntil?';UNTIL='+utc(until):'');
 }
 function finiteOccurrences(r,master,member){
  const series=member.series;if(!series){if(r.excludedDates?.length)fail('Nonseries record cannot carry exclusions');return{items:[timing.occurrence(master,r.date)],omitted:0,rule:null};}
  if(!r.repeatCount&&!r.repeatUntil){
   const authority=unboundedSerializationAuthority(r,engine.dataId),noEx=membership.admit(JSON.stringify({...r,excludedDates:[]})),items=[],rawItems=[];let omitted=0,visits=0;
   for(let day=r.date;day<=LAST&&rawItems.length<8;day=shift(day,1)){
    if(++visits>75000)fail('Bounded unbounded-serialization preview budget');if(!membership.includes(noEx,day))continue;
    const startAt=day===r.date?master.start.instant:engine.choices(r.localTimeZone,day+'T'+r.time+':00')[0],endAt=master.durationMs===null?null:startAt+master.durationMs;if(endAt!==null&&(endAt<engine.coverage.from||endAt>=engine.coverage.until))break;const occurrence=timing.occurrence(master,day);if(occurrence.kind!=='occurrence')fail('Preview membership/timing disagreement');rawItems.push(occurrence);if(membership.includes(member,day))items.push(occurrence);
   }
   const validExcluded=(r.excludedDates||[]).filter(day=>membership.includes(noEx,day));return{items,rawItems,omitted:null,rule:ruleText(r),authority,validExcluded};
  }
  const noEx={...r,excludedDates:[]},token=membership.admit(JSON.stringify(noEx)),items=[],rawItems=[];let omitted=0,complete=false,visits=0;
  for(let day=r.date;day<=LAST;day=shift(day,1)){
   if(++visits>75000)fail('Finite source-day enumeration budget');
   if(r.repeatUntil&&day>r.repeatUntil){complete=true;break;}
   const distance=(Date.parse(day+'T00:00:00Z')-Date.parse(r.date+'T00:00:00Z'))/DAY;
   if(callbacks.matchesRecurrence({...r,repeatCount:0,excludedDates:[]},day,distance)&&!engine.choices(r.localTimeZone,day+'T'+r.time+':00').length)omitted++;
   if(!membership.includes(token,day))continue;
   const occurrence=timing.occurrence(master,day);if(occurrence.kind!=='occurrence')fail('Membership/timing disagreement');rawItems.push(occurrence);if(membership.includes(member,day))items.push(occurrence);
   if(r.repeatCount&&rawItems.length===r.repeatCount){complete=true;break;}
  }
  if(r.repeatUntil===LAST)complete=true;if(!complete||!rawItems.length)fail('Finite recurrence exceeds verified profile');
  const rule=ruleText(r,rawItems.reduce((max,x)=>Math.max(max,x.start.instant),-Infinity));
  return{items,rawItems,omitted,rule};
 }
 function assertSerializedSet(r,rule,properties,expected){
  if(!rule)return;
  const parts=rule.slice(6).split(';'),count=r.repeatCount||null,untilText=parts.find(x=>x.startsWith('UNTIL='))?.slice(6),until=untilText?Date.parse(untilText.replace(/^(\d{4})(\d\d)(\d\d)T(\d\d)(\d\d)(\d\d)Z$/,'$1-$2-$3T$4:$5:$6Z')):null;
  const text=parts.filter(x=>!x.startsWith('COUNT=')&&!x.startsWith('UNTIL=')).join(';'),iterator=ICAL.Recur.fromString(text).iterator(ICAL.Time.fromString(r.date+'T'+r.time+':00')),actual=new Set();let accepted=0,iterations=0;
  while(true){if(++iterations>75000)fail('RFC occurrence enumeration budget');const next=iterator.next();if(!next)break;const day=next.toString().slice(0,10),labels=day+'T'+r.time+':00';if(until!==null&&Date.parse(day+'T00:00:00Z')-86399000>until)break;if(day>LAST)fail('RFC recurrence crosses verified profile');const choices=engine.choices(r.localTimeZone,labels);if(!choices.length)continue;const at=choices[0];if(until!==null&&at>until)continue;actual.add(at);accepted++;if(count&&accepted===count)break;}
  const read=line=>line.slice(line.indexOf(':')+1).split(',');
  for(const p of properties.filter(x=>name(x)==='RDATE'))for(const value of read(p)){if(!value.endsWith('Z'))fail('Only exact UTC replacement RDATE is supported');actual.add(Date.parse(value.replace(/^(\d{4})(\d\d)(\d\d)T(\d\d)(\d\d)(\d\d)Z$/,'$1-$2-$3T$4:$5:$6Z')))}
  for(const p of properties.filter(x=>name(x)==='EXDATE'))for(const value of read(p)){const labels=value.replace(/^(\d{4})(\d\d)(\d\d)T(\d\d)(\d\d)(\d\d)$/,'$1-$2-$3T$4:$5:$6'),choices=engine.choices(r.localTimeZone,labels);if(choices.length)actual.delete(choices[0]);}
  const a=[...actual].sort((a,b)=>a-b),b=expected.map(x=>x.start.instant).sort((a,b)=>a-b);if(JSON.stringify(a)!==JSON.stringify(b))fail('Original membership and serialized RFC occurrence sets differ');
 }
 function parentState(r,raw){
  if(typeof getCurrentParent!=='function')fail('Current owned parent resolver required for a persisted exception');
  const key=freeze({id:r.id,seriesId:r.seriesId,seriesDate:r.seriesDate}),state=getCurrentParent(key);if(!state||state.localOwnership!==true||state.childJSON!==raw)fail('Current child ownership/snapshot is not confirmed');const parent=recordJSON(state.recordJSON);guard(parent,true);
  if(parent.id!==r.seriesId||r.seriesDate===undefined||!parent.excludedDates?.includes(r.seriesDate))fail('Current exception-parent relation mismatch');const relation=membership.admit(JSON.stringify({...parent,excludedDates:[]}));if(!relation.series||!membership.includes(relation,r.seriesDate))fail('Exception source day is not a genuine current parent occurrence');
  const master=timing.admitMaster(JSON.stringify(parent),{localOwnership:true}),original=timing.occurrence(master,r.seriesDate);
  return{parent,original,assertFresh(){const next=getCurrentParent(key);if(!next||next.localOwnership!==true||next.childJSON!==raw||next.recordJSON!==state.recordJSON)fail('Parent/child snapshot changed during export')}};
 }
 function plan(raw,options={}){
  const r=recordJSON(raw);guard(r,options.localOwnership);const child=own(r,'seriesId')||own(r,'seriesDate');
  if(options.mode!==undefined&&!['master','occurrence'].includes(options.mode))fail('Unknown export mode');
  if(child){if(options.mode==='master'||options.sourceDay!==undefined&&options.sourceDay!==r.seriesDate)fail('Exception selection must retain its original source identity');const relation=parentState(r,raw),item=timing.admitMaterialized(raw,{localOwnership:true});if(r.repeat&&r.repeat!=='none')fail('Exception cannot remain a master');return finish(r,item,[item],null,0,relation);}
  const master=timing.admitMaster(raw,{localOwnership:true}),member=membership.admit(raw);let selected;
  if(options.mode!==undefined&&!['master','occurrence'].includes(options.mode))fail('Unknown export mode');
  if(options.mode==='occurrence'||options.sourceDay!==undefined){const day=options.sourceDay===undefined?r.date:options.sourceDay;if(!membership.includes(member,day))fail('Selected source day is not an included occurrence');selected=timing.occurrence(master,day);return finish(r,selected,[selected],null,0,null);}
  const result=finiteOccurrences(r,master,member);return finish(r,timing.occurrence(master,r.date),result.items,result.rule,result.omitted,null,result.rawItems,result.authority,result.validExcluded);
 }
 function finish(r,first,items,rule,omitted,relation,rawItems,authority=null,validExcluded=null){
  if(first.end!==null&&(!Number.isSafeInteger(first.durationMs)||first.durationMs<=0||first.durationMs%1000))fail('Positive second-resolution duration or absent point end required');
  const zone=r.localTimeZone,tzid=resource.prefix+zone,properties=[];
  if(rule)properties.push('DTSTART;TZID='+tzid+':'+wall(first.start.wall));else properties.push('DTSTART:'+utc(first.start.instant));
  if(first.end!==null)properties.push('DURATION:PT'+first.durationMs/1000+'S');properties.push('X-OUTLOOK-LOKAL-IANA-ZONE:'+zone);
  const start=engine.materialize(zone,first.start.instant),end=first.end===null?null:engine.materialize(zone,first.end.instant);if(start.fold)properties.push('X-OUTLOOK-LOKAL-START-FOLD:'+start.fold);if(end?.fold)properties.push('X-OUTLOOK-LOKAL-END-FOLD:'+end.fold);
  if(rule){properties.push(rule);const validSources=new Set((rawItems||items).map(x=>x.sourceDay)),excluded=new Set(validExcluded??(r.excludedDates||[]).filter(day=>validSources.has(day))),choices=engine.choices(zone,first.start.wall),laterFirst=choices.length===2&&first.start.instant===choices[1],exdates=[...excluded].map(day=>day.replaceAll('-','')+'T'+r.time.replace(':','')+'00');if(laterFirst){exdates.push(wall(first.start.wall));if(!excluded.has(r.date))properties.push('RDATE:'+utc(first.start.instant))}if(exdates.length)properties.push('EXDATE;TZID='+tzid+':'+[...new Set(exdates)].sort().join(','));if(!authority)assertSerializedSet(r,rule,properties,items)}
  if(relation)properties.push('RECURRENCE-ID:'+utc(relation.original.start.instant));
  const alarms=alarm(r,rawItems||items),instants=items.map(x=>({sourceDay:x.sourceDay,start:x.start.instant,end:x.end?.instant??null,durationMs:x.durationMs}));return{record:r,zone,properties,alarms,instants,omitted,relation,authority};
 }
 function eventLines(p,stamp){const old=legacyLines(p.record,stamp,p.relation?.parent||null),preserved=[];let inAlarm=false;for(const line of old){if(line==='BEGIN:VALARM'){inAlarm=true;continue}if(inAlarm){if(line==='END:VALARM')inAlarm=false;continue}if(!['DTSTART','DTEND','DURATION','RRULE','RDATE','EXDATE','RECURRENCE-ID'].includes(name(line)))preserved.push(line)}return[preserved[0],...p.properties,...preserved.slice(1,-1),...p.alarms,preserved.at(-1)];}
 function header(name){return ['BEGIN:VCALENDAR','VERSION:2.0','PRODID:-//Outlook Lokal//Bound Calendar Prototype//DE',...(name?unfold(legacyFile([],name)).filter(x=>x.startsWith('X-WR-CALNAME:')):[])]}
 function exportRecord(raw,options={}){
  const value=JSON.parse(raw);if(Array.isArray(value))return exportRecords(raw,options);const r=recordJSON(raw);if(!bound(r))return{text:legacyFile(r,options.name||''),floatingDelegated:true};if(!validStamp(options.stamp))fail('Explicit valid UTC export stamp required');const p=plan(raw,options);p.relation?.assertFresh();const lines=[...header(options.name),...definition(p.zone),...eventLines(p,options.stamp),'END:VCALENDAR'];p.relation?.assertFresh();return{text:foldLines(lines),floatingDelegated:false,instants:p.instants,omitted:p.omitted,properties:p.properties,...(p.authority?{unboundedSerialization:true,instantsAreBoundedPreview:true,serializationAuthority:p.authority}:{} )};
 }
 function floatingChildGuard(r,localOwnership){
  if(localOwnership!==true||bound(r)||['organizer','externalUid'].some(k=>own(r,k)&&r[k]!=='')||['googleKey','davKey','birthdayContactId','provider','accountId','source','sourceTaskId','sourceMailId','birthday'].some(k=>own(r,k)))fail('Only confirmed local floating children; no provider/source/birthday flags');
  if(typeof r.seriesId!=='string'||!r.seriesId.trim()||!own(r,'seriesDate')||r.repeat&&r.repeat!=='none'||r.excludedDates?.length)fail('A floating override must have one source pair and no own recurrence');
  const date=value=>{if(typeof value!=='string'||!/^\d{4}-\d\d-\d\d$/.test(value)||!Number.isFinite(Date.parse(value+'T00:00:00Z'))||new Date(value+'T00:00:00Z').toISOString().slice(0,10)!==value)fail('Strict floating calendar date required');return value};
  date(r.date);date(r.seriesDate);if(r.endDate)date(r.endDate);
  const clock=value=>typeof value==='string'&&/^(?:[01]\d|2[0-3]):[0-5]\d$/.test(value);
  if(r.time){if(r.allDay===true||!clock(r.time)||r.end&&!clock(r.end)||r.end&&(r.endDate||r.date)+'T'+r.end<=r.date+'T'+r.time||!r.end&&r.endDate&&r.endDate!==r.date)fail('Lossless floating wall timing required');}
  else if(r.time!=null&&r.time!==''||r.end||r.endDate&&r.endDate<r.date)fail('Lossless all-day child dates required');
 }
 function floatingEventLines(r,relation,stamp){
  if(r.time&&!r.end&&r.reminderFromEnd&&r.reminder!==''&&r.reminder!=null)fail('A floating timed point has no endpoint for an end-relative alarm');
  const old=legacyLines(r,stamp,relation.parent),result=[];let inAlarm=false;
  for(const line of old){if(line==='BEGIN:VALARM'){inAlarm=true;continue}if(inAlarm){if(line==='END:VALARM')inAlarm=false;continue}if(name(line)!=='RECURRENCE-ID'&&line!=='END:VEVENT')result.push(line);}
  return [...result,'RECURRENCE-ID:'+utc(relation.original.start.instant),...alarm(r,[]),'END:VEVENT'];
 }
 function exportRecords(raw,options={}){
  if(options.mode!==undefined||options.sourceDay!==undefined)fail('Collection export requires complete records, not one source-day selection');
  const records=JSON.parse(raw);if(!Array.isArray(records)||records.some(r=>!r||typeof r!=='object'||Array.isArray(r)))fail('Record collection required');if(!records.some(bound))return{text:legacyFile(records,options.name||''),floatingDelegated:true};
  if(!validStamp(options.stamp))fail('Explicit valid UTC export stamp required');
  const byId=new Map(),relations=new Map(),overrides=new Map();
  for(const r of records){if(typeof r.id!=='string'||!r.id||byId.has(r.id))fail('Unique current collection record ids required');byId.set(r.id,r);}
  const mixedFloating=new Set(records.filter(r=>!bound(r)&&bound(byId.get(r.seriesId)||{})));
  for(const r of mixedFloating)floatingChildGuard(r,options.localOwnership);
  for(const r of records.filter(r=>mixedFloating.has(r)||bound(r)&&(own(r,'seriesId')||own(r,'seriesDate')))){
   if(bound(r))guard(r,options.localOwnership);const relation=parentState(r,JSON.stringify(r));relations.set(r,relation);
   if(byId.has(relation.parent.id)){
    if(JSON.stringify(byId.get(relation.parent.id))!==JSON.stringify(relation.parent))fail('Included parent differs from current confirmed parent');
    if(!overrides.has(relation.parent.id))overrides.set(relation.parent.id,new Set());const days=overrides.get(relation.parent.id);if(days.has(r.seriesDate))fail('Duplicate exceptions for one source occurrence');days.add(r.seriesDate);
   }
  }
  // Preserve the original complete plain-event/override writer, then interleave its untouched event blocks.
  const plain=records.filter(r=>!bound(r)&&!mixedFloating.has(r)),plainBlocks=[];if(plain.length){let current=null;for(const line of unfold(legacyFile(plain,options.name||''))){if(line==='BEGIN:VEVENT')current=[];if(current)current.push(line);if(line==='END:VEVENT'){plainBlocks.push(current);current=null;}}if(plainBlocks.length!==plain.length)fail('Original plain collection writer did not return one block per record');}
  const zones=new Set(),eventBlocks=[],instants=[],uidOwners=new Map(),authorities=[];let omitted=0,index=0;
  const addBlock=(r,block,group)=>{const uid=block.find(x=>x.startsWith('UID:'));if(!uid)fail('Original writer omitted UID');if(uidOwners.has(uid)&&uidOwners.get(uid)!==group)fail('UID collision across unrelated records');uidOwners.set(uid,group);eventBlocks.push(block)};
  for(const r of records){if(mixedFloating.has(r)){const relation=relations.get(r);addBlock(r,floatingEventLines(r,relation,options.stamp),relation.parent.id);relation.assertFresh();continue}if(!bound(r)){addBlock(r,plainBlocks[index++],r.seriesId&&byId.has(r.seriesId)?r.seriesId:r.id);continue}const days=overrides.get(r.id),copy=days?{...r,excludedDates:r.excludedDates.filter(day=>!days.has(day))}:r,p=plan(JSON.stringify(copy),options);zones.add(p.zone);if(p.authority)authorities.push(p.authority);addBlock(r,eventLines(p,options.stamp),p.relation?.parent.id||r.id);instants.push(...p.instants.filter(item=>!days?.has(item.sourceDay)).map(item=>({...item,recordId:r.id})));omitted+=p.omitted;p.relation?.assertFresh();}
  for(const relation of relations.values())relation.assertFresh();
  const lines=[...header(options.name),...[...zones].sort().flatMap(definition),...eventBlocks.flat(),'END:VCALENDAR'];
  for(const relation of relations.values())relation.assertFresh();return{text:foldLines(lines),floatingDelegated:false,instants,omitted,...(authorities.length?{unboundedSerialization:true,instantsAreBoundedPreview:true,omitted:null,serializationAuthorities:authorities}:{} )};
 }
 const copies=createConfirmedCopies({ICAL,engine,timing,membership,callbacks,resource,fail,createValidationWriter:parentResolver=>createBoundCalendarICS({ICAL,engine,timing,membership,callbacks,resource,legacyLines,legacyFile,foldLines,getCurrentParent:parentResolver})});
 return Object.freeze({exportRecord,exportRecords,...copies});
}
