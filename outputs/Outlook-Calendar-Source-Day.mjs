export class SourceDayUnsupported extends Error {}
const own=(o,k)=>Object.hasOwn(o,k),fail=m=>{throw new SourceDayUnsupported(m)},DAY=86400000;
function dateValue(day){
 if(typeof day!=='string'||!/^(?:19\d\d|20\d\d|2100)-\d\d-\d\d$/.test(day))fail('Source day outside verified1900–2100 coverage');
 const at=Date.parse(day+'T00:00:00Z');if(!Number.isSafeInteger(at)||new Date(at).toISOString().slice(0,10)!==day)fail('Invalid source day');return at;
}
function clockValue(clock){if(typeof clock!=='string'||!/^([01]\d|2[0-3]):[0-5]\d$/.test(clock))fail('Strict minute wall clock required');return Number(clock.slice(0,2))*3600000+Number(clock.slice(3))*60000;}
function lowerBound(list,value){let lo=0,hi=list.length;while(lo<hi){const mid=(lo+hi)>>>1;if(list[mid]<value)lo=mid+1;else hi=mid}return lo;}
const deepFreeze=o=>{if(o&&typeof o==='object'){for(const x of Object.values(o))deepFreeze(x);Object.freeze(o)}return o};
export function createSourceDayMembership({engine,ICAL,matchesRecurrence,validateRecurrence}){
 if(!engine||typeof engine.dataId!=='string'||!engine.dataId||!Array.isArray(engine.zoneIds)||!['researchDefinition','offsetAt','choices','resolve'].every(k=>typeof engine[k]==='function')||!ICAL?.Timezone||typeof matchesRecurrence!=='function'||typeof validateRecurrence!=='function')fail('Verified engine/ICAL and original callbacks required');
 const dataId=engine.dataId,zones=new Map(),states=new WeakMap(),tokens=new Map();let zoneCompiles=0,patternCompiles=0;
 const current=()=>{if(engine.dataId!==dataId)fail('Dataset changed; create a new membership factory')};
 function zoneProfile(zone){
  current();if(!engine.zoneIds.includes(zone))fail('Unknown pinned zone');if(zones.has(zone))return zones.get(zone);
  const text=engine.researchDefinition(zone),root=new ICAL.Component(ICAL.parse(text)),parts=root.getAllSubcomponents('vtimezone');if(root.name!=='vcalendar'||parts.length!==1)fail('Invalid pinned timezone definition');
  const parsed=new ICAL.Timezone(parts[0]);parsed._ensureCoverage(2100);if(parsed.expandedUntilYear<2100||parsed.changes.length>=ICAL.Timezone.MAX_CHANGES)fail('Unproved expansion coverage');
  const gaps=[],seen=new Set(),from=engine.coverage?.from,until=engine.coverage?.until;if(from!==Date.UTC(1900,0,1)||until!==Date.UTC(2101,0,1))fail('Unexpected engine coverage');
  for(const c of parsed.changes){
   const dt=new Date(0);dt.setUTCFullYear(c.year,c.month-1,c.day);dt.setUTCHours(c.hour,c.minute,c.second,0);const at=dt.getTime();
   if(!Number.isSafeInteger(at)||!Number.isInteger(c.utcOffset)||!Number.isInteger(c.prevUtcOffset))fail('Invalid runtime boundary');
   if(c.utcOffset<=c.prevUtcOffset)continue;
   if(at<from||at>=until)continue;
   if(at-1000<from)fail('Positive boundary lacks verified before coverage');
   if(engine.offsetAt(zone,at-1000)!==c.prevUtcOffset||engine.offsetAt(zone,at)!==c.utcOffset)fail('Runtime boundary disagrees with verified engine');
   const start=at+c.prevUtcOffset*1000,end=at+c.utcOffset*1000,key=start+':'+end;
   if(!Number.isSafeInteger(start)||!Number.isSafeInteger(end)||start>=end)fail('Invalid positive gap');
   if(!seen.has(key)){seen.add(key);gaps.push({at,start,end,previous:c.prevUtcOffset,next:c.utcOffset})}
  }
  gaps.sort((a,b)=>a.start-b.start);const profile=deepFreeze({zone,dataId,gaps});zones.set(zone,profile);zoneCompiles++;return profile;
 }
 function admit(raw){
  current();if(typeof raw!=='string')fail('Unchanged JSON record required');if(tokens.has(raw))return tokens.get(raw);
  const record=JSON.parse(raw);if(!record||typeof record!=='object'||Array.isArray(record))fail('Record object required');
  if(!own(record,'localTimeZone')){
   if(own(record,'localStartFold')||own(record,'localEndFold'))fail('Fold marker without zone');const token=Object.freeze({kind:'floating-delegated',originalJSON:raw});states.set(token,{floating:true,raw});return token;
  }
  if(typeof record.localTimeZone!=='string'||!engine.zoneIds.includes(record.localTimeZone))fail('Unknown or invalid pinned zone');
  const first=dateValue(record.date),clock=clockValue(record.time);
  if(own(record,'localStartFold')&&!['earlier','later'].includes(record.localStartFold))fail('Invalid explicit start fold marker');
  if(own(record,'localEndFold')&&!['earlier','later'].includes(record.localEndFold))fail('Invalid end fold marker');
  // Membership is not end/duration admission; the frozen timing core owns those.
  engine.resolve(record.localTimeZone,record.date+'T'+record.time+':00',own(record,'localStartFold')?record.localStartFold:undefined);
  if(record.repeatUntil!==undefined&&record.repeatUntil!=='')dateValue(record.repeatUntil);
  if(record.excludedDates!==undefined&&(!Array.isArray(record.excludedDates)||record.excludedDates.some(x=>{dateValue(x);return false})))fail('Invalid exclusion list');
  if(own(record,'repeat')&&typeof record.repeat!=='string'||own(record,'repeatDays')&&!Array.isArray(record.repeatDays)||own(record,'repeatMonthEnd')&&typeof record.repeatMonthEnd!=='boolean'||own(record,'repeatMonthWeekday')&&typeof record.repeatMonthWeekday!=='string')fail('Invalid recurrence field type');
  if(own(record,'repeatCount')&&(!Number.isInteger(record.repeatCount)||record.repeatCount<0||record.repeatCount>2147483647))fail('Invalid recurrence count');
  if(own(record,'repeatInterval')&&(!Number.isInteger(record.repeatInterval)||record.repeatInterval<1||record.repeatInterval>2147483647))fail('Invalid recurrence interval');
  const single=!record.repeat||record.repeat==='none';
  if(!single){
   const input={...record};if(input.repeatCount===0)delete input.repeatCount;if(input.repeatUntil==='')delete input.repeatUntil;validateRecurrence(input,record.date,record.date);
  }else if(record.repeatCount||record.repeatUntil||record.repeatDays?.length||record.repeatMonthEnd||record.repeatMonthWeekday||record.repeatRelativeGroup)fail('Nonseries record has recurrence constraints');
  const noCount={...record,repeatCount:0,excludedDates:[]},gapDays=new Set(),profile=single?null:zoneProfile(record.localTimeZone);
  for(const gap of profile?.gaps||[]){
   for(let base=Math.floor(gap.start/DAY)*DAY;base<gap.end;base+=DAY){
    const nominal=base+clock;if(nominal<gap.start||nominal>=gap.end)continue;const day=new Date(base).toISOString().slice(0,10);
    if(day<record.date||day>='2101-01-01'||day<'1900-01-01'||record.repeatUntil&&day>record.repeatUntil||single)continue;
    const offset=(base-first)/DAY;if(offset===0)fail('Explicit DTSTART is in generated gap');
    if(!matchesRecurrence(noCount,day,offset))continue;
    if(engine.choices(record.localTimeZone,day+'T'+record.time+':00').length!==0)fail('Compiled gap is not an actual pinned gap');gapDays.add(day);
   }
  }
  const token=Object.freeze({kind:'bound-source-day-membership',dataId,series:!single,sourceDate:record.date,zone:record.localTimeZone});states.set(token,{record,raw,first,clock,single,gapDays:[...gapDays].sort()});tokens.set(raw,token);patternCompiles++;
  if(tokens.size>512)tokens.delete(tokens.keys().next().value);return token;
 }
 function includes(token,day){
  current();const state=states.get(token);if(!state)fail('Foreign membership token');if(state.floating)return Object.freeze({kind:'floating-delegated',originalJSON:state.raw});
  const at=dateValue(day),{record}=state;if(at<state.first||record.repeatUntil&&day>record.repeatUntil)return false;
  if(day===record.date)return !record.excludedDates?.includes(day);
  if(state.single)return false;
  const skipped=lowerBound(state.gapDays,day);if(state.gapDays[skipped]===day)return false;
  const adjusted={...record,repeatCount:record.repeatCount?record.repeatCount+skipped:0};
  if(!matchesRecurrence(adjusted,day,(at-state.first)/DAY))return false;
  if(engine.choices(record.localTimeZone,day+'T'+record.time+':00').length===0)fail('Uncompiled gap contradicts admitted profile');
  return !record.excludedDates?.includes(day);
 }
 const protect=fn=>(...args)=>{try{return fn(...args)}catch(error){if(error instanceof SourceDayUnsupported)throw error;throw new SourceDayUnsupported(error?.message||'Unsupported recurrence source')}};
 return Object.freeze({admit:protect(admit),includes:protect(includes),inspectZone:protect(zoneProfile),stats:()=>Object.freeze({dataId,zoneCompiles,patternCompiles,cachedPatterns:tokens.size,cachedZones:zones.size})});
}
