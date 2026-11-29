// Owned adapter prototype for the acquired, isolated ICAL runtime and generated data.
// No host timezone, Date parsing, Intl rules or imported event objects are authorities.
export class Unsupported extends Error {}
const FROM=Date.UTC(1900,0,1),UNTIL=Date.UTC(2101,0,1);
const fail=message=>{throw new Unsupported(message)};
const wallPattern=/^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})$/;
function stamp(d){return [d.getUTCFullYear(),'-',String(d.getUTCMonth()+1).padStart(2,'0'),'-',String(d.getUTCDate()).padStart(2,'0'),'T',String(d.getUTCHours()).padStart(2,'0'),':',String(d.getUTCMinutes()).padStart(2,'0'),':',String(d.getUTCSeconds()).padStart(2,'0')].join('')}
function wallEpoch(wall){
 if(typeof wall!=='string'||!wallPattern.test(wall))fail('Strict wall time required');
 const [,y,m,d,h,n,s]=wall.match(wallPattern).map(Number),value=Date.UTC(y,m-1,d,h,n,s);
 if(!Number.isFinite(value)||stamp(new Date(value))!==wall)fail('Invalid wall date or clock');
 return value;
}
function assertInstant(instant){if(!Number.isSafeInteger(instant)||instant%1000!==0||instant<FROM||instant>=UNTIL)fail('Instant outside proved second-resolution coverage')}
/** All arguments are trusted application-resource inputs, never end-user definitions.
 * Caller must verify a frozen manifest and hashes before constructing this prototype.
 * ICAL must be an isolated dedicated module instance: this fixes its expansion seed.
 */
export function createAdapter({ICAL,definitions,dataId,expectedPrefix}){
 if(!ICAL?.Timezone||!ICAL?.Component||!(definitions instanceof Map)||typeof dataId!=='string'||!dataId||typeof expectedPrefix!=='string'||!expectedPrefix)fail('Verified resource inputs required');
 const accepted=new Map(definitions),cache=new Map();
 ICAL.Timezone._minimumExpansionYear=1900;
 function load(id){
  if(typeof id!=='string'||!accepted.has(id))fail('Unknown zone in this data profile');
  if(cache.has(id))return cache.get(id);
  const text=accepted.get(id);if(typeof text!=='string')fail('Definition must be complete decoded text');
  const calendar=new ICAL.Component(ICAL.parse(text)),subs=calendar.getAllSubcomponents();
  if(calendar.name!=='vcalendar'||subs.length!==1||subs[0].name!=='vtimezone')fail('One timezone definition required');
  const component=subs[0];if(component.getFirstPropertyValue('tzid')!==expectedPrefix+id)fail('TZID/profile mismatch');
  const offsets=new Set();for(const c of component.getAllSubcomponents()){
   if(!['standard','daylight'].includes(c.name))fail('Unexpected observance component');
   for(const key of ['tzoffsetfrom','tzoffsetto']){
    const props=c.getAllProperties(key);if(props.length!==1)fail('Exactly one offset per observance required');
    const offset=props[0].getFirstValue().toSeconds();
    if(!Number.isInteger(offset)||Math.abs(offset)>86399)fail('Unsupported offset');offsets.add(offset);
   }
  }
  if(!offsets.size)fail('Missing observances');
  const zone=new ICAL.Timezone({component});
  // Private interface is deliberately pinned to the acquired implementation.
  zone._ensureCoverage(2100);
  if(zone.expandedUntilYear<2100||zone.changes.length>=ICAL.Timezone.MAX_CHANGES)fail('Incomplete timezone expansion');
  const result={zone,offsets:[...offsets],text};cache.set(id,result);return result;
 }
 function offsetAt(id,instant){
  assertInstant(instant);const {zone}=load(id),time=new ICAL.Time();time.fromUnixTime(instant/1000);
  ICAL.Timezone.convert_time(time,ICAL.Timezone.utcTimezone,zone);
  const local=Date.UTC(time.year,time.month-1,time.day,time.hour,time.minute,time.second),offset=(local-instant)/1000;
  if(!Number.isInteger(offset)||Math.abs(offset)>86399)fail('Runtime returned invalid offset');return offset;
 }
 function project(id,instant){const offsetSeconds=offsetAt(id,instant);return Object.freeze({zone:id,dataId,instant,wall:stamp(new Date(instant+offsetSeconds*1000)),offsetSeconds})}
 function choices(id,wall){
  const local=wallEpoch(wall),{offsets}=load(id);
  // Require the complete possible-offset search to fit the admitted interval.
  if(offsets.some(offset=>local-offset*1000<FROM||local-offset*1000>=UNTIL))fail('Wall search crosses coverage boundary');
  const matches=[];for(const offset of offsets){const instant=local-offset*1000;if(offsetAt(id,instant)===offset)matches.push(instant)}
  matches.sort((a,b)=>a-b);const unique=[...new Set(matches)];if(unique.length>2)fail('More than two wall candidates');return Object.freeze(unique);
 }
 function resolve(id,wall,fold){
  if(fold!==undefined&&!['earlier','later'].includes(fold))fail('Invalid fold marker');
  const list=choices(id,wall);if(!list.length)fail('Nonexistent wall time');
  if(fold!==undefined&&list.length!==2)fail('Fold marker on unique wall time');
  return project(id,list[fold==='later'?list.length-1:0]);
 }
 function materialize(id,instant){
  const result=project(id,instant),list=choices(id,result.wall),index=list.indexOf(instant);
  if(index<0)fail('Projection cannot be resolved losslessly');
  return Object.freeze({...result,...(list.length===2?{fold:index===0?'earlier':'later'}:{})});
 }
 function resolveReminderWall(id,wall){
  const local=wallEpoch(wall),list=choices(id,wall);
  if(list.length)return Object.freeze({...project(id,list[0]),requestedWall:wall,policy:list.length===2?'earlier-fold':'unique'});
  const {zone}=load(id),matches=[];
  for(const c of zone.changes){
   if(c.utcOffset<=c.prevUtcOffset)continue;
   const at=Date.UTC(c.year,c.month-1,c.day,c.hour,c.minute,c.second);
   if(local<at+c.prevUtcOffset*1000||local>=at+c.utcOffset*1000)continue;
   if(at<=FROM||at>=UNTIL)fail('Unproved reminder gap boundary');
   if(offsetAt(id,at-1000)!==c.prevUtcOffset||offsetAt(id,at)!==c.utcOffset)fail('Unproved reminder gap offsets');
   const instant=local-c.prevUtcOffset*1000;assertInstant(instant);
   matches.push(Object.freeze({...project(id,instant),requestedWall:wall,policy:'pre-gap-offset',preGapOffsetSeconds:c.prevUtcOffset,transitionInstant:at}));
  }
  if(matches.length!==1)fail('Reminder gap has no unique proved transition');
  return matches[0];
 }
 const wallDaySegmentCache=new Map();
 function wallDaySegments(id){
  if(wallDaySegmentCache.has(id))return wallDaySegmentCache.get(id);
  const {zone}=load(id),points=[...new Set(zone.changes.map(c=>Date.UTC(c.year,c.month-1,c.day,c.hour,c.minute,c.second)).filter(at=>at>FROM&&at<UNTIL))].sort((a,b)=>a-b);
  const segments=[];let from=FROM,offset=offsetAt(id,FROM);
  for(const at of points){const nextOffset=offsetAt(id,at);if(nextOffset===offset)continue;segments.push(Object.freeze({from,until:at,offsetSeconds:offset}));from=at;offset=nextOffset;}
  segments.push(Object.freeze({from,until:UNTIL,offsetSeconds:offset}));
  const result=Object.freeze(segments);wallDaySegmentCache.set(id,result);return result;
 }
 function offsetIntervals(id,from,until){
  if(!Number.isSafeInteger(from)||!Number.isSafeInteger(until)||from%1000!==0||until%1000!==0||from<FROM||until>UNTIL||from>=until)fail('Strict second-resolution interval within proved coverage required');
  const segments=wallDaySegments(id);let lo=0,hi=segments.length;
  while(lo<hi){const mid=(lo+hi)>>>1;if(segments[mid].until<=from)lo=mid+1;else hi=mid;}
  const result=[];
  for(let i=lo;i<segments.length&&segments[i].from<until;i++){const segment=segments[i];result.push(Object.freeze({from:Math.max(from,segment.from),until:Math.min(until,segment.until),offsetSeconds:segment.offsetSeconds}));}
  return Object.freeze(result);
 }
 function wallDayIntervals(id,day){
  if(typeof day!=='string'||!/^\d{4}-\d{2}-\d{2}$/.test(day))fail('Strict device date required');
  const start=wallEpoch(day+'T00:00:00'),end=start+86400000,maxOffset=86399000;
  const lower=start-maxOffset,upper=end+maxOffset;
  // Prove the entire RFC-offset hull, never return a partial edge-day set.
  if(lower<FROM||upper>UNTIL)fail('Device day crosses conservative proved coverage');
  const segments=wallDaySegments(id);let lo=0,hi=segments.length;
  while(lo<hi){const mid=(lo+hi)>>>1;if(segments[mid].until<=lower)lo=mid+1;else hi=mid;}
  const intervals=[];
  for(let i=lo;i<segments.length&&segments[i].from<upper;i++){
   const segment=segments[i],from=Math.max(segment.from,start-segment.offsetSeconds*1000),until=Math.min(segment.until,end-segment.offsetSeconds*1000);
   if(from<until)intervals.push({from,until});
  }
  intervals.sort((a,b)=>a.from-b.from);const merged=[];
  for(const value of intervals){const last=merged[merged.length-1];if(last&&value.from<=last.until)last.until=Math.max(last.until,value.until);else merged.push({...value});}
  return Object.freeze(merged.map(value=>Object.freeze(value)));
 }
 return Object.freeze({dataId,zoneIds:Object.freeze([...accepted.keys()].sort()),coverage:Object.freeze({from:FROM,until:UNTIL}),offsetAt,project,choices,resolve,materialize,resolveReminderWall,wallDayIntervals,offsetIntervals,
  // These remain research definitions; build-qualified export identity is a later gate.
  researchDefinition(id){return load(id).text}
 });
}
