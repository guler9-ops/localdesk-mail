import{Unsupported}from'./Outlook-Calendar-adapter.mjs';
const own=(o,k)=>Object.hasOwn(o,k),freeze=o=>{if(o&&typeof o==='object'){for(const v of Object.values(o))freeze(v);Object.freeze(o);}return o;};
const DAY=86400000,RFC_OFFSET=86399000;
function dayNumber(day){if(typeof day!=='string'||!/^\d{4}-\d\d-\d\d$/.test(day))throw new Unsupported('Strict source date required');const at=Date.parse(day+'T00:00:00Z');if(!Number.isSafeInteger(at)||new Date(at).toISOString().slice(0,10)!==day)throw new Unsupported('Invalid source date');return at/DAY;}
const dayLabel=n=>new Date(n*DAY).toISOString().slice(0,10);
export function createDayView({engine,timing,membership,defaultCandidateBudget=4096}){
 if(!engine||typeof engine.wallDayIntervals!=='function'||!timing||!membership||typeof membership.admit!=='function'||typeof membership.includes!=='function')throw new Unsupported('Verified day engine/timing/membership required');
 if(!Number.isInteger(defaultCandidateBudget)||defaultCandidateBudget<0||defaultCandidateBudget>16384)throw new Unsupported('Bounded candidate budget required');
 const records=new WeakMap(),descriptors=new WeakMap();
 function safe(fn){try{return fn();}catch(e){if(e instanceof Unsupported)throw e;throw new Unsupported(e.message||String(e));}}
 function admit(rawJSON,{localOwnership=false}={}){return safe(()=>{
  if(typeof rawJSON!=='string')throw new Unsupported('Original JSON required');const record=JSON.parse(rawJSON);if(!record||typeof record!=='object'||Array.isArray(record))throw new Unsupported('Record object required');
  if(!['localTimeZone','localStartFold','localEndFold'].some(k=>own(record,k))){const token=freeze({kind:'delegated',originalJSON:rawJSON});records.set(token,{kind:'delegated',rawJSON});return token;}
  if(!own(record,'localTimeZone'))throw new Unsupported('Fold markers require explicit zone');
  const linked=own(record,'seriesId')||own(record,'seriesDate');let state;
  if(linked){if(record.repeat&&record.repeat!=='none')throw new Unsupported('Materialized record cannot remain a recurring master');const item=timing.admitMaterialized(rawJSON,{localOwnership});state={kind:'standalone',record,item,rawJSON};}
  else{const master=timing.admitMaster(rawJSON,{localOwnership}),member=membership.admit(rawJSON);if(typeof member.series!=='boolean')throw new Unsupported('Membership must expose admitted series flag');state=member.series?{kind:'series',record,master,member,rawJSON}:{kind:'standalone',record,item:timing.occurrence(master,record.date),rawJSON};}
  const token=freeze({kind:state.kind,recordId:record.id});records.set(token,state);return token;
 });}
 function queryDay(tokens,{deviceZone,day,candidateBudget=defaultCandidateBudget}={}){return safe(()=>{
  if(!Array.isArray(tokens)||!Number.isInteger(candidateBudget)||candidateBudget<0||candidateBudget>16384)throw new Unsupported('Bounded owned query required');
  const states=tokens.map(token=>{const value=records.get(token);if(!value)throw new Unsupported('Foreign/stale query token');return value;});
  const intervals=engine.wallDayIntervals(deviceZone,day),output=[],delegated=[];let used=0,sequence=0;
  for(const state of states){
   if(state.kind==='delegated'){delegated.push({originalJSON:state.rawJSON});continue;}
   if(!intervals.length)continue;
   function append(item){
    if(item.kind==='omitted-generated-gap')return;
    const point=item.end===null,from=item.start.instant,until=item.end?.instant;
    const clipped=point?(intervals.some(i=>from>=i.from&&from<i.until)?[{point:from}]:[]):intervals.map(i=>({from:Math.max(from,i.from),until:Math.min(until,i.until)})).filter(i=>i.from<i.until);
    if(!clipped.length)return;
    const descriptor=freeze({kind:'device-day-projection',recordId:state.record.id,sourceDay:item.sourceDay,start:item.start,end:item.end,deviceStart:engine.project(deviceZone,from),deviceEnd:point?null:engine.project(deviceZone,until),clippedSegments:clipped,identity:JSON.stringify([state.record.id,item.sourceDay,from,until??null])});
    descriptors.set(descriptor,{recordId:state.record.id,sourceDay:item.sourceDay});output.push({descriptor,sequence:sequence++});
   }
   if(state.kind==='standalone'){append(state.item);continue;}
   const duration=state.master.durationMs??0,first=intervals[0].from,last=intervals[intervals.length-1].until;
   const lower=Math.max(Math.floor((first-duration-RFC_OFFSET)/DAY),dayNumber(state.member.sourceDate)),upper=Math.floor((last+RFC_OFFSET-1)/DAY),count=Math.max(0,upper-lower+1);
   if(count>candidateBudget-used)throw new Unsupported('Series candidate budget exceeded; no partial result');used+=count;
   for(let n=lower;n<=upper;n++){const sourceDay=dayLabel(n);const include=membership.includes(state.member,sourceDay);if(typeof include!=='boolean')throw new Unsupported('Bound membership answer required');if(include)append(timing.occurrence(state.master,sourceDay));}
  }
  output.sort((a,b)=>a.descriptor.start.instant-b.descriptor.start.instant||a.sequence-b.sequence);
  return freeze({deviceZone,deviceDay:day,intervals,emptyDeviceDate:intervals.length===0,descriptors:output.map(x=>x.descriptor),delegated,candidateSourceDays:used});
 });}
 return Object.freeze({admit,queryDay,selection(descriptor){const value=descriptors.get(descriptor);if(!value)throw new Unsupported('Foreign descriptor');return freeze({...value});}});
}
