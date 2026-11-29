import {Unsupported} from './Outlook-Calendar-adapter.mjs';
const own=(o,k)=>Object.hasOwn(o,k),copy=o=>JSON.parse(JSON.stringify(o));
const freeze=o=>{if(o&&typeof o==='object'){for(const v of Object.values(o))freeze(v);Object.freeze(o);}return o;};
const forbidden=['startInstant','endInstant','durationMs','dataId','datasetId','zoneDataId','startWall','endWall','sourceDay','instantAssertions','derived','timing'];
const detach=['repeat','repeatCount','repeatInterval','repeatUntil','repeatDays','repeatMonthEnd','repeatMonthWeekday','repeatRelativeGroup','excludedDates','exclusions','seriesId','seriesDate','localStartFold','localEndFold'];
function wall(date,clock){if(typeof date!=='string'||!/^\d{4}-\d\d-\d\d$/.test(date)||typeof clock!=='string'||!/^\d\d:\d\d$/.test(clock))throw new Unsupported('Strict date/minute fields required');const text=date+'T'+clock+':00';dateStamp(text);return text;}
function dateStamp(wall){const at=Date.parse(wall+'Z');if(!/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d$/.test(wall)||!Number.isSafeInteger(at)||new Date(at).toISOString().slice(0,19)!==wall)throw new Unsupported('Invalid wall date');return at;}
function id(value){if(typeof value!=='string'||!value||value.length>128)throw new Unsupported('Local record ID required');return value;}
export function createEventTiming({engine}){
 if(!engine||typeof engine.dataId!=='string'||!engine.dataId||!Array.isArray(engine.zoneIds)||!['choices','resolve','project','materialize','resolveReminderWall'].every(k=>typeof engine[k]==='function'))throw new Unsupported('Verified engine including reminder policy required');
 const seeds=new WeakMap(),occurrences=new WeakMap();
 function admit(raw,{localOwnership=false,materialized=false}={}){
  if(typeof raw!=='string')throw new Unsupported('JSON record required');const record=JSON.parse(raw);
  if(!record||typeof record!=='object'||Array.isArray(record))throw new Unsupported('Record object required');
  if(['master','occurrence','floating-delegated','omitted-generated-gap'].includes(record.kind))throw new Unsupported('Projection is not a persisted record');
  if(!own(record,'localTimeZone')){
   if(own(record,'localStartFold')||own(record,'localEndFold'))throw new Unsupported('Fold marker without zone');
   const token=freeze({kind:'floating-delegated',record:copy(record)});seeds.set(token,{record,raw,floating:true});return token;
  }
  if(localOwnership!==true||record.allDay===true||record.externalUid||record.organizer||record.provider||record.accountId||record.source||record.sourceTaskId||record.sourceMailId||record.birthday)throw new Unsupported('Only owned local timed records');
  if(forbidden.some(k=>own(record,k)))throw new Unsupported('Absolute assertions are not input authority');
  id(record.id);if(!engine.zoneIds.includes(record.localTimeZone))throw new Unsupported('Unknown pinned zone');
  if(!materialized&&(own(record,'seriesId')||own(record,'seriesDate')))throw new Unsupported('Use materialized record admission');
  if(materialized&&(own(record,'seriesId')!==own(record,'seriesDate')))throw new Unsupported('Complete parent/source identity required');
  const start=engine.resolve(record.localTimeZone,wall(record.date,record.time),own(record,'localStartFold')?record.localStartFold:undefined);
  let end=null;if(own(record,'end')&&record.end!==''){
   if(own(record,'endDate')&&typeof record.endDate!=='string')throw new Unsupported('Strict end date');
   end=engine.resolve(record.localTimeZone,wall(record.endDate||record.date,record.end),own(record,'localEndFold')?record.localEndFold:undefined);
   if(end.instant<=start.instant)throw new Unsupported('End must follow start instant');
  }else if(own(record,'localEndFold'))throw new Unsupported('End marker without end');
  const hasParent=materialized&&own(record,'seriesId');
  if(hasParent){id(record.seriesId);if(!record.seriesId.trim())throw new Unsupported('Nonempty parent ID required');}
  const sourceDay=hasParent?record.seriesDate:record.date;wall(sourceDay,'00:00');
  const state={record,raw,start,end,durationMs:end?end.instant-start.instant:null,sourceDay,floating:false};
  if(materialized)return makeOccurrence(state,start,end,sourceDay,hasParent?record.seriesId:record.id,raw);
  const token=freeze({kind:'master',record:copy(record),start,end,durationMs:state.durationMs,sourceDay});seeds.set(token,state);return token;
 }
 function seed(token){const state=seeds.get(token);if(!state)throw new Unsupported('Foreign or stale master projection');return state;}
 function makeOccurrence(state,start,end,sourceDay,eventId,rawForRecord=null){
  const token=freeze({kind:'occurrence',eventId,recordId:state.record.id,sourceDay,zone:state.record.localTimeZone,dataId:engine.dataId,start,end,durationMs:end?end.instant-start.instant:null});occurrences.set(token,{state,start,end,sourceDay,eventId,rawForRecord});return token;
 }
 function occurrence(master,sourceDay){
  const state=seed(master);if(state.floating)return master;wall(sourceDay,state.record.time);if(sourceDay<state.record.date)throw new Unsupported('Source precedes master');
  let start;if(sourceDay===state.record.date)start=state.start;else{const labels=wall(sourceDay,state.record.time),choices=engine.choices(state.record.localTimeZone,labels);if(!choices.length)return freeze({kind:'omitted-generated-gap',sourceDay,eventId:state.record.id});start=engine.project(state.record.localTimeZone,choices[0]);}
  const end=state.durationMs===null?null:engine.project(state.record.localTimeZone,start.instant+state.durationMs);
  return makeOccurrence(state,start,end,sourceDay,state.record.id);
 }
 function owned(token){if(seeds.get(token)?.floating)return {floating:true,raw:seeds.get(token).raw};const state=occurrences.get(token);if(!state)throw new Unsupported('Foreign or stale occurrence projection');return state;}
 function serialize(token){const state=seeds.get(token);if(state)return state.raw;const o=owned(token);if(o.rawForRecord)return o.rawForRecord;throw new Unsupported('Generated occurrence needs materialization');}
 function materialize(token,options){
  const o=owned(token);if(o.floating)return freeze({kind:'floating-delegated',originalJSON:o.raw});
  if(!options||typeof options!=='object'||Array.isArray(options)||Object.keys(options).some(k=>!['recordId','exception'].includes(k)))throw new Unsupported('Only record ID/materialization kind are inputs');
  const {recordId,exception=false}=options;if(typeof exception!=='boolean')throw new Unsupported('Explicit exception flag required');const record=copy(o.state.record);for(const key of detach)delete record[key];record.id=id(recordId);
  for(const [part,fields,key]of [[o.start,['date','time'],'localStartFold'],[o.end,['endDate','end'],'localEndFold']]){
   if(!part)continue;const p=engine.materialize(record.localTimeZone,part.instant);if(!p.wall.endsWith(':00'))throw new Unsupported('Record minute precision cannot retain derived seconds');record[fields[0]]=p.wall.slice(0,10);record[fields[1]]=p.wall.slice(11,16);if(p.fold)record[key]=p.fold;
  }
  if(exception){record.seriesId=o.eventId;record.seriesDate=o.sourceDay;}
  const raw=JSON.stringify(record),admitted=admit(raw,{localOwnership:true,materialized:true});if(admitted.start.instant!==o.start.instant||admitted.end?.instant!==o.end?.instant)throw new Unsupported('Materialization changed timing');
  return freeze({record,originalSourceDay:o.sourceDay,json:raw,occurrence:admitted});
 }
 function deviceProjection(token,zone){
  const o=owned(token);if(o.floating)return freeze({kind:'floating-delegated',originalJSON:o.raw});if(typeof zone!=='string'||!engine.zoneIds.includes(zone))return freeze({status:'unavailable',zone,message:'Unknown device zone; no host fallback'});
  return freeze({status:'available',zone,sourceDay:o.sourceDay,start:engine.project(zone,o.start.instant),end:o.end?engine.project(zone,o.end.instant):null});
 }
 function reference(o,from){if(!['start','end'].includes(from))throw new Unsupported('Start/end reference required');const p=from==='start'?o.start:o.end;if(!p)throw new Unsupported('No explicit end reference');return p;}
 function projectDeadlineMillis(zone,at){
  if(!Number.isSafeInteger(at))throw new Unsupported('TimeClip deadline must be a safe integer millisecond');
  const secondInstant=Math.floor(at/1000)*1000,millisecond=at-secondInstant;
  const projected=engine.project(zone,secondInstant);
  if(millisecond===0)return projected;
  return freeze({...projected,instant:at,secondInstant,millisecond,wallMillis:projected.wall+'.'+String(millisecond).padStart(3,'0')});
 }
 function deadline(token,options){
  const o=owned(token);if(o.floating)return freeze({kind:'floating-delegated',originalJSON:o.raw});
  if(!options||typeof options!=='object'||Array.isArray(options)||Object.keys(options).some(k=>!['from','minutes','calendarDays'].includes(k)))throw new Unsupported('Only reminder lead fields are inputs');
  const {from='start',minutes,calendarDays=0}=options;
  if(!Number.isFinite(minutes)||Math.abs(minutes)>525600||!Number.isInteger(calendarDays)||calendarDays<0||calendarDays>365)throw new Unsupported('Bounded finite minute lead and integer calendar days required');
  if(calendarDays&&minutes<calendarDays*1440)throw new Unsupported('Calendar-day lead requires nonnegative residual minutes');
  const ref=reference(o,from),zone=o.state.record.localTimeZone,residualMinutes=minutes-calendarDays*1440;let resolution;
  if(calendarDays===0)resolution={...ref,requestedWall:ref.wall,policy:'exact-reference-instant'};
  else{const target=new Date(dateStamp(ref.wall)-calendarDays*86400000).toISOString().slice(0,19);resolution=engine.resolveReminderWall(zone,target);}
  const rawAt=resolution.instant-residualMinutes*60000,at=new Date(rawAt).getTime(),projected=projectDeadlineMillis(zone,at);
  return freeze({eventId:o.eventId,sourceDay:o.sourceDay,from,referenceInstant:ref.instant,calendarDays,residualMinutes,requestedWall:resolution.requestedWall,policy:resolution.policy,at,eventZoneDeadline:projected,identity:JSON.stringify([o.eventId,o.sourceDay,from,ref.instant,at,minutes,calendarDays])});
 }
 return Object.freeze({admitMaster:(raw,options)=>admit(raw,{...options,materialized:false}),admitMaterialized:(raw,options)=>admit(raw,{...options,materialized:true}),occurrence,materialize,serialize,deviceProjection,deadline});
}
