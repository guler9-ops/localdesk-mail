import {googleSeriesTimingProfile} from './GoogleSeriesTimingPlan.mjs';
import {googleSeriesHash} from './GoogleSeriesPlan.mjs';
const plain=value=>!!value&&typeof value==='object'&&!Array.isArray(value)&&Object.getPrototypeOf(value)===Object.prototype;
const id=value=>typeof value==='string'&&value.length>0&&value.length<=1024&&!/[\x00-\x1f\x7f]/.test(value)&&Buffer.from(value).toString('utf8')===value;
const fail=()=>{throw Error('Die ganze Google-Serie einschließlich möglicher Ausnahmen konnte nicht vollständig bestätigt werden. Es wurde nichts geändert.')};
const fields='nextPageToken,items(id,etag,status,iCalUID,recurringEventId,originalStartTime,start,end,recurrence)';
const stamp=value=>plain(value)&&typeof value.dateTime==='string'&&/^\d{4}-\d\d-\d\dT(?:[01]\d|2[0-3]):[0-5]\d:[0-5]\d(?:\.\d{1,9})?(?:Z|[+-](?:[01]\d|2[0-3]):[0-5]\d)$/.test(value.dateTime)&&value.date===undefined?Date.parse(value.dateTime):NaN;
const sameTime=(left,right)=>Number.isFinite(stamp(left))&&stamp(left)===stamp(right)&&left.timeZone===right.timeZone;
// request is a trusted server closure adding OAuth credentials. Neither caller
// input nor provider-supplied next URLs may select the destination.
export async function inspectGoogleSeriesTiming({master,selected,context,request,authorize,signal}){
 const current=()=>{if(signal?.aborted)throw Error('Die Serienprüfung wurde abgebrochen.');if(context.assertCurrent?.()!==true)throw Error('Die Kalenderquelle ist nicht mehr aktuell.');const verdict=typeof authorize==='function'?authorize():false;if(verdict!==true){verdict?.catch?.(()=>{});throw Error('Die Freigabe für diese Serienprüfung ist nicht mehr gültig.');}};
 current();const profile=googleSeriesTimingProfile(master,context);
 if(!id(master.iCalUID)||!id(context.source.providerId)||typeof request!=='function')fail();
 const base='https://www.googleapis.com/calendar/v3/calendars/'+encodeURIComponent(context.source.providerId)+'/events';let totalBytes=0;
 async function page(url){
  current();const response=await request(url,{method:'GET',redirect:'error',signal});current();
  if(!response||response.status!==200||response.redirected===true||!response.body?.getReader)fail();
  const declared=response.headers?.get('content-length');if(declared!==null&&declared!==undefined&&(!/^\d+$/.test(declared)||Number(declared)>500000))fail();
  const reader=response.body.getReader(),chunks=[];let size=0;
  try{for(;;){current();const {done,value}=await reader.read();current();if(done)break;if(!(value instanceof Uint8Array))fail();size+=value.byteLength;totalBytes+=value.byteLength;if(size>500000||totalBytes>4000000)fail();chunks.push(value)}}catch(error){await reader.cancel().catch(()=>{});throw error}finally{reader.releaseLock()}
  const bytes=Buffer.concat(chunks);if(bytes[0]===0xef&&bytes[1]===0xbb&&bytes[2]===0xbf)fail();let data;try{data=JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(bytes))}catch{fail()}
  if(!plain(data)||data.error!==undefined||data.items!==undefined&&!Array.isArray(data.items)||data.items?.length>1000||data.nextPageToken!==undefined&&!id(data.nextPageToken))fail();return {...data,items:data.items||[]};
 }
 async function all(path,parameters){
  const rows=[],tokens=new Set(),ids=new Set();let token;
  for(let index=0;index<20;index++){
   const url=new URL(path);for(const [key,value] of Object.entries({...parameters,fields,maxResults:'250',showDeleted:'true'}))url.searchParams.set(key,value);if(token!==undefined)url.searchParams.set('pageToken',token);
   const data=await page(url.href);
   for(const row of data.items){if(!plain(row)||!id(row.id)||ids.has(row.id)||rows.length>=1000)fail();ids.add(row.id);rows.push(row)}
   if(data.nextPageToken===undefined){current();return rows}
   if(tokens.has(data.nextPageToken))fail();tokens.add(data.nextPageToken);token=data.nextPageToken;
  }fail();
 }
 const inventory=await all(base,{iCalUID:master.iCalUID,singleEvents:'false',timeZone:profile.zone});current();
 const found=inventory.filter(row=>row.id===master.id);
 if(found.length!==1)fail();const actual=found[0];
 if(actual.etag!==master.etag||actual.iCalUID!==master.iCalUID||actual.status!=='confirmed'||actual.recurringEventId!==undefined||actual.originalStartTime!==undefined||googleSeriesHash(actual.recurrence)!==googleSeriesHash(master.recurrence)||!sameTime(actual.start,master.start)||!sameTime(actual.end,master.end))fail();
 // Moved/cancelled instances need not lie inside any proposed time window.
 // A cancelled exception may legitimately omit iCalUID and start/end.
 if(inventory.some(row=>row.recurringEventId===master.id))throw Error('Diese Serie besitzt geänderte oder entfernte Ausnahmen. Serienzeiten und COUNT bleiben in dieser Fassung unverändert.');
 const instances=await all(base+'/'+encodeURIComponent(master.id)+'/instances',{timeZone:profile.zone});current();
 if(instances.length!==profile.rows.length)fail();const expected=new Map(profile.rows.map(row=>[Date.parse(row.start),row])),seen=new Set();
 for(const row of instances){
  const original=stamp(row.originalStartTime),calculated=expected.get(original);
  if(!calculated||seen.has(original)||row.recurringEventId!==master.id||row.status!=='confirmed'||row.recurrence!==undefined||row.iCalUID!==undefined&&row.iCalUID!==master.iCalUID||stamp(row.start)!==original||stamp(row.end)!==Date.parse(calculated.end)||row.start.timeZone!==profile.zone||row.end.timeZone!==profile.zone||row.originalStartTime.timeZone!==undefined&&row.originalStartTime.timeZone!==profile.zone)fail();seen.add(original);
 }
 if(selected&&selected.id!==master.id){const matching=instances.find(row=>row.id===selected.id);if(!matching||selected.recurringEventId!==master.id||selected.iCalUID!==master.iCalUID||matching.etag!==selected.etag||stamp(matching.originalStartTime)!==stamp(selected.originalStartTime)||!sameTime(matching.start,selected.start)||!sameTime(matching.end,selected.end))fail()}
 current();return {v:1,masterSnapshot:profile.master.snapshot,masterId:master.id,iCalUID:master.iCalUID,inventoryHash:googleSeriesHash(inventory),instancesHash:googleSeriesHash(instances),beforeProviderComplete:true,afterProviderObserved:false,count:instances.length,atomicCollectionSnapshot:false};
}
