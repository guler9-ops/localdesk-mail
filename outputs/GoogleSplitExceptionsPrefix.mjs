import {readJson} from './FreeBusyWire.mjs';
import {googleSeriesHash} from './GoogleSeriesPlan.mjs';
import {googleExceptionSlot,readGoogleSplitExceptions} from './GoogleSplitExceptionsReader.mjs';
import {googleExceptionExpectedPrefix} from './GoogleSplitExceptionsPlan.mjs';
import {googleSeriesTimingWall} from './GoogleSeriesTimingPlan.mjs';
const fail=()=>{throw Error('Der ursprüngliche Serienprefix und seine Ausnahmen konnten nicht vollständig belegt werden. Es wurde nichts geändert.')};
const safe=value=>typeof value==='string'&&value.length>0&&value.length<=1024&&!/[\x00-\x1f\x7f]/.test(value);
export async function inspectGoogleExceptionSplit(options){
 const {master,selected,context,request,authorize,signal,expectedMaster=master,prefixOnly=false}=options,inventory=await readGoogleSplitExceptions({...options,validateSelected:!prefixOnly}),{profile,boundary,boundaryKey,expected}=googleExceptionExpectedPrefix(expectedMaster,selected,context);
 if(prefixOnly)expected.delete(boundaryKey);
 const keyFor=slot=>profile.allDay?slot.key:'W:'+googleSeriesTimingWall(slot.value,profile.zone).slice(0,10),validSlot=slot=>expected.has(keyFor(slot))&&(profile.allDay||expected.get(keyFor(slot)).choices.includes(slot.value));
 const current=()=>{signal?.throwIfAborted();if(context.assertCurrent?.()!==true)fail();const result=authorize?.({event:master,private:['private','confidential'].includes(master.visibility),unknownHistory:false});if(result!==true){result?.catch?.(()=>{});fail()}};
 const address='https://www.googleapis.com/calendar/v3/calendars/'+encodeURIComponent(context.source.providerId)+'/events/'+encodeURIComponent(master.id)+'/instances',ids=new Set(),tokens=new Set(),bySlot=new Map();let token,total=0,complete=false;
 const timeMax=profile.allDay?new Date(Date.parse(boundary.value+'T00:00:00Z')+2*86400000).toISOString():new Date(boundary.value+1000).toISOString();
 for(let page=0;page<64;page++){
  current();const url=new URL(address);for(const [key,value]of Object.entries({showDeleted:'true',maxResults:'250',timeMax,fields:'nextPageToken,items(id,etag,status,iCalUID,recurringEventId,originalStartTime,start,end)'}))url.searchParams.set(key,value);if(token!==undefined)url.searchParams.set('pageToken',token);
  const response=await request(url.href,{method:'GET',signal,redirect:'error'});current();if(response.status!==200||response.redirected){await response.body?.cancel?.().catch(()=>{});fail()}const data=await readJson(response,500000);current();total+=Buffer.byteLength(JSON.stringify(data));if(total>16*1024*1024||data.error!==undefined||data.items!==undefined&&!Array.isArray(data.items)||data.items?.length>1000)fail();
  for(const row of data.items||[]){
   if(!safe(row?.id)||ids.has(row.id)||ids.size>=20000||row.recurringEventId!==master.id)fail();ids.add(row.id);const slot=googleExceptionSlot(row.originalStartTime);if(slot.type!==boundary.type)fail();const exception=inventory.exceptions.find(item=>item.oldId===row.id);
   if(slot.value>boundary.value){if(!exception||exception.partition!=='tail')fail();continue}
   if(prefixOnly&&slot.value===boundary.value)continue;const slotKey=keyFor(slot);if(!validSlot(slot)||bySlot.has(slotKey))fail();
   if(exception){if(googleSeriesHash(exception.original)!==googleSeriesHash(row.originalStartTime)||exception.status!==row.status)fail();bySlot.set(slotKey,{...exception,kind:'exception'});continue}
   if(row.status!=='confirmed'||row.iCalUID!==master.iCalUID||!safe(row.etag)||googleExceptionSlot(row.start).key!==slot.key)fail();
   const end=googleExceptionSlot(row.end),duration=profile.allDay?Date.parse(master.end.date)-Date.parse(master.start.date):Date.parse(master.end.dateTime)-Date.parse(master.start.dateTime),actualDuration=profile.allDay?Date.parse(row.end.date)-Date.parse(row.start.date):end.value-slot.value;if(actualDuration!==duration)fail();
   bySlot.set(slotKey,{kind:'regular',oldId:row.id,slot,status:row.status,raw:row});
  }
  if(data.nextPageToken===undefined){complete=true;break}if(!safe(data.nextPageToken)||tokens.has(data.nextPageToken))fail();tokens.add(data.nextPageToken);token=data.nextPageToken;
 }
 if(!complete)fail();
 for(const exception of inventory.exceptions){if(exception.slot.value>boundary.value||prefixOnly&&exception.slot.value===boundary.value)continue;if(!validSlot(exception.slot))fail();const key=keyFor(exception.slot),prior=bySlot.get(key);if(prior&&prior.oldId!==exception.oldId)fail();bySlot.set(key,{...exception,kind:'exception'})}
 if(bySlot.size!==expected.size||[...expected.keys()].some(key=>!bySlot.has(key)))fail();
 const choice=bySlot.get(boundaryKey);if(!prefixOnly&&(choice.oldId!==selected.id||choice.raw.etag!==selected.etag))fail();
 const prefix=[...bySlot.values()].filter(item=>item.slot.value<boundary.value).map(item=>item.kind==='exception'?{kind:'exception',id:item.oldId,snapshotHash:googleSeriesHash(Object.fromEntries(Object.entries(item.raw).filter(([key])=>!['etag','updated','sequence'].includes(key))))}:{kind:'regular',id:item.oldId,parent:master.id,original:item.raw.originalStartTime,start:item.raw.start,end:item.raw.end,status:item.raw.status,iCalUID:item.raw.iCalUID}).sort((a,b)=>a.id.localeCompare(b.id));
 current();for(const item of inventory.exceptions){const result=authorize?.({event:item.raw,private:item.unknownHistory||['private','confidential'].includes(item.raw.visibility),unknownHistory:item.unknownHistory});if(result!==true){result?.catch?.(()=>{});fail()}}return {...inventory,prefixCount:expected.size-(prefixOnly?0:1),prefixSnapshotHash:googleSeriesHash(prefix),prefix,providerPrefixComplete:true};
}
