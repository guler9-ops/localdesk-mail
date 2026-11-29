import {googleSeriesSplitProfile} from './GoogleSeriesSplitPlan.mjs';
import {googleSeriesHash} from './GoogleSeriesPlan.mjs';
import {googleSeriesTimingWall,googleSeriesTimingChoices} from './GoogleSeriesTimingPlan.mjs';
const fail=text=>{throw Error(text||'Die Serie und die gewählte Aufteilungsgrenze konnten nicht vollständig geprüft werden. Es wurde nichts geändert.')};
const plain=value=>!!value&&typeof value==='object'&&!Array.isArray(value);
const id=value=>typeof value==='string'&&value.length>0&&value.length<=1024&&!['.','..'].includes(value)&&!/[\x00-\x1f\x7f]/.test(value);
const weekdays=['SU','MO','TU','WE','TH','FR','SA'];
const fields='nextPageToken,items(id,etag,status,iCalUID,recurringEventId,originalStartTime,start,end,recurrence,visibility)';
const dayNumber=day=>Date.parse(day+'T00:00:00Z')/86400000;
const dayString=number=>new Date(number*86400000).toISOString().slice(0,10);
export async function inspectGoogleSeriesSplit({master,selected,context,request,authorize,signal,profileFor=googleSeriesSplitProfile,datesFor=null,prefixOnly=false}){
 if(typeof profileFor!=='function'||datesFor!==null&&typeof datesFor!=='function'||typeof prefixOnly!=='boolean')fail();const profile=profileFor(master,context);
 const current=row=>{signal?.throwIfAborted();if(context.assertCurrent?.()!==true)fail('Die Kalenderquelle wurde geändert.');const value=authorize?.(row);if(value!==true){value?.catch?.(()=>{});fail('Die Freigabe für diese Serienprüfung fehlt.')}};
 current(master);
 if(typeof request!=='function'||!id(master.iCalUID)||!id(context.source.providerId)||!id(selected?.id)||selected.recurringEventId!==master.id||selected.iCalUID!==master.iCalUID||selected.status!=='confirmed')fail();
 let boundary,splitDay;
 if(profile.allDay){splitDay=selected.start?.date;boundary=Date.parse(splitDay+'T00:00:00Z')+2*86400000;}
 else{boundary=Date.parse(selected.start?.dateTime);if(!Number.isFinite(boundary)||boundary%1000)fail();splitDay=googleSeriesTimingWall(boundary,profile.zone).slice(0,10);boundary+=1000;}
 if(!/^\d{4}-\d\d-\d\d$/.test(splitDay||'')||splitDay<=profile.firstDay||!Number.isFinite(boundary))fail();
 const base='https://www.googleapis.com/calendar/v3/calendars/'+encodeURIComponent(context.source.providerId)+'/events';let total=0;
 async function page(url){
  current();const response=await request(url,{method:'GET',redirect:'error',signal});current();
  if(response?.status!==200||response.redirected===true||!response.body?.getReader)fail();
  const length=response.headers?.get('content-length');if(length!=null&&(!/^\d+$/.test(length)||Number(length)>500000))fail('Die erforderliche vollständige Serienprüfung überschreitet die Lesegrenze.');
  const reader=response.body.getReader(),chunks=[];let size=0;
  try{for(;;){current();const {done,value}=await reader.read();current();if(done)break;if(!(value instanceof Uint8Array))fail();size+=value.byteLength;total+=value.byteLength;if(size>500000||total>4000000)fail('Die erforderliche vollständige Serienprüfung überschreitet die Lesegrenze.');chunks.push(value)}}catch(error){await reader.cancel().catch(()=>{});throw error}finally{reader.releaseLock()}
  const bytes=Buffer.concat(chunks);if(bytes.subarray(0,3).equals(Buffer.from([239,187,191])))fail();let result;try{result=JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(bytes))}catch{fail()}
  if(!plain(result)||result.error!==undefined||result.items!==undefined&&!Array.isArray(result.items)||result.items?.length>1000||result.nextPageToken!==undefined&&!id(result.nextPageToken))fail();return {...result,items:result.items||[]};
 }
 async function all(path,parameters){
  const rows=[],seen=new Set(),tokens=new Set();let token;
  for(let index=0;index<20;index++){
   const url=new URL(path);for(const [key,value]of Object.entries({...parameters,fields,maxResults:'250',showDeleted:'true',timeZone:profile.zone||'UTC'}))url.searchParams.set(key,value);if(token!==undefined)url.searchParams.set('pageToken',token);
   const data=await page(url.href);
   for(const row of data.items){if(!plain(row)||!id(row.id)||seen.has(row.id)||rows.length>=1000)fail();current(row);seen.add(row.id);rows.push(row)}
   if(data.nextPageToken===undefined)return rows;if(tokens.has(data.nextPageToken))fail();tokens.add(data.nextPageToken);token=data.nextPageToken;
  }fail('Die vollständige Serienprüfung benötigt zu viele Seiten. Es wurde nichts geändert.');
 }
 const inventory=await all(base,{iCalUID:master.iCalUID,singleEvents:'false'});
 if(inventory.length!==1||inventory[0].id!==master.id||inventory[0].etag!==master.etag||inventory[0].status!=='confirmed'||inventory[0].iCalUID!==master.iCalUID||inventory[0].recurringEventId!==undefined||inventory[0].originalStartTime!==undefined||googleSeriesHash(inventory[0].recurrence)!==googleSeriesHash(master.recurrence)||googleSeriesHash(inventory[0].start)!==googleSeriesHash(master.start)||googleSeriesHash(inventory[0].end)!==googleSeriesHash(master.end))fail('Geänderte, gelöschte, fremde oder nicht vollständig belegte Ausnahmen werden noch nicht automatisch aufgeteilt.');
 const listed=await all(base+'/'+encodeURIComponent(master.id)+'/instances',{timeMax:new Date(boundary).toISOString()});
 const rows=listed.filter(row=>profile.allDay?row.start?.date<=splitDay:Date.parse(row.start?.dateTime)<boundary);
 const first=dayNumber(profile.firstDay),last=dayNumber(splitDay),expected=new Map();let inspected=0;
 const remember=(day,choices)=>{expected.set(day,choices);if(expected.size>rows.length)fail('Der vollständige Anbieterprefix stimmt nicht mit dem ursprünglichen Muster überein.');};
 const add=day=>{
  if(++inspected>10000)fail('Die erforderliche vollständige Prefixprüfung überschreitet die Berechnungsgrenze.');
  const text=dayString(day);
  if(profile.rule.end?.type==='until'&&profile.allDay&&text>profile.rule.end.day)return;
  if(profile.allDay){remember(text,null);return}
  const originalClock=googleSeriesTimingWall(Date.parse(master.start.dateTime),profile.zone).slice(11);
  const choices=googleSeriesTimingChoices(text+'T'+originalClock,profile.zone).filter(choice=>profile.rule.end?.type!=='until'||choice.instant<=profile.rule.end.instant);
  if(choices.length)remember(text,choices.map(choice=>choice.instant));
 };
 if(datesFor){for(const day of datesFor(profile,splitDay))add(dayNumber(day));}
 else if(profile.rule.frequency==='DAILY'){
  for(let day=first;day<=last;day+=profile.rule.interval)add(day);
 }else{
  const wkst=weekdays.indexOf(profile.rule.weekStart),startWeekday=new Date(first*86400000).getUTCDay(),baseWeek=first-(startWeekday-wkst+7)%7;
  const days=(profile.rule.days||[weekdays[startWeekday]]).map(day=>(weekdays.indexOf(day)-wkst+7)%7).sort((a,b)=>a-b);
  for(let week=baseWeek;week<=last;week+=profile.rule.interval*7)for(const offset of days){const day=week+offset;if(day>=first&&day<=last)add(day)}
 }
 if(!prefixOnly&&!expected.has(splitDay)||rows.length!==expected.size||profile.rule.count!==undefined&&rows.length>profile.rule.count)fail();
 const found=new Set();
 for(const row of rows){
  if(row.status!=='confirmed'||row.recurringEventId!==master.id||row.iCalUID!==master.iCalUID||row.recurrence!==undefined||typeof row.etag!=='string'||!row.originalStartTime)fail();
  const day=profile.allDay?row.start?.date:googleSeriesTimingWall(Date.parse(row.start?.dateTime),profile.zone).slice(0,10),choices=expected.get(day);
  if(!expected.has(day)||found.has(day))fail();found.add(day);
  if(profile.allDay){if(row.originalStartTime.date!==day||row.end?.date!==dayString(dayNumber(day)+1)||row.start?.dateTime!==undefined||row.end?.dateTime!==undefined)fail();}
  else{
   const start=Date.parse(row.start.dateTime),end=Date.parse(row.end?.dateTime),original=Date.parse(row.originalStartTime.dateTime),duration=Date.parse(master.end.dateTime)-Date.parse(master.start.dateTime);
   if(!choices.includes(start)||original!==start||row.start.timeZone!==profile.zone||row.end.timeZone!==profile.zone||row.originalStartTime.timeZone!==undefined&&row.originalStartTime.timeZone!==profile.zone||end-start!==duration)fail();
  }
 }
 const match=rows.find(row=>row.id===selected.id);
 if(!prefixOnly&&(!match||match.etag!==selected.etag||googleSeriesHash(match.start)!==googleSeriesHash(selected.start)||googleSeriesHash(match.end)!==googleSeriesHash(selected.end))||found.size!==expected.size)fail();
 const part=value=>value?.date?{date:value.date}:{instant:Date.parse(value?.dateTime),zone:value?.timeZone||profile.zone||null},prefix=rows.filter(row=>prefixOnly||row.id!==selected.id).map(row=>({id:row.id,status:row.status,parent:row.recurringEventId,iCalUID:row.iCalUID,original:part(row.originalStartTime),start:part(row.start),end:part(row.end)})).sort((a,b)=>a.id<b.id?-1:a.id>b.id?1:0);
 current(selected);return {prefixCount:rows.length-(prefixOnly?0:1),splitDay,inventoryHash:googleSeriesHash(inventory),prefixHash:googleSeriesHash(rows),prefixSnapshotHash:googleSeriesHash(prefix),selectedHash:googleSeriesHash(selected),providerPrefixComplete:true,providerFutureComplete:false};
}
