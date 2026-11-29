import {open,mkdir,lstat,rename,unlink} from 'node:fs/promises';
import {constants} from 'node:fs';
import {isAbsolute,dirname,basename,join,resolve} from 'node:path';
import {randomBytes} from 'node:crypto';
import {googleSeriesHash} from './GoogleSeriesPlan.mjs';
import {googleSeriesSplitRule} from './GoogleSeriesSplitPlan.mjs';
import {googleSplitPatternRule,googleSplitPatternCreationHash} from './GoogleSeriesSplitPatterns.mjs';
import {validateGoogleEditChanges} from './GoogleEditJournal.mjs';
const chains=new Map(),maximum=12_000_000;
const plain=value=>!!value&&typeof value==='object'&&!Array.isArray(value)&&Object.getPrototypeOf(value)===Object.prototype;
const exact=(value,keys)=>plain(value)&&Object.keys(value).every(key=>keys.includes(key));
const digest=value=>typeof value==='string'&&/^[a-f0-9]{64}$/.test(value);
const safe=value=>typeof value==='string'&&value.length>0&&value.length<=1024&&!/[\x00-\x1f\x7f]/.test(value)&&Buffer.from(value).toString('utf8')===value;
const etag=value=>typeof value==='string'&&/^"[\x21\x23-\x7e]{1,254}"$/.test(value);
const error=()=>Error('Der Verlauf der Serienaufteilung ist nicht sicher verfügbar. Prüfen Sie den ursprünglichen Vorgang; es wird nichts wiederholt.');
const same=(a,b)=>['accountId','identity','calendarId'].every(key=>a[key]===b[key]);
const touched=row=>['trim','create'].some(key=>row.steps[key].state!=='notDispatched');
const done=step=>['confirmed','observed'].includes(step.state);
export const googleSeriesSplitState=row=>row.closed?(!touched(row)?'cancelled':'reviewed'):!touched(row)?'prepared':['rejected','conflict'].includes(row.steps.trim.state)?'rejected':done(row.steps.trim)&&done(row.steps.create)&&row.steps.trim.verified&&row.steps.create.verified?'complete':'partial';
const blocks=row=>!row.closed&&touched(row)&&!(done(row.steps.trim)&&done(row.steps.create)&&row.steps.trim.verified&&row.steps.create.verified)&&!['rejected','conflict'].includes(row.steps.trim.state);
function validatePatternPlan(row){
 const p=row.plan;if(!exact(p,['protocol','oldChanges','newEvent','prefixCount','splitDay','range','private','master','selection','calculation','effects','prefixProof'])||p.protocol!==2||!Number.isSafeInteger(p.prefixCount)||p.prefixCount<1||p.prefixCount>10000||!exact(p.oldChanges,['recurrence'])||!exact(p.prefixProof,['count','hash'])||p.prefixProof.count!==p.prefixCount||!digest(p.prefixProof.hash)||!exact(p.calculation,['v','tzVersion','icuVersion'])||p.calculation.v!==2||typeof p.calculation.tzVersion!=='string'||p.calculation.tzVersion.length>100||typeof p.calculation.icuVersion!=='string'||p.calculation.icuVersion.length>100)throw error();
 const before=googleSplitPatternRule(row.master.recurrence[0]),prefix=googleSplitPatternRule(p.oldChanges.recurrence[0]),tail=googleSplitPatternRule(p.newEvent.recurrence[0]),dateOnly=row.master.start?.date!==undefined,original=row.selected.originalStartTime;
 if(!/^(?!0000)\d{4}-\d\d-\d\d$/.test(p.splitDay||'')||!Number.isFinite(Date.parse(p.splitDay+'T00:00:00Z'))||new Date(p.splitDay+'T00:00:00Z').toISOString().slice(0,10)!==p.splitDay||!original||dateOnly&&original.date!==p.splitDay)throw error();
 let boundary;if(dateOnly){const day=Date.parse(original.date+'T00:00:00Z');if(!Number.isFinite(day)||new Date(day).toISOString().slice(0,10)!==original.date)throw error();boundary=new Date(day-86400000).toISOString().slice(0,10).replaceAll('-','')}
 else{const stamp=Date.parse(original.dateTime);if(!Number.isFinite(stamp)||stamp%1000)throw error();boundary=new Date(stamp-1000).toISOString().replace('.000','').replaceAll('-','').replaceAll(':','')}
 const expectedPrefix='RRULE:'+before.raw.slice(6).split(';').filter(part=>!part.startsWith('COUNT=')&&!part.startsWith('UNTIL=')).concat('UNTIL='+boundary).join(';');
 if(prefix.raw!==expectedPrefix||prefix.end.type!=='until'||prefix.end.valueType!==(dateOnly?'date':'utc'))throw error();
 if(before.end.type==='count'){
  if(!exact(p.range,['type','original','remaining'])||p.range.type!=='count'||p.range.original!==before.end.original||p.range.remaining!==before.end.original-p.prefixCount||p.range.remaining<1||tail.raw!==before.raw.replace(/(^RRULE:|;)COUNT=\d+(?=;|$)/,'$1COUNT='+p.range.remaining))throw error();
 }else if(before.end.type==='until'){
  if(!exact(p.range,['type','valueType','original'])||p.range.type!=='until'||p.range.valueType!==before.end.valueType||p.range.original!==before.end.original||tail.raw!==before.raw)throw error();
 }else if(!exact(p.range,['type'])||p.range.type!=='none'||tail.raw!==before.raw)throw error();
 if(!exact(p.effects,['tailUnbounded','untilLastMayChange'])||p.effects.tailUnbounded!==(p.range.type==='none')||typeof p.effects.untilLastMayChange!=='boolean'||(p.range.type!=='until'||dateOnly)&&p.effects.untilLastMayChange)throw error();
 if(!exact(p.newEvent,['id','summary','description','location','visibility','transparency','colorId','reminders','guestsCanInviteOthers','guestsCanModify','guestsCanSeeOtherGuests','anyoneCanAddSelf','start','end','recurrence']))throw error();
 if(!exact(p.selection,['id','etag','originalStartTime'])||!plain(p.newEvent.start)||!plain(p.newEvent.end)||dateOnly!==(p.newEvent.start.date!==undefined)||dateOnly!==(p.newEvent.end.date!==undefined))throw error();
 const changes={start:p.newEvent.start,end:p.newEvent.end};for(const key of ['summary','description','location'])if(googleSeriesHash(p.newEvent[key]??null)!==googleSeriesHash(row.master[key]??null))changes[key]=p.newEvent[key];validateGoogleEditChanges(changes);
 if(p.effects.untilLastMayChange!==(p.range.type==='until'&&!dateOnly&&Date.parse(p.newEvent.start.dateTime)!==Date.parse(row.selected.start.dateTime)))throw error();
 for(const key of ['visibility','transparency','colorId','reminders','guestsCanInviteOthers','guestsCanModify','guestsCanSeeOtherGuests','anyoneCanAddSelf'])if(googleSeriesHash(p.newEvent[key]??null)!==googleSeriesHash(row.master[key]??null))throw error();
 if(dateOnly&&(p.newEvent.start.date!==p.splitDay||Date.parse(p.newEvent.end.date)-Date.parse(p.newEvent.start.date)!==86400000)||!dateOnly&&(p.newEvent.start.timeZone!==row.master.start.timeZone||p.newEvent.end.timeZone!==row.master.end.timeZone||Date.parse(p.newEvent.start.dateTime)%1000||Date.parse(p.newEvent.end.dateTime)%1000))throw error();
}
function validateRow(row){
 if(!exact(row,['id','owner','version','createdAt','expiresAt','source','master','selected','plan','planHash','sendUpdates','private','closed','steps'])||!digest(row.id)||!digest(row.owner)||!Number.isSafeInteger(row.version)||row.version<1||!Number.isSafeInteger(row.createdAt)||row.createdAt<0||!Number.isSafeInteger(row.expiresAt)||row.expiresAt-row.createdAt!==300000||row.sendUpdates!=='none'||typeof row.private!=='boolean'||typeof row.closed!=='boolean'||!plain(row.master)||!plain(row.selected)||!plain(row.plan)||!digest(row.planHash)||googleSeriesHash(row.plan)!==row.planHash)throw error();
 const s=row.source;
 if(!exact(s,['accountId','identity','generation','calendarId','providerId','eventId','etag'])||!['accountId','identity','generation'].every(key=>digest(s[key]))||!(s.calendarId==='primary'||digest(s.calendarId))||!safe(s.providerId)||!safe(s.eventId)||!etag(s.etag)||row.master.id!==s.eventId||row.master.etag!==s.etag)throw error();
 if(!Array.isArray(row.master.recurrence)||row.master.recurrence.length!==1||!Array.isArray(row.plan.oldChanges?.recurrence)||!Array.isArray(row.plan.newEvent?.recurrence)||row.plan.oldChanges.recurrence.length!==1||row.plan.newEvent.recurrence.length!==1||!digest(row.plan.newEvent.id)||row.plan.newEvent.id===s.eventId)throw error();
 if(row.plan.protocol===2)validatePatternPlan(row);
 else{
 if(row.plan.protocol!==undefined)throw error();const before=googleSeriesSplitRule(row.master.recurrence[0]),prefix=googleSeriesSplitRule(row.plan.oldChanges.recurrence[0]),tail=googleSeriesSplitRule(row.plan.newEvent.recurrence[0]);
 // Persisted recovery validates arithmetic/serialized plans without rerunning
 // historical IANA expansion under a potentially newer system tz database.
 const withCount=count=>before.raw.replace(/(^RRULE:|;)COUNT=\d+(?=;|$)/,'$1COUNT='+count);
 if(row.plan.originalCount!==before.count||row.plan.prefixCount!==prefix.count||row.plan.remainingCount!==tail.count||prefix.count+tail.count!==before.count||row.plan.oldChanges.recurrence[0]!==withCount(prefix.count)||row.plan.newEvent.recurrence[0]!==withCount(tail.count))throw error();
 }
 if(row.plan.master?.snapshot!==googleSeriesHash(row.master)||row.plan.private!==row.private||googleSeriesHash(row.plan.selection?.originalStartTime)!==googleSeriesHash(row.selected.originalStartTime)||row.plan.selection?.id!==row.selected.id||row.plan.selection?.etag!==row.selected.etag||row.selected.recurringEventId!==s.eventId||row.selected.iCalUID!==row.master.iCalUID||!exact(row.steps,['trim','create']))throw error();
 for(const step of Object.values(row.steps)){
  if(!exact(step,['state','providerAccepted','verified','etag'])||!['notDispatched','dispatching','confirmed','observed','rejected','conflict'].includes(step.state)||![true,false,null].includes(step.providerAccepted)||typeof step.verified!=='boolean'||step.etag!==null&&!etag(step.etag))throw error();
  if(step.state==='notDispatched'&&(step.providerAccepted!==false||step.verified||step.etag!==null)||step.state==='dispatching'&&(step.providerAccepted!==null||step.verified||step.etag!==null)||step.state==='confirmed'&&step.providerAccepted!==true||['rejected','conflict'].includes(step.state)&&(step.providerAccepted!==false||step.verified)||step.state==='observed'&&(step.providerAccepted===false||!step.verified))throw error();
 }
 if(row.steps.create.state!=='notDispatched'&&!done(row.steps.trim)||Buffer.byteLength(JSON.stringify(row))>1_500_000)throw error();
 return row;
}
function decode(text){
 let value;try{value=JSON.parse(text)}catch{throw error()}
 if(!exact(value,['version','rows'])||value.version!==1||!Array.isArray(value.rows)||value.rows.length>50)throw error();
 const ids=new Set();for(const row of value.rows){validateRow(row);if(ids.has(row.id))throw error();ids.add(row.id)}return value.rows;
}
export function openGoogleSeriesSplitJournal(path,{now=Date.now}={}){
 if(typeof path!=='string'||!isAbsolute(path)||!basename(path)||['.','..'].includes(basename(path)))throw error();
 path=resolve(path);
 const directory=dirname(path),uid=process.getuid?.();
 async function privateDirectory(){
  await mkdir(directory,{recursive:true,mode:0o700});
  const info=await lstat(directory);
  if(!info.isDirectory()||info.isSymbolicLink()||uid!==undefined&&info.uid!==uid||(info.mode&0o777)!==0o700)throw error();
 }
 async function read(){
  await privateDirectory();let file;
  try{file=await open(path,constants.O_RDONLY|constants.O_NOFOLLOW)}catch(cause){if(cause.code==='ENOENT')return [];throw error()}
  try{
   const info=await file.stat();
   if(!info.isFile()||info.nlink!==1||uid!==undefined&&info.uid!==uid||(info.mode&0o777)!==0o600||info.size>maximum)throw error();
   const pieces=[];let length=0;
   while(length<=maximum){const chunk=Buffer.alloc(Math.min(65536,maximum+1-length));const {bytesRead}=await file.read(chunk,0,chunk.length,null);if(!bytesRead)break;pieces.push(chunk.subarray(0,bytesRead));length+=bytesRead}
   if(length>maximum)throw error();
   const bytes=Buffer.concat(pieces);
   if(bytes.subarray(0,3).equals(Buffer.from([239,187,191])))throw error();
   let text;try{text=new TextDecoder('utf-8',{fatal:true}).decode(bytes)}catch{throw error()}
   return decode(text);
  }finally{await file.close()}
 }
 async function write(rows){
  const bytes=Buffer.from(JSON.stringify({version:1,rows}));if(bytes.length>maximum)throw error();
  const temporary=join(directory,'.'+basename(path)+'.'+randomBytes(16).toString('hex')+'.tmp');let file,renamed=false;
  try{
   file=await open(temporary,constants.O_WRONLY|constants.O_CREAT|constants.O_EXCL|constants.O_NOFOLLOW,0o600);
   await file.writeFile(bytes);await file.sync();await file.close();file=null;
   await rename(temporary,path);renamed=true;
   const parent=await open(directory,constants.O_RDONLY|constants.O_DIRECTORY|constants.O_NOFOLLOW);
   try{await parent.sync()}finally{await parent.close()}
  }catch(cause){
   const failure=error();if(renamed)failure.googleJournalUncertain=true;throw failure;
  }finally{if(file)await file.close().catch(()=>{});if(!renamed)await unlink(temporary).catch(()=>{})}
 }
 function transaction(operation){
  const previous=chains.get(path)||Promise.resolve();
  const request=previous.then(async()=>{const rows=await read();const result=await operation(rows);if(result.write)await write(rows);return structuredClone(result.value)});
  const settled=request.catch(()=>{});chains.set(path,settled);
  settled.finally(()=>{if(chains.get(path)===settled)chains.delete(path)});
  return request;
 }
 return Object.freeze({
  get(id,owner){return transaction(rows=>({value:rows.find(row=>row.id===id&&row.owner===owner)||null}))},
  getForAdministrativeRecovery(id){return transaction(rows=>({value:rows.find(row=>row.id===id)||null}))},
  preparedIds(){return transaction(rows=>({value:rows.filter(row=>!row.closed&&!touched(row)&&row.expiresAt>now()).map(row=>row.id)}))},
  pending(owner){return transaction(rows=>({value:rows.filter(row=>(owner===undefined||row.owner===owner)&&(blocks(row)||!row.closed&&['trim','create'].some(key=>row.steps[key].state==='observed'&&row.steps[key].providerAccepted===null)))}))},
  conflicts(){return transaction(rows=>({value:rows.filter(blocks).flatMap(row=>[row.source.eventId,row.plan.newEvent.id].map(eventId=>({recoveryId:row.id,eventId,operation:'series-split',private:row.private,state:'dispatching',source:{...row.source,eventId}})))}))},
  creationConflicts(source,semanticHash){return transaction(rows=>({value:rows.filter(row=>same(row.source,source)&&['dispatching','confirmed','observed'].includes(row.steps.create.state)&&!(row.steps.create.providerAccepted===true&&row.steps.create.verified)).filter(row=>googleSplitPatternCreationHash(row.plan.newEvent)===semanticHash).map(row=>({recoveryId:row.id,source:row.source,private:row.private,eventId:row.plan.newEvent.id}))}))},
  insert(input){
   const row=structuredClone(input);validateRow(row);
   if(row.version!==1||touched(row)||row.closed||row.expiresAt<=now()||row.createdAt>now())return Promise.reject(error());
   return transaction(rows=>{
    if(rows.some(other=>other.id===row.id||same(other.source,row.source)&&blocks(other)&&[other.source.eventId,other.plan.newEvent.id].includes(row.source.eventId)))throw error();
    for(let index=rows.length-1;index>=0;index--)if(!touched(rows[index])&&rows[index].expiresAt<=now())rows.splice(index,1);
    while(rows.length>=50){const index=rows.findIndex(other=>other.closed&&!touched(other)||done(other.steps.trim)&&done(other.steps.create)&&other.steps.trim.verified&&other.steps.create.verified&&other.steps.trim.providerAccepted===true&&other.steps.create.providerAccepted===true||['rejected','conflict'].includes(other.steps.trim.state)&&other.steps.create.state==='notDispatched');if(index<0)break;rows.splice(index,1)}
    if(rows.length>=50)throw error();rows.push(row);return {write:true,value:row};
   });
  },
  advance(id,owner,version,which,state,{verified=false,etag:observedEtag=null}={}){
   return transaction(rows=>{
    const row=rows.find(row=>row.id===id&&row.owner===owner);
    if(!row||row.version!==version||row.closed||!['trim','create'].includes(which))throw error();
    const step=row.steps[which];
    const allowed=step.state==='notDispatched'?['dispatching']:step.state==='dispatching'?['confirmed','observed','rejected','conflict']:step.state==='confirmed'?['observed']:[];
    if(!allowed.includes(state)||which==='trim'&&step.state==='notDispatched'&&row.expiresAt<=now()||which==='create'&&(!done(row.steps.trim)||!row.steps.trim.verified))throw error();
    if(state==='dispatching'){
     if(rows.some(other=>other.id!==id&&same(other.source,row.source)&&blocks(other)&&[other.source.eventId,other.plan.newEvent.id].some(target=>[row.source.eventId,row.plan.newEvent.id].includes(target))))throw error();
     // Old concurrent previews can never become a fresh second split later.
     for(const other of rows)if(other.id!==id&&!touched(other)&&same(other.source,row.source)&&other.source.eventId===row.source.eventId){other.closed=true;other.version++;validateRow(other)}
    }
    step.state=state;step.verified=verified;step.etag=observedEtag;
    step.providerAccepted=state==='dispatching'?null:state==='confirmed'?true:state==='observed'?step.providerAccepted:false;
    if(state==='observed')step.verified=true;
    row.version++;validateRow(row);return {write:true,value:row};
   });
  },
  close(id,owner,version){return transaction(rows=>{const row=rows.find(row=>row.id===id&&row.owner===owner);if(!row||row.version!==version||row.closed)throw error();row.closed=true;row.version++;validateRow(row);return {write:true,value:row}})}
 });
}
