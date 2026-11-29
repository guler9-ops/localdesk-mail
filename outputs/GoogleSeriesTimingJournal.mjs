import {open,mkdir,lstat,rename,unlink} from 'node:fs/promises';
import {constants} from 'node:fs';
import {isAbsolute,dirname,basename,join,resolve} from 'node:path';
import {randomBytes} from 'node:crypto';
import {validateGoogleEditChanges} from './GoogleEditJournal.mjs';
import {googleSeriesTimingRule} from './GoogleSeriesTimingPlan.mjs';

const chains=new Map(), maximum=4_000_000;
const states=new Set(['prepared','dispatching','confirmed','observed','reviewed','rejected','conflict','cancelled']);
const terminal=new Set(['confirmed','observed','reviewed','rejected','conflict','cancelled']);
const plain=value=>!!value&&typeof value==='object'&&!Array.isArray(value)&&Object.getPrototypeOf(value)===Object.prototype;
const exact=(value,keys)=>plain(value)&&Object.keys(value).every(key=>keys.includes(key));
const string=(value,max)=>typeof value==='string'&&value.length<=max&&Buffer.from(value,'utf8').toString('utf8')===value&&!/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/.test(value);
const digest=value=>typeof value==='string'&&/^[a-f0-9]{64}$/.test(value);
const error=()=>new Error('Der Google-Serienänderungsverlauf ist nicht sicher verfügbar. Prüfen Sie die Serie vor einer neuen Änderung.');
function validateRow(row){
 if(!exact(row,['id','owner','version','state','createdAt','expiresAt','source','operation','selection','master','changes','targetLabel','private','sendUpdates','timing'])||!['series-time','series-count'].includes(row.operation)||!digest(row.id)||!digest(row.owner)||!Number.isSafeInteger(row.version)||row.version<1||!states.has(row.state)||!Number.isSafeInteger(row.createdAt)||row.createdAt<0||!Number.isSafeInteger(row.expiresAt)||row.expiresAt<=row.createdAt||row.expiresAt-row.createdAt>300000||typeof row.private!=='boolean'||!['none','all'].includes(row.sendUpdates)||!exact(row.targetLabel,['summary','truncated'])||!string(row.targetLabel.summary,1000)||typeof row.targetLabel.truncated!=='boolean')throw error();
 const source=row.source;
 if(!exact(source,['accountId','identity','generation','calendarId','providerId','eventId','etag'])||!digest(source.accountId)||!digest(source.identity)||!digest(source.generation)||!(source.calendarId==='primary'||digest(source.calendarId))||!string(source.providerId,1024)||!source.providerId||/[\x00-\x1f\x7f]/.test(source.providerId)||!string(source.eventId,1024)||!source.eventId||/[\x00-\x1f\x7f]/.test(source.eventId)||typeof source.etag!=='string'||!/^"[\x21\x23-\x7e]{1,254}"$/.test(source.etag))throw error();
 const selection=row.selection,master=row.master;
 if(!exact(selection,['eventId','etag','masterId','originalStartTimeHash'])||!string(selection.eventId,1024)||!selection.eventId||typeof selection.etag!=='string'||!/^"[\x21\x23-\x7e]{1,254}"$/.test(selection.etag)||selection.masterId!==source.eventId||!digest(selection.originalStartTimeHash))throw error();
 if(!exact(master,['masterId','etag','private','attendeeCount','organizerEmail','snapshot','invariant','recurrenceHash','timeHash','attendeesHash','unchangedHash'])||master.masterId!==source.eventId||master.etag!==source.etag||master.private!==row.private||!Number.isSafeInteger(master.attendeeCount)||master.attendeeCount<0||master.attendeeCount>10000||!string(master.organizerEmail,254)||!master.organizerEmail||!['snapshot','invariant','recurrenceHash','timeHash','attendeesHash','unchangedHash'].every(key=>digest(master[key])))throw error();
 const timing=row.timing;if(!exact(timing,['input','beforeHash','afterHash','inventoryHash','instancesHash','calculation'])||!['beforeHash','afterHash','inventoryHash','instancesHash'].every(key=>digest(timing[key]))||!exact(timing.calculation,['v','tzVersion','icuVersion'])||timing.calculation.v!==1||!string(timing.calculation.tzVersion,100)||!string(timing.calculation.icuVersion,100))throw error();
 if(row.operation==='series-time'){
  if(!exact(timing.input,['operation','startTime','endTime'])||timing.input.operation!=='time'||!['startTime','endTime'].every(key=>typeof timing.input[key]==='string'&&/^(?:[01]\d|2[0-3]):[0-5]\d$/.test(timing.input[key]))||!exact(row.changes,['start','end'])||Object.keys(row.changes).length!==2)throw error();validateGoogleEditChanges(row.changes);
 }else if(!exact(timing.input,['operation','count'])||timing.input.operation!=='count'||!Number.isSafeInteger(timing.input.count)||timing.input.count<1||timing.input.count>52||!exact(row.changes,['recurrence'])||!Array.isArray(row.changes.recurrence)||row.changes.recurrence.length!==1||!string(row.changes.recurrence[0],16000)||googleSeriesTimingRule(row.changes.recurrence[0]).count!==timing.input.count)throw error();
 if(Buffer.byteLength(JSON.stringify(row))>64000)throw error();return row;
}

function decode(text){
 let data;try{data=JSON.parse(text)}catch{throw error()}
 if(!exact(data,['version','rows'])||data.version!==1||!Array.isArray(data.rows)||data.rows.length>50)throw error();
 const ids=new Set();for(const row of data.rows){validateRow(row);if(ids.has(row.id))throw error();ids.add(row.id)}
 return data.rows;
}

// One server process owns this private device journal. The production bootstrap
// uses one loopback listener and one default journal namespace per port. All
// factories in that process share a per-path queue. Custom embedding/path
// overrides must preserve that single-owner rule; this is not a process lock.
export function openGoogleSeriesTimingJournal(path,{now=Date.now}={}){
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
  pendingForAdministrativeRecovery(){return transaction(rows=>({value:rows.filter(row=>row.state==='dispatching').map(row=>({
   recoveryId:row.id,eventId:row.source.eventId,owner:row.owner,createdAt:row.createdAt,operation:row.operation,private:row.private,
   source:Object.fromEntries(['accountId','identity','generation','calendarId'].map(key=>[key,row.source[key]]))
  }))}))},
  pending(owner){return transaction(rows=>({value:rows.filter(row=>row.owner===owner&&row.state==='dispatching').map(row=>({
   recoveryId:row.id,eventId:row.source.eventId,createdAt:row.createdAt,operation:row.operation,private:row.private,
   source:Object.fromEntries(['accountId','identity','generation','calendarId'].map(key=>[key,row.source[key]]))
  }))}))},
  insert(input){
   const row=structuredClone(input);validateRow(row);
   if(row.state!=='prepared'||row.version!==1||row.createdAt>now()||row.expiresAt<=now())return Promise.reject(error());
   return transaction(rows=>{
    if(rows.some(item=>item.id===row.id))throw error();
    // Never remove an unresolved dispatch, even after process restart or time passing.
    for(let index=rows.length-1;index>=0;index--)if(rows[index].state==='prepared'&&rows[index].expiresAt<=now()||terminal.has(rows[index].state)&&rows[index].createdAt<now()-86400000)rows.splice(index,1);
    while(rows.length>=50){const index=rows.findIndex(item=>terminal.has(item.state));if(index<0)break;rows.splice(index,1)}
    if(rows.length>=50)throw error();rows.push(row);return {write:true,value:row};
   });
  },
  transition(id,owner,version,state){
   if(!states.has(state))return Promise.reject(error());
   return transaction(rows=>{
    const row=rows.find(item=>item.id===id&&item.owner===owner);
    const allowed=row?.state==='prepared'?['dispatching','cancelled']:row?.state==='dispatching'?['confirmed','observed','reviewed','rejected','conflict']:[];
    if(!row||row.version!==version||!allowed.includes(state)||row.state==='prepared'&&row.expiresAt<=now())throw error();
    row.state=state;row.version++;validateRow(row);return {write:true,value:row};
   });
  }
 });
}
