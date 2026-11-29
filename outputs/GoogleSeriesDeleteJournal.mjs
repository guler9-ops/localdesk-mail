import {open,mkdir,lstat,rename,unlink} from 'node:fs/promises';
import {constants} from 'node:fs';
import {isAbsolute,dirname,basename,join,resolve} from 'node:path';
import {randomBytes} from 'node:crypto';
import {validateGoogleEditChanges} from './GoogleEditJournal.mjs';
import {googleSeriesHash} from './GoogleSeriesPlan.mjs';

const chains=new Map(), maximum=4_000_000;
const states=new Set(['prepared','dispatching','confirmed','observed','reviewed','rejected','conflict','cancelled']);
const terminal=new Set(['confirmed','observed','reviewed','rejected','conflict','cancelled']);
const plain=value=>!!value&&typeof value==='object'&&!Array.isArray(value)&&Object.getPrototypeOf(value)===Object.prototype;
const exact=(value,keys)=>plain(value)&&Object.keys(value).sort().join()===keys.slice().sort().join();
const string=(value,max)=>typeof value==='string'&&value.length<=max&&Buffer.from(value,'utf8').toString('utf8')===value&&!/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/.test(value);
const digest=value=>typeof value==='string'&&/^[a-f0-9]{64}$/.test(value);
const eventId=value=>string(value,1024)&&!!value&&!['.','..'].includes(value)&&!/[\r\n\t]/.test(value);
const tag=value=>typeof value==='string'&&/^"[\x21\x23-\x7e]{1,254}"$/.test(value);
const error=()=>new Error('Der eigene Google-Serienlöschverlauf ist nicht sicher verfügbar. Prüfen Sie den ursprünglichen Vorgang.');
export function googleDeleteSlot(value){
 if(!plain(value)||Object.keys(value).some(k=>!['date','dateTime','timeZone'].includes(k)))throw error();
 let end,key;if(value.date!==undefined){end={date:new Date(Date.parse(value.date+'T00:00:00Z')+86400000).toISOString().slice(0,10)};key='D:'+value.date}else{end={dateTime:new Date(Date.parse(value.dateTime)+1000).toISOString(),...(value.timeZone!==undefined?{timeZone:value.timeZone}:{})};const whole=String(value.dateTime).replace(/\.\d+(?=Z|[+-]\d\d:\d\d$)/,'');const fraction=/\.(\d{1,9})(?=Z|[+-]\d\d:\d\d$)/.exec(String(value.dateTime))?.[1]||'';key='T:'+(BigInt(Date.parse(whole))*1000000n+BigInt(fraction.padEnd(9,'0')))}
 validateGoogleEditChanges({start:value,end});return {type:value.date!==undefined?'date':'instant',key};
}
function validateRow(row,profile='organizer-delete-v1'){
 const removal=profile==='invitation-remove-v1';
 if(!exact(row,['id','owner','version','state','createdAt','expiresAt','operation','source','selection','master','inventory','effects','preview',...(removal?['copy']:[])])||!digest(row.id)||!digest(row.owner)||!Number.isSafeInteger(row.version)||row.version<1||!states.has(row.state)||!Number.isSafeInteger(row.createdAt)||row.createdAt<0||!Number.isSafeInteger(row.expiresAt)||row.expiresAt<=row.createdAt||row.expiresAt-row.createdAt>300000||!(removal?['event-remove','occurrence-remove']:['series-delete','occurrence-delete']).includes(row.operation))throw error();
 const s=row.source,m=row.master,q=row.selection,i=row.inventory,e=row.effects,p=row.preview;
 if(!exact(s,['accountId','identity','generation','calendarId','providerId','eventId','etag'])||!['accountId','identity','generation'].every(k=>digest(s[k]))||!(s.calendarId==='primary'||digest(s.calendarId))||!eventId(s.providerId)||!eventId(s.eventId)||!tag(s.etag))throw error();
 if(!exact(m,['id','etag','snapshot','uidHash'])||!eventId(m.id)||!tag(m.etag)||!digest(m.snapshot)||!digest(m.uidHash))throw error();
 if(!exact(q,['eventId','etag','masterId','slot','slotHash','hash'])||!eventId(q.eventId)||!tag(q.etag)||q.masterId!==m.id||!digest(q.hash)||!digest(q.slotHash)||googleSeriesHash(q.slot)!==q.slotHash)throw error();
 if(q.slot===null){if(q.eventId!==m.id||q.etag!==m.etag||!['series-delete','event-remove'].includes(row.operation))throw error()}else{googleDeleteSlot(q.slot);if(q.eventId===m.id)throw error()}
 if(s.eventId!==(row.operation==='series-delete'?m.id:q.eventId)||s.etag!==(row.operation==='series-delete'?m.etag:q.etag))throw error();
 if(!exact(i,['hash','exceptions','cancelled','unknownPrivate'])||!digest(i.hash)||!Number.isSafeInteger(i.exceptions)||i.exceptions<0||i.exceptions>1000||!Number.isSafeInteger(i.cancelled)||i.cancelled<0||i.cancelled>i.exceptions||typeof i.unknownPrivate!=='boolean')throw error();
 if(!exact(e,['private','series','attendeeCount','attendeesUnknown'])||typeof e.private!=='boolean'||(removal?e.series!==(q.slot!==null):e.series!==true)||!Number.isSafeInteger(e.attendeeCount)||e.attendeeCount<0||e.attendeeCount>10000||typeof e.attendeesUnknown!=='boolean')throw error();
 if(!exact(p,['title','truncated','masterTitle','masterTitleTruncated','start','end'])||!string(p.title,1000)||!string(p.masterTitle,1000)||typeof p.truncated!=='boolean'||typeof p.masterTitleTruncated!=='boolean')throw error();validateGoogleEditChanges({start:p.start,end:p.end});
 if(removal){const c=row.copy;if(!exact(c,['calendarEmail','selfEmail','organizerEmail','selfHash','kind'])||!['calendarEmail','selfEmail','organizerEmail'].every(k=>string(c[k],254)&&/^[^\s@]+@[^\s@]+$/.test(c[k]))||c.calendarEmail.toLowerCase()!==c.selfEmail.toLowerCase()||c.organizerEmail.toLowerCase()===c.calendarEmail.toLowerCase()||!digest(c.selfHash)||c.kind!==(q.slot===null?'independent':'occurrence')||row.operation!==(q.slot===null?'event-remove':'occurrence-remove'))throw error()}
 if(Buffer.byteLength(JSON.stringify(row))>64000)throw error();return row;
}

function decode(text,profile){
 let data;try{data=JSON.parse(text)}catch{throw error()}
 if(!exact(data,['kind','version','rows'])||data.kind!==(profile==='invitation-remove-v1'?'google-calendar-invitation-remove':'google-calendar-series-delete')||data.version!==1||!Array.isArray(data.rows)||data.rows.length>50)throw error();
 const ids=new Set();for(const row of data.rows){validateRow(row,profile);if(ids.has(row.id))throw error();ids.add(row.id)}
 return data.rows;
}

// One server process owns this private device journal. The production bootstrap
// uses one loopback listener and one default journal namespace per port. All
// factories in that process share a per-path queue. Custom embedding/path
// overrides must preserve that single-owner rule; this is not a process lock.
export function openGoogleSeriesDeleteJournal(path,{now=Date.now,profile='organizer-delete-v1'}={}){
 if(!['organizer-delete-v1','invitation-remove-v1'].includes(profile))throw error();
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
   return decode(text,profile);
  }finally{await file.close()}
 }
 async function write(rows){
  const bytes=Buffer.from(JSON.stringify({kind:profile==='invitation-remove-v1'?'google-calendar-invitation-remove':'google-calendar-series-delete',version:1,rows}));if(bytes.length>maximum)throw error();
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
 return Object.freeze({profile,
  get(id,owner){return transaction(rows=>({value:rows.find(row=>row.id===id&&row.owner===owner)||null}))},
  getForAdministrativeRecovery(id){return transaction(rows=>({value:rows.find(row=>row.id===id)||null}))},
  conflicts(){return transaction(rows=>({value:rows.filter(row=>row.state==='dispatching').map(row=>({recoveryId:row.id,eventId:row.master.id,operation:row.operation,effects:row.effects,source:row.source}))}))},
  pendingForAdministrativeRecovery(){return transaction(rows=>({value:rows.filter(row=>row.state==='dispatching').map(row=>({
   recoveryId:row.id,operation:row.operation,eventId:row.master.id,owner:row.owner,createdAt:row.createdAt,effects:row.effects,
   source:Object.fromEntries(['accountId','identity','generation','calendarId'].map(key=>[key,row.source[key]]))
  }))}))},
  pending(owner){return transaction(rows=>({value:rows.filter(row=>row.owner===owner&&row.state==='dispatching').map(row=>({
   recoveryId:row.id,operation:row.operation,eventId:row.master.id,createdAt:row.createdAt,effects:row.effects,
   source:Object.fromEntries(['accountId','identity','generation','calendarId'].map(key=>[key,row.source[key]]))
  }))}))},
  insert(input){
   const row=structuredClone(input);validateRow(row,profile);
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
    row.state=state;row.version++;validateRow(row,profile);return {write:true,value:row};
   });
  }
 });
}
