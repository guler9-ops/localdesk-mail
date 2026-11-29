import {open,mkdir,lstat,rename,unlink} from 'node:fs/promises';
import {constants} from 'node:fs';
import {isAbsolute,dirname,basename,join,resolve} from 'node:path';
import {randomBytes} from 'node:crypto';
import{googleEditHistoricalKind,validateGoogleEditHistoricalRow,validateGoogleEditHistoricalAssociation,googleEditChangesDigest,canonicalGoogleEditChanges}from'./GoogleEditHistoricalNotes.mjs';

const chains=new Map(), maximum=4_000_000;
const states=new Set(['prepared','dispatching','confirmed','observed','reviewed','rejected','conflict','cancelled']);
const terminal=new Set(['confirmed','observed','reviewed','rejected','conflict','cancelled']);
const plain=value=>!!value&&typeof value==='object'&&!Array.isArray(value)&&Object.getPrototypeOf(value)===Object.prototype;
const exact=(value,keys)=>plain(value)&&Object.keys(value).every(key=>keys.includes(key));
const string=(value,max)=>typeof value==='string'&&value.length<=max&&Buffer.from(value,'utf8').toString('utf8')===value&&!/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/.test(value);
const digest=value=>typeof value==='string'&&/^[a-f0-9]{64}$/.test(value);
const date=value=>typeof value==='string'&&/^\d{4}-\d\d-\d\d$/.test(value)&&Number.isFinite(Date.parse(value+'T00:00:00Z'))&&new Date(value+'T00:00:00Z').toISOString().slice(0,10)===value;
const dateTime=value=>{
 if(typeof value!=='string'||value.length>64||!/^\d{4}-\d\d-\d\dT(?:[01]\d|2[0-3]):[0-5]\d:[0-5]\d(?:\.\d{1,9})?(?:Z|[+-](?:[01]\d|2[0-3]):[0-5]\d)$/.test(value))return false;
 return date(value.slice(0,10))&&Number.isFinite(Date.parse(value));
};
const error=()=>new Error('Der Google-Kalenderänderungsverlauf ist nicht sicher verfügbar. Prüfen Sie den aktuellen Termin, bevor Sie erneut ändern.');

function validateChanges(changes){
 if(!exact(changes,['summary','description','location','start','end'])||!Object.keys(changes).length)throw error();
 for(const [key,max] of [['summary',500],['description',32000],['location',1000]]){
  if(Object.hasOwn(changes,key)&&!string(changes[key],max))throw error();
 }
 for(const key of ['start','end'])if(Object.hasOwn(changes,key)){
  const value=changes[key];
  if(!exact(value,['date','dateTime','timeZone'])||
   !(date(value.date)&&value.dateTime===undefined&&value.timeZone===undefined||
     dateTime(value.dateTime)&&value.date===undefined&&
     (value.timeZone===undefined||typeof value.timeZone==='string'&&/^[A-Za-z0-9_+/-]{1,100}$/.test(value.timeZone))))throw error();
  if(value.timeZone!==undefined){try{new Intl.DateTimeFormat('en',{timeZone:value.timeZone})}catch{throw error()}}
 }
 if(Object.hasOwn(changes,'start')!==Object.hasOwn(changes,'end'))throw error();
 if(changes.start&&(Boolean(changes.start.date)!==Boolean(changes.end.date)||
  (changes.start.date?changes.end.date<=changes.start.date:Date.parse(changes.end.dateTime)<=Date.parse(changes.start.dateTime))))throw error();
 if(Buffer.byteLength(JSON.stringify(changes),'utf8')>60_000)throw error();
}
export function validateGoogleEditChanges(changes){
 try{validateChanges(changes)}catch{throw new Error('Prüfen Sie Textlängen, gültige Zeichen und Anfang/Ende der Terminänderung.')}
}

function validateRow(row){
 if(row?.kind===googleEditHistoricalKind)return validateGoogleEditHistoricalRow(row,validateRow);
 if(!exact(row,['id','owner','version','state','createdAt','expiresAt','source','changes','effects'])||
  !digest(row.id)||!digest(row.owner)||!Number.isSafeInteger(row.version)||row.version<1||!states.has(row.state)||
  !Number.isSafeInteger(row.createdAt)||row.createdAt<0||!Number.isSafeInteger(row.expiresAt)||
  row.expiresAt<=row.createdAt||row.expiresAt-row.createdAt>300_000)throw error();
 if(!exact(row.effects,['attendeeCount','attendeesUnknown','series','private'])||!Number.isInteger(row.effects.attendeeCount)||row.effects.attendeeCount<0||row.effects.attendeeCount>10000||typeof row.effects.attendeesUnknown!=='boolean'||typeof row.effects.series!=='boolean'||typeof row.effects.private!=='boolean')throw error();
 const source=row.source;
 if(!exact(source,['accountId','identity','generation','calendarId','providerId','eventId','etag'])||
  !digest(source.accountId)||!digest(source.identity)||!digest(source.generation)||
  !(source.calendarId==='primary'||digest(source.calendarId))||
  !string(source.providerId,1024)||!source.providerId||/[\x00-\x1f\x7f]/.test(source.providerId)||
  !string(source.eventId,1024)||!source.eventId||/[\x00-\x1f\x7f]/.test(source.eventId)||
  typeof source.etag!=='string'||!/^"[\x21\x23-\x7e]{1,254}"$/.test(source.etag))throw error();
 validateChanges(row.changes);
 if(Buffer.byteLength(JSON.stringify(row),'utf8')>64_000)throw error();
 return row;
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
export function openGoogleEditJournal(path,{now=Date.now}={}){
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
   recoveryId:row.id,eventId:row.source.eventId,owner:row.owner,createdAt:row.createdAt,effects:row.effects,
   source:Object.fromEntries(['accountId','identity','generation','calendarId'].map(key=>[key,row.source[key]]))
  }))}))},
  pending(owner){return transaction(rows=>({value:rows.filter(row=>row.owner===owner&&row.state==='dispatching').map(row=>({
   recoveryId:row.id,eventId:row.source.eventId,createdAt:row.createdAt,effects:row.effects,
   source:Object.fromEntries(['accountId','identity','generation','calendarId'].map(key=>[key,row.source[key]]))
  }))}))},
  reviewHistorical(input){
   if(!exact(input,['recoveryId','owner','expectedVersion','source','association'])||!digest(input.recoveryId)||!digest(input.owner)||!Number.isSafeInteger(input.expectedVersion)||input.expectedVersion<0)return Promise.reject(error());
   const requested=structuredClone(input);validateGoogleEditHistoricalAssociation(requested.association);
   return transaction(rows=>{const index=rows.findIndex(row=>row.id===requested.recoveryId),previous=index<0?null:rows[index],time=now();
    if((previous?.version||0)!==requested.expectedVersion)throw error();
    if(previous?.kind===googleEditHistoricalKind){validateRow(previous);const {provenance,...association}=previous.association;if(canonicalGoogleEditChanges(association)!==canonicalGoogleEditChanges(requested.association)||canonicalGoogleEditChanges(previous.source)!==canonicalGoogleEditChanges(requested.source))throw error();return {value:previous}}
    if(previous){validateRow(previous);if(!['prepared','dispatching'].includes(previous.state)||previous.state==='prepared'&&previous.expiresAt>time||canonicalGoogleEditChanges(previous.source)!==canonicalGoogleEditChanges(requested.source)||googleEditChangesDigest(previous.changes)!==requested.association.changesDigest)throw error()}
    const row={id:requested.recoveryId,kind:googleEditHistoricalKind,owner:previous?.owner||requested.owner,version:(previous?.version||0)+1,state:'reviewed',createdAt:time,expiresAt:time+300000,source:previous?structuredClone(previous.source):requested.source,changes:null,effects:previous?structuredClone(previous.effects):{private:true,series:false,attendeeCount:0,attendeesUnknown:true},association:{...requested.association,provenance:previous?'existing':'missing'},original:previous?structuredClone(previous):null};validateRow(row);
    if(index<0){if(rows.length>=50)throw error();rows.push(row)}else rows[index]=row;
    return {write:true,value:row};
   });
  },
  insert(input){
   const row=structuredClone(input);validateRow(row);
   if(row.state!=='prepared'||row.version!==1||row.createdAt>now()||row.expiresAt<=now())return Promise.reject(error());
   return transaction(rows=>{
    if(rows.some(item=>item.id===row.id))throw error();
    // Never remove an unresolved dispatch, even after process restart or time passing.
    for(let index=rows.length-1;index>=0;index--)if(rows[index].state==='prepared'&&rows[index].expiresAt<=now()||rows[index].kind!==googleEditHistoricalKind&&terminal.has(rows[index].state)&&rows[index].createdAt<now()-86400000)rows.splice(index,1);
    while(rows.length>=50){const index=rows.findIndex(item=>item.kind!==googleEditHistoricalKind&&terminal.has(item.state));if(index<0)break;rows.splice(index,1)}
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
