import {open,mkdir,lstat,rename,unlink} from 'node:fs/promises';
import {constants} from 'node:fs';
import {isAbsolute,dirname,basename,join,resolve} from 'node:path';
import {randomBytes} from 'node:crypto';
import {domainToASCII} from 'node:url';
import {validateGoogleEditChanges} from './GoogleEditJournal.mjs';

const chains=new Map(), maximum=4_000_000;
const states=new Set(['prepared','dispatching','confirmed','observed','reviewed','rejected','conflict','cancelled']);
const terminal=new Set(['confirmed','observed','reviewed','rejected','conflict','cancelled']);
const plain=value=>!!value&&typeof value==='object'&&!Array.isArray(value)&&Object.getPrototypeOf(value)===Object.prototype;
const exact=(value,keys)=>plain(value)&&Object.keys(value).every(key=>keys.includes(key));
const string=(value,max)=>typeof value==='string'&&value.length<=max&&Buffer.from(value,'utf8').toString('utf8')===value&&!/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/.test(value);
const digest=value=>typeof value==='string'&&/^[a-f0-9]{64}$/.test(value);
const error=()=>new Error('Der Google-Kalendervorgang ist nicht sicher verfügbar. Prüfen Sie den Termin, bevor Sie erneut handeln.');

export function canonicalGoogleAttendeeEmail(value){
 if(typeof value!=='string'||value!==value.trim()||value.length>254)return '';
 const [local,domain,...extra]=value.split('@');if(extra.length||!local||local.length>64||!/^[A-Za-z0-9!#$%&'*+/=?^_`{|}~-]+(?:\.[A-Za-z0-9!#$%&'*+/=?^_`{|}~-]+)*$/.test(local)||!domain||!/^[\p{L}\p{M}\p{N}.\-。．｡]+$/u.test(domain))return '';
 const host=domainToASCII(domain).toLowerCase();if(!/^(?:[a-z\d](?:[a-z\d-]{0,61}[a-z\d])?\.)+(?:[a-z]{2,63}|xn--[a-z\d-]{1,58}[a-z\d])$/i.test(host)||local.length+1+host.length>254)return '';
 return local+'@'+host;
}
export function googleOperationAttendees(value){
 if(!Array.isArray(value)||value.length>50)throw new Error('Wählen Sie höchstens 50 gültige Teilnehmende.');
 const found=new Set();return value.map(item=>{const email=canonicalGoogleAttendeeEmail(item?.email);if(!exact(item,['email','optional'])||!email||typeof item.optional!=='boolean'||found.has(email.toLowerCase()))throw new Error('Teilnehmende benötigen eindeutige E-Mail-Adressen und eine klare erforderliche oder optionale Rolle.');found.add(email.toLowerCase());return {email,optional:item.optional}});
}
export function validateGoogleOperationEvent(event,{allowAttendees=true}={}){
 if(!exact(event,['summary','description','location','start','end','visibility','attendees'])||typeof event.summary!=='string'||!event.summary.trim()||!event.start||!event.end||!['default','private'].includes(event.visibility)||allowAttendees!==true&&Object.hasOwn(event,'attendees'))throw error();
 const {visibility,attendees,...fields}=event;validateGoogleEditChanges(fields);if(Object.hasOwn(event,'attendees'))googleOperationAttendees(attendees);
 if(Object.hasOwn(event,'attendees')&&Buffer.byteLength(JSON.stringify(event),'utf8')>60000)throw new Error('Die Angaben mit Teilnehmenden sind zu groß. Kürzen Sie Notizen oder wählen Sie weniger Teilnehmende.');
}
const validAssociation=v=>exact(v,['version','kind','scopeKey','originActivationId','bodyDigest','formDigest','provenance'])&&Object.keys(v).length===7&&v.version===1&&v.kind==='historical-create-unknown'&&digest(v.scopeKey)&&string(v.originActivationId,200)&&!!v.originActivationId&&digest(v.bodyDigest)&&digest(v.formDigest)&&['existing','missing'].includes(v.provenance);
function validateRow(row){
 if(!exact(row,['id','owner','version','state','createdAt','expiresAt','source','payload','effects','operation','association'])||!['create','delete'].includes(row.operation)||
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
   (row.operation==='delete'?(typeof source.etag!=='string'||!/^"[\x21\x23-\x7e]{1,254}"$/.test(source.etag)):(source.etag!==undefined||!/^[a-f0-9]{64}$/.test(source.eventId))))throw error();
 if(row.effects.series)throw error();
 if(row.association!==undefined&&(!validAssociation(row.association)||row.operation!=='create'||row.state!=='reviewed'))throw error();
 if(row.association?.provenance==='missing'){if(row.payload!==null||row.effects.private!==true||row.effects.attendeesUnknown!==true||row.effects.attendeeCount!==0)throw error()}else if(row.operation==='create'){validateGoogleOperationEvent(row.payload);if(row.effects.private!==(row.payload.visibility==='private')||row.effects.attendeeCount!==(row.payload.attendees?.length||0)||row.effects.attendeesUnknown)throw error()}else if(!exact(row.payload,[]))throw error();
 if(Buffer.byteLength(JSON.stringify(row),'utf8')>64_000)throw error();
 return row;
}

function decode(text){
 let data;try{data=JSON.parse(text)}catch{throw error()}
 if(!exact(data,['kind','version','rows'])||data.kind!=='google-calendar-operations'||data.version!==1||!Array.isArray(data.rows)||data.rows.length>50)throw error();
 const ids=new Set();for(const row of data.rows){validateRow(row);if(ids.has(row.id))throw error();ids.add(row.id)}
 return data.rows;
}

// One server process owns this private device journal. The production bootstrap
// uses one loopback listener and one default journal namespace per port. All
// factories in that process share a per-path queue. Custom embedding/path
// overrides must preserve that single-owner rule; this is not a process lock.
export function openGoogleOperationJournal(path,{now=Date.now}={}){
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
  const bytes=Buffer.from(JSON.stringify({kind:'google-calendar-operations',version:1,rows}));if(bytes.length>maximum)throw error();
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
   recoveryId:row.id,operation:row.operation,eventId:row.source.eventId,owner:row.owner,createdAt:row.createdAt,effects:row.effects,
   source:Object.fromEntries(['accountId','identity','generation','calendarId'].map(key=>[key,row.source[key]]))
  }))}))},
  pending(owner){return transaction(rows=>({value:rows.filter(row=>row.owner===owner&&row.state==='dispatching').map(row=>({
   recoveryId:row.id,operation:row.operation,eventId:row.source.eventId,createdAt:row.createdAt,effects:row.effects,
   source:Object.fromEntries(['accountId','identity','generation','calendarId'].map(key=>[key,row.source[key]]))
  }))}))},
  insert(input){
   const row=structuredClone(input);validateRow(row);
   if(row.state!=='prepared'||row.version!==1||row.createdAt>now()||row.expiresAt<=now())return Promise.reject(error());
   return transaction(rows=>{
    if(rows.some(item=>item.id===row.id))throw error();
    // Never remove an unresolved dispatch, even after process restart or time passing.
    for(let index=rows.length-1;index>=0;index--)if(rows[index].state==='prepared'&&rows[index].expiresAt<=now()||terminal.has(rows[index].state)&&rows[index].state!=='reviewed'&&!rows[index].association&&rows[index].createdAt<now()-86400000)rows.splice(index,1);
    while(rows.length>=50){const index=rows.findIndex(item=>terminal.has(item.state)&&item.state!=='reviewed'&&!item.association);if(index<0)break;rows.splice(index,1)}
    if(rows.length>=50)throw error();rows.push(row);return {write:true,value:row};
   });
  },
  reviewCreateAssociation(input){
   const value=structuredClone(input),association=value.association;
   if(!exact(value,['id','owner','source','association'])||Object.keys(value).length!==4||!digest(value.id)||!digest(value.owner)||!validAssociation({...association,provenance:'missing'})||Object.keys(association).length!==6)return Promise.reject(error());
   return transaction(rows=>{
    const row=rows.find(item=>item.id===value.id);
    if(row){
     if(row.operation!=='create'||['accountId','identity','calendarId','eventId'].some(k=>row.source[k]!==value.source[k]))throw error();
     if(row.association){if(Object.keys(association).some(k=>JSON.stringify(row.association[k])!==JSON.stringify(association[k])))throw error();return {value:row}}
     if(row.state!=='dispatching'&&!(row.state==='prepared'&&row.expiresAt<=now()))throw error();
     row.state='reviewed';row.version++;row.association={...association,provenance:'existing'};validateRow(row);return {write:true,value:row};
    }
    if(rows.length>=50)throw error();
    const createdAt=now(),note={id:value.id,owner:value.owner,version:1,operation:'create',state:'reviewed',createdAt,expiresAt:createdAt+300000,source:value.source,payload:null,effects:{private:true,series:false,attendeeCount:0,attendeesUnknown:true},association:{...association,provenance:'missing'}};
    validateRow(note);rows.push(note);return {write:true,value:note};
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
