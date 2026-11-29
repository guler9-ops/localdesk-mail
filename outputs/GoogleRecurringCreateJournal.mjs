import {open,mkdir,lstat,rename,unlink} from 'node:fs/promises';
import {constants} from 'node:fs';
import {isAbsolute,dirname,basename,join,resolve} from 'node:path';
import {randomBytes} from 'node:crypto';
import {validateStoredGoogleRecurringCreate,googleRecurringSemanticHash} from './GoogleRecurringCreatePlan.mjs';
import {canonicalGoogleAttendeeEmail} from './GoogleOperationJournal.mjs';
const chains=new Map(), maximum=4_000_000;
const states=new Set(['prepared','dispatching','confirmed','observed','reviewed','rejected','conflict','cancelled']);
const terminal=new Set(['confirmed','observed','reviewed','rejected','conflict','cancelled']);
const plain=value=>!!value&&typeof value==='object'&&!Array.isArray(value)&&Object.getPrototypeOf(value)===Object.prototype;
const exact=(value,keys)=>plain(value)&&Object.keys(value).every(key=>keys.includes(key));
const string=(value,max)=>typeof value==='string'&&value.length<=max&&Buffer.from(value,'utf8').toString('utf8')===value&&!/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/.test(value);
const digest=value=>typeof value==='string'&&/^[a-f0-9]{64}$/.test(value);
const error=()=>new Error('Der Google-Serienanlagenverlauf ist nicht sicher verfügbar. Prüfen Sie den ursprünglichen Vorgang vor einer weiteren Anlage.');

const protectedStates=new Set(['dispatching','observed','reviewed']);
const stable=(a,b)=>['accountId','identity','calendarId'].every(key=>a[key]===b[key]);
const relatedStates=new Set([...protectedStates,'confirmed']);
const protectedRow=row=>protectedStates.has(row.state)||row.state==='confirmed'&&row.deliveryAcknowledged!==true;
const related=(rows,row)=>rows.filter(item=>item.id!==row.id&&protectedRow(item)&&stable(item.source,row.source)&&item.semanticHash===row.semanticHash);
function validateRow(row){
 if(!exact(row,['id','owner','version','state','createdAt','expiresAt','source','payload','wizard','parts','calculation','semanticHash','effects','operation','additional','expectedOrganizer','sendUpdates','deliveryAcknowledged','supersededBy'])||row.operation!=='recurring-create'||!digest(row.id)||!digest(row.owner)||!Number.isSafeInteger(row.version)||row.version<1||!states.has(row.state)||!Number.isSafeInteger(row.createdAt)||row.createdAt<0||!Number.isSafeInteger(row.expiresAt)||row.expiresAt<=row.createdAt||row.expiresAt-row.createdAt>300000||!digest(row.semanticHash)||!canonicalGoogleAttendeeEmail(row.expectedOrganizer)||!['none','all'].includes(row.sendUpdates)||typeof row.deliveryAcknowledged!=='boolean'||row.deliveryAcknowledged&&row.state!=='confirmed'||row.supersededBy!==null&&(!digest(row.supersededBy)||row.state!=='conflict'))throw error();
 const source=row.source;if(!exact(source,['accountId','identity','generation','calendarId','providerId','eventId'])||!['accountId','identity','generation','eventId'].every(key=>digest(source[key]))||!(source.calendarId==='primary'||digest(source.calendarId))||!string(source.providerId,1024)||!source.providerId||/[\x00-\x1f\x7f]/.test(source.providerId))throw error();
 if(source.providerId!=='primary'&&canonicalGoogleAttendeeEmail(source.providerId).toLowerCase()!==row.expectedOrganizer.toLowerCase())throw error();
 const plan=validateStoredGoogleRecurringCreate(row.payload,row.wizard,row.parts,row.calculation);
 if(row.semanticHash!==googleRecurringSemanticHash(row.payload)||!exact(row.effects,Object.keys(plan.effects))||Object.entries(plan.effects).some(([key,value])=>row.effects[key]!==value))throw error();
 const extra=row.additional;if(!exact(extra,['acknowledgedAt','prior'])||!Number.isSafeInteger(extra.acknowledgedAt)||extra.acknowledgedAt<0||extra.acknowledgedAt>row.createdAt||!Array.isArray(extra.prior)||extra.prior.length>200||extra.prior.length===0&&extra.acknowledgedAt!==0||extra.prior.length>0&&extra.acknowledgedAt===0)throw error();const seen=new Set();
 for(const item of extra.prior){if(!exact(item,['id','version','state'])||!digest(item.id)||item.id===row.id||seen.has(item.id)||!Number.isSafeInteger(item.version)||item.version<2||!relatedStates.has(item.state))throw error();seen.add(item.id)}
 if(Buffer.byteLength(JSON.stringify(row))>128000)throw error();return row;
}
function checkAdditional(rows,row){
 const actual=related(rows,row),expected=row.additional.prior;
 if(actual.length!==expected.length||actual.some(item=>!expected.some(previous=>previous.id===item.id&&previous.version===item.version&&previous.state===item.state))){const failure=new Error('Eine gleiche frühere Serienanlage ist ungeklärt oder ihr Status wurde geändert. Prüfen Sie den ursprünglichen Vorgang und bestätigen Sie eine weitere Anlage neu ausdrücklich.');failure.code='recurring_additional_consent_required';throw failure}
}
function decode(text){
 let data;try{data=JSON.parse(text)}catch{throw error()}
 if(!exact(data,['kind','version','rows'])||data.kind!=='google-recurring-create'||data.version!==1||!Array.isArray(data.rows)||data.rows.length>200)throw error();
 const ids=new Set();for(const row of data.rows){validateRow(row);if(ids.has(row.id))throw error();ids.add(row.id)}
 return data.rows;
}

// One server process owns this private device journal. The production bootstrap
// uses one loopback listener and one default journal namespace per port. All
// factories in that process share a per-path queue. Custom embedding/path
// overrides must preserve that single-owner rule; this is not a process lock.
export function openGoogleRecurringCreateJournal(path,{now=Date.now}={}){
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
  const bytes=Buffer.from(JSON.stringify({kind:'google-recurring-create',version:1,rows}));if(bytes.length>maximum)throw error();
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
  preparedIds(){return transaction(rows=>({value:rows.filter(row=>row.state==='prepared'&&row.expiresAt>now()).map(row=>row.id)}))},
  related(source,semanticHash){return transaction(rows=>({value:rows.filter(row=>protectedRow(row)&&stable(row.source,source)&&row.semanticHash===semanticHash)}))},
  acknowledge(id,owner,eventId,source,version){return transaction(rows=>{const row=rows.find(row=>row.id===id&&row.owner===owner);if(!row||row.state!=='confirmed'||row.source.eventId!==eventId||!['accountId','identity','generation','calendarId'].every(key=>row.source[key]===source[key]))throw error();if(row.deliveryAcknowledged)return {value:row};if(row.version!==version)throw error();row.deliveryAcknowledged=true;row.version++;validateRow(row);return {write:true,value:row}})},
  pendingForAdministrativeRecovery(){return transaction(rows=>({value:rows.filter(row=>row.state==='dispatching'||row.state==='confirmed'&&!row.deliveryAcknowledged).map(row=>({
   recoveryId:row.id,operation:row.operation,eventId:row.source.eventId,owner:row.owner,createdAt:row.createdAt,effects:row.effects,state:row.state,
   source:Object.fromEntries(['accountId','identity','generation','calendarId'].map(key=>[key,row.source[key]]))
  }))}))},
  pending(owner){return transaction(rows=>({value:rows.filter(row=>row.owner===owner&&(row.state==='dispatching'||row.state==='confirmed'&&!row.deliveryAcknowledged)).map(row=>({
   recoveryId:row.id,operation:row.operation,eventId:row.source.eventId,createdAt:row.createdAt,effects:row.effects,state:row.state,
   source:Object.fromEntries(['accountId','identity','generation','calendarId'].map(key=>[key,row.source[key]]))
  }))}))},
  insert(input){
   const row=structuredClone(input);validateRow(row);
   if(row.state!=='prepared'||row.version!==1||row.createdAt>now()||row.expiresAt<=now())return Promise.reject(error());
   return transaction(rows=>{
    if(rows.some(item=>item.id===row.id||item.source.eventId===row.source.eventId&&stable(item.source,row.source)))throw error();
    // Never evict uncertain historical acceptance (including observed/reviewed)
    // merely to forget the concrete older ID before an additional same create.
    for(let index=rows.length-1;index>=0;index--)if(rows[index].state==='prepared'&&rows[index].expiresAt<=now()||terminal.has(rows[index].state)&&!protectedRow(rows[index])&&rows[index].createdAt<now()-86400000)rows.splice(index,1);
    while(rows.length>=200){const index=rows.findIndex(item=>terminal.has(item.state)&&!protectedRow(item));if(index<0)break;rows.splice(index,1)}
    if(rows.length>=200||rows.filter(item=>item.state==='prepared').length>=50)throw error();checkAdditional(rows,row);rows.push(row);return {write:true,value:row};
   });
  },
  transition(id,owner,version,state){
   if(!states.has(state))return Promise.reject(error());
   return transaction(rows=>{
    const row=rows.find(item=>item.id===id&&item.owner===owner);
    const allowed=row?.state==='prepared'?['dispatching','cancelled']:row?.state==='dispatching'?['confirmed','observed','reviewed','rejected','conflict']:[];
    if(!row||row.version!==version||!allowed.includes(state)||row.state==='prepared'&&row.expiresAt<=now())throw error();
    if(state==='dispatching'){checkAdditional(rows,row);for(const other of rows)if(other.id!==row.id&&other.state==='prepared'&&stable(other.source,row.source)&&other.semanticHash===row.semanticHash){other.state='conflict';other.supersededBy=row.id;other.version++;validateRow(other)}}
    row.state=state;row.version++;validateRow(row);return {write:true,value:row};
   });
  }
 });
}
