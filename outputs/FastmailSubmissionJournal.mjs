import {open,mkdir,lstat,rename,unlink} from 'node:fs/promises';
import {constants} from 'node:fs';
import {isAbsolute,dirname,basename,join,resolve} from 'node:path';
import {randomBytes,randomUUID} from 'node:crypto';
const chains=new Map(),runtimeKeys=new Map(),maximum=500_000;
const states=new Set(['drafting','draft-created','submitting','accepted','unknown','rejected','observed','reviewed']);
const terminal=new Set(['accepted','rejected','observed','reviewed']);
const error=()=>Object.assign(new Error('Der lokale Fastmail-Versandverlauf kann nicht sicher gespeichert werden. Es wird kein weiterer Versand gestartet.'),{code:'journal'});
const exact=(value,keys)=>value&&typeof value==='object'&&!Array.isArray(value)&&Object.keys(value).every(key=>keys.includes(key));
const digest=value=>typeof value==='string'&&/^[a-f0-9]{64}$/.test(value);
const id=value=>typeof value==='string'&&/^[A-Za-z0-9_-]{1,255}$/.test(value);
function validate(row){
 if(!exact(row,['id','revision','owner','source','fingerprint','state','createdAt','emailId','submissionId','messageId'])||!digest(row.id)||!digest(row.revision)||!digest(row.owner)||!digest(row.fingerprint)||!states.has(row.state)||!Number.isSafeInteger(row.createdAt)||row.createdAt<0||!exact(row.source,['provider','identity','connection'])||row.source.provider!=='fastmail'||!digest(row.source.connection)||!digest(row.source.identity)||row.emailId!==undefined&&!id(row.emailId)||row.submissionId!==undefined&&!id(row.submissionId)||typeof row.messageId!=='string'||!/^<[a-f0-9]{64}@outlook-local.invalid>$/.test(row.messageId))throw error();return row;
}
function decode(text){let data;try{data=JSON.parse(text)}catch{throw error()}if(!exact(data,['version','rows'])||data.version!==1||!Array.isArray(data.rows)||data.rows.length>50)throw error();data.rows.forEach(validate);if(new Set(data.rows.map(row=>row.id)).size!==data.rows.length)throw error();return data.rows}
// Same private-path queue in one authoritative bridge process. Like the existing
// calendar journal this is not a cross-process file lock; embedding must preserve
// one bridge owner per journal path. All unknown dispatches survive restart.
export function openFastmailSubmissionJournal(path,{now=Date.now}={}){
 if(typeof path!=='string'||!isAbsolute(path)||!basename(path)||['.','..'].includes(basename(path)))throw error();path=resolve(path);const runtimeKey=runtimeKeys.get(path)||Symbol('private-fastmail-journal-runtime');runtimeKeys.set(path,runtimeKey);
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
   const failure=error();if(renamed)failure.fastmailJournalUncertain=true;throw failure;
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
  runtimeKey,
  list(owner){return transaction(rows=>({value:rows.filter(row=>row.owner===owner)}))},
  get(id,owner){return transaction(rows=>({value:rows.find(row=>row.id===id&&row.owner===owner)||null}))},
  claim(input){
   const row={...structuredClone(input),revision:randomBytes(32).toString('hex'),state:'drafting',createdAt:now()};validate(row);
   return transaction(rows=>{if(rows.some(item=>item.id===row.id))throw Object.assign(error(),{code:'journal-conflict'});const pending=rows.find(item=>item.owner===row.owner&&item.source.identity===row.source.identity&&item.fingerprint===row.fingerprint&&!terminal.has(item.state));if(pending)throw Object.assign(error(),{code:'submission-unconfirmed',fastmailStatusId:pending.id});while(rows.length>=50){const index=rows.findIndex(item=>terminal.has(item.state));if(index<0)throw error();rows.splice(index,1)}rows.push(row);return {write:true,value:row}});
  },
  update(id,owner,revision,changes){
   if(!exact(changes,['state','emailId','submissionId']))return Promise.reject(error());
   return transaction(rows=>{const index=rows.findIndex(row=>row.id===id&&row.owner===owner&&row.revision===revision);if(index<0)throw error();const row=rows[index];
    const allowed=row.state==='drafting'?['draft-created','rejected','unknown','reviewed']:row.state==='draft-created'?['submitting','rejected','reviewed']:row.state==='submitting'?['accepted','rejected','unknown','observed','reviewed']:row.state==='unknown'?['observed','reviewed']:[];
    if(!allowed.includes(changes.state))throw error();const next={...row,...structuredClone(changes),revision:randomBytes(32).toString('hex')};validate(next);rows[index]=next;return {write:true,value:next};
   });
  }
 });
}
