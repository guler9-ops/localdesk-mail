import {mkdir,lstat,open,rename,unlink} from 'node:fs/promises';
import {constants} from 'node:fs';
import {join,dirname,isAbsolute} from 'node:path';
import {randomUUID} from 'node:crypto';
import {createKernelLeaseOwner} from './KernelLeaseOwner.mjs';
const maxBytes=8*1024*1024,maxRows=10000;
const fail=()=>Object.assign(Error('Der private Abmeldeverlauf ist nicht sicher verfügbar. Es wird keine Anfrage wiederholt.'),{code:'unsubscribe-journal'});
const object=value=>value&&typeof value==='object'&&!Array.isArray(value),digest=value=>typeof value==='string'&&/^[a-f0-9]{64}$/.test(value),uuid=value=>typeof value==='string'&&/^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/.test(value);
const exact=(value,keys)=>object(value)&&Object.keys(value).sort().join(',')===[...keys].sort().join(',');
const owned=stat=>typeof process.getuid!=='function'||BigInt(stat.uid)===BigInt(process.getuid());
const rowFields=['id','uriHash','originalDigest','sourceDigest','ownerDigest','host','created','updated','state','httpStatus'];
function validate(state){
 if(!exact(state,['version','revision','records'])||state.version!==1||!uuid(state.revision)||!Array.isArray(state.records)||state.records.length>maxRows||Buffer.byteLength(JSON.stringify(state))>maxBytes)throw fail();
 const ids=new Set(),uris=new Set();
 for(const row of state.records){
  if(!exact(row,rowFields)||!uuid(row.id)||ids.has(row.id)||uris.has(row.uriHash)||!['uriHash','originalDigest','sourceDigest','ownerDigest'].every(key=>digest(row[key]))||typeof row.host!=='string'||row.host.length>253||!/^[a-z0-9.-]+$/.test(row.host)||!['created','updated'].every(key=>Number.isSafeInteger(row[key])&&row[key]>=0)||row.updated<row.created||!['dispatching','response','unknown','not-dispatched'].includes(row.state)||(row.state==='response'?!Number.isInteger(row.httpStatus)||row.httpStatus<200||row.httpStatus>599:row.httpStatus!==null))throw fail();
  ids.add(row.id);uris.add(row.uriHash);
 }
 return state;
}
export async function createMailUnsubscribeJournal(directory){
 if(typeof directory!=='string'||!isAbsolute(directory))throw fail();
 await mkdir(dirname(directory),{recursive:true,mode:0o700});let fresh=false;try{await mkdir(directory,{mode:0o700});fresh=true}catch(error){if(error.code!=='EEXIST')throw fail()}
 const owner=await createKernelLeaseOwner(directory),file=join(directory,'oneclick.json');let tail=Promise.resolve(),fault=false;
 const serial=callback=>{const next=tail.then(()=>owner.run(callback));tail=next.catch(()=>{});return next};
 async function read(){
  owner.assertCurrent();if(fault)throw fail();const before=await lstat(file,{bigint:true}).catch(()=>{throw fail()});
  if(!before.isFile()||before.nlink!==1n||!owned(before)||(before.mode&0o077n)!==0n||before.size>BigInt(maxBytes))throw fail();
  const handle=await open(file,constants.O_RDONLY|constants.O_NOFOLLOW);
  try{const opened=await handle.stat({bigint:true});if(opened.ino!==before.ino||opened.dev!==before.dev)throw fail();const bytes=await handle.readFile(),after=await handle.stat({bigint:true}),named=await lstat(file,{bigint:true});
   if(bytes.length>maxBytes||['dev','ino','size','mode','mtimeNs','ctimeNs'].some(key=>before[key]!==after[key]||before[key]!==named[key])||bytes.subarray(0,3).equals(Buffer.from([239,187,191])))throw fail();
   return validate(JSON.parse(new TextDecoder('utf-8',{fatal:true,ignoreBOM:true}).decode(bytes)));
  }finally{await handle.close()}
 }
 async function write(state,{initialize=false}={}){
  owner.assertCurrent();if(fault)throw fail();validate(state);if(!initialize)await read();const temporary=file+'.'+randomUUID()+'.tmp';let handle,renamed=false;
  try{
   const parent=await lstat(directory);if(!parent.isDirectory()||parent.isSymbolicLink()||!owned(parent)||parent.mode&0o077)throw fail();
   handle=await open(temporary,constants.O_CREAT|constants.O_EXCL|constants.O_WRONLY|constants.O_NOFOLLOW,0o600);await handle.writeFile(JSON.stringify(state));await handle.sync();await handle.close();handle=null;
   owner.assertCurrent();await rename(temporary,file);renamed=true;const folder=await open(directory,constants.O_RDONLY);try{await folder.sync()}finally{await folder.close()}
  }catch{if(renamed)fault=true;throw fail()}finally{await handle?.close().catch(()=>{});await unlink(temporary).catch(()=>{})}
 }
 try{await owner.run(async()=>{if(fresh){try{await lstat(file);throw fail()}catch(error){if(error.code!=='ENOENT')throw error}await write({version:1,revision:randomUUID(),records:[]},{initialize:true})}else await read()})}
 catch(error){owner.retire();await owner.drain();throw error}
 return Object.freeze({
  claim:callback=>owner.run(callback),
  assertAdmission(){if(owner.retired||fault)throw fail();return true},
  retire:()=>owner.retire(),drain:()=>owner.drain(),
  find:uriHash=>serial(async()=>{if(!digest(uriHash))throw fail();return structuredClone((await read()).records.find(row=>row.uriHash===uriHash)||null)}),
  list:()=>serial(async()=>structuredClone((await read()).records)),
  reserve:input=>serial(async()=>{
   if(owner.retired||!exact(input,['uriHash','originalDigest','sourceDigest','ownerDigest','host','created']))throw fail();const state=await read(),existing=state.records.find(row=>row.uriHash===input.uriHash);
   if(existing){const error=Object.assign(Error('Zu diesem Abmeldeziel wurde bereits eine Anfrage übergeben. Nicht automatisch wiederholen.'),{code:'unsubscribe-already-dispatched',receipt:structuredClone(existing)});throw error}
   const row={...input,id:randomUUID(),updated:input.created,state:'dispatching',httpStatus:null};state.records.push(row);state.revision=randomUUID();validate(state);await write(state);return structuredClone(row);
  }),
  finish:(id,result,updated)=>serial(async()=>{
   if(!uuid(id)||!Number.isSafeInteger(updated)||updated<0||!object(result)||Object.keys(result).some(key=>!['httpStatus','notDispatched'].includes(key))||!Object.hasOwn(result,'httpStatus')||result.notDispatched!==undefined&&typeof result.notDispatched!=='boolean'||result.notDispatched===true&&result.httpStatus!==null||result.httpStatus!==null&&(!Number.isInteger(result.httpStatus)||result.httpStatus<200||result.httpStatus>599))throw fail();
   const state=await read(),row=state.records.find(row=>row.id===id);if(!row)throw fail();
   if(row.state!=='dispatching'){if(row.httpStatus===result.httpStatus)return structuredClone(row);throw fail()}
   row.state=result.notDispatched===true?'not-dispatched':result.httpStatus===null?'unknown':'response';row.httpStatus=result.httpStatus;row.updated=Math.max(updated,row.created);state.revision=randomUUID();await write(state);return structuredClone(row);
  }),
 });
}
