import {open,lstat,rename,unlink} from 'node:fs/promises';
import {constants} from 'node:fs';
import {join,isAbsolute} from 'node:path';
import {randomUUID,createHash} from 'node:crypto';
import {createKernelLeaseOwner} from './KernelLeaseOwner.mjs';
import {whatsappReplyTypeSupported} from './WhatsAppInboxProtocol.mjs';

const maxBytes=16*1024*1024,maxRows=10000;
const canonical=value=>JSON.stringify(value,(_key,item)=>item&&typeof item==='object'&&!Array.isArray(item)?Object.fromEntries(Object.keys(item).sort().map(key=>[key,item[key]])):item);
const hash=value=>createHash('sha256').update(canonical(value)).digest('hex');
const fail=()=>Error('Der private WhatsApp-Eingang ist nicht sicher verfügbar. Es wird keine Lieferung bestätigt.');
const object=value=>!!value&&typeof value==='object'&&!Array.isArray(value);
const uuid=value=>typeof value==='string'&&/^[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}$/.test(value);
const digest=value=>typeof value==='string'&&/^[a-f0-9]{64}$/.test(value);
// A secret rotation cannot re-authorize a previously seen provider message.
// The receipt identity deliberately spans receiver epochs.
const key=row=>JSON.stringify([row.waba,row.phone,row.id]);
const owned=stat=>typeof process.getuid!=='function'||BigInt(stat.uid)===BigInt(process.getuid());
const hosted=new Set();
export function hostedWhatsAppInboxJournal(directory){
 let loading,loaded,retired=false;
 const load=()=>{
  if(retired)throw fail();
  if(!directory)throw fail();
  return loading??=createWhatsAppInboxJournal(directory).then(journal=>{loaded=journal;if(retired)journal.retire();return journal});
 };
 const proxy=Object.freeze({
  ingest:async(...args)=>{const journal=await load();if(retired)throw fail();return journal.ingest(...args)},
  list:async(...args)=>{const journal=await load();if(retired)throw fail();return journal.list(...args)},
  retire(){retired=true;if(loaded)loaded.retire()},
  async drain(){if(!retired)throw fail();if(loading)await(await loading).drain()},
 });hosted.add(proxy);return proxy;
}
export function retireHostedWhatsAppInbox(){for(const journal of hosted)journal.retire()}
export async function drainHostedWhatsAppInbox(){await Promise.all([...hosted].map(journal=>journal.drain()))}
function validate(state){
 if(!object(state)||Object.keys(state).sort().join(',')!=='records,revision,version'||state.version!==1||!uuid(state.revision)||!Array.isArray(state.records)||state.records.length>maxRows||Buffer.byteLength(JSON.stringify(state))>maxBytes)throw fail();
 const keys=new Set();
 for(const row of state.records){
  if(!object(row)||Object.keys(row).sort().join(',')!=='conflicts,digest,epoch,id,message,phone,receivedAt,waba'||
   !['waba','phone'].every(field=>typeof row[field]==='string'&&/^[1-9]\d{0,27}$/.test(row[field]))||
   typeof row.epoch!=='string'||row.epoch.length<1||row.epoch.length>512||typeof row.id!=='string'||row.id.length<1||row.id.length>512||
   !object(row.message)||row.message.id!==row.id||row.message.waba!==row.waba||row.message.phone!==row.phone||row.message.epoch!==row.epoch||
   !digest(row.digest)||hash(row.message.raw)!==row.digest||!Array.isArray(row.conflicts)||row.conflicts.length>16||!row.conflicts.every(digest)||
   new Set(row.conflicts).size!==row.conflicts.length||row.conflicts.includes(row.digest)||typeof row.receivedAt!=='string'||new Date(row.receivedAt).toISOString()!==row.receivedAt||keys.has(key(row)))throw fail();
  const message=row.message,raw=message.raw;
  if(Object.keys(message).sort().join(',')!=='epoch,id,phone,raw,readonlyReason,recipient,replyable,text,timestamp,type,waba'||
   !object(raw)||raw.id!==row.id||raw.type!==message.type||typeof raw.timestamp!=='string'||!/^\d{1,12}$/.test(raw.timestamp)||
   !Number.isSafeInteger(message.timestamp)||message.timestamp<=0||Number(raw.timestamp)!==message.timestamp||
   typeof message.type!=='string'||message.type.length<1||message.type.length>512||typeof message.text!=='string'||Buffer.byteLength(message.text)>100000||
   (message.type==='text'?raw.text?.body!==message.text:message.text!=='')||
   message.recipient!==(typeof raw.from==='string'&&/^[1-9]\d{6,14}$/.test(raw.from)?raw.from:null)||
   typeof message.replyable!=='boolean'||message.replyable&&(!message.recipient||!whatsappReplyTypeSupported(message.type)||message.timestamp*1000>Date.parse(row.receivedAt)||message.readonlyReason!==null)||
   message.readonlyReason!==null&&typeof message.readonlyReason!=='string')throw fail();
  keys.add(key(row));
 }
 return state;
}

// A caller never supplies a writer-proof flag. Production admission is always
// acquired from the fixed, pinned native KernelLeaseOwner implementation.
export async function createWhatsAppInboxJournal(directory){
 if(typeof directory!=='string'||!isAbsolute(directory))throw fail();
 const owner=await createKernelLeaseOwner(directory),file=join(directory,'inbox.json');
 let tail=Promise.resolve(),fault=false,generation=0;const emptyRevision=randomUUID();
 const serial=callback=>{const next=tail.then(()=>owner.run(callback));tail=next.catch(()=>{});return next};
 async function read(){
  owner.assertCurrent();if(fault)throw fail();
  let before;try{before=await lstat(file,{bigint:true})}catch(error){if(error.code==='ENOENT')return {version:1,revision:emptyRevision,records:[]};throw fail()}
  if(!before.isFile()||before.nlink!==1n||!owned(before)||(before.mode&0o077n)!==0n||before.size>BigInt(maxBytes))throw fail();
  const handle=await open(file,constants.O_RDONLY|constants.O_NOFOLLOW);
  try{
   const opened=await handle.stat({bigint:true});if(opened.ino!==before.ino||opened.dev!==before.dev)throw fail();
   const bytes=await handle.readFile(),after=await handle.stat({bigint:true}),named=await lstat(file,{bigint:true});
   if(bytes.length>maxBytes||['dev','ino','size','mtimeNs','ctimeNs'].some(field=>before[field]!==after[field]||before[field]!==named[field])||bytes[0]===0xef&&bytes[1]===0xbb&&bytes[2]===0xbf)throw fail();
   return Object.defineProperty(validate(JSON.parse(new TextDecoder('utf-8',{fatal:true,ignoreBOM:true}).decode(bytes))),'storedBytes',{value:bytes.length});
  }finally{await handle.close()}
 }
 async function write(state){
  owner.assertCurrent();validate(state);const temporary=file+'.'+randomUUID()+'.tmp';let handle,renamed=false;
  try{
   const parent=await lstat(directory);if(!parent.isDirectory()||parent.isSymbolicLink()||!owned(parent)||parent.mode&0o077)throw fail();
   handle=await open(temporary,constants.O_CREAT|constants.O_EXCL|constants.O_WRONLY|constants.O_NOFOLLOW,0o600);
   await handle.writeFile(JSON.stringify(state));await handle.sync();await handle.close();handle=null;
   owner.assertCurrent();await rename(temporary,file);renamed=true;
   const folder=await open(directory,constants.O_RDONLY);try{await folder.sync()}finally{await folder.close()}
  }catch(error){if(renamed)fault=true;throw fail()}finally{await handle?.close().catch(()=>{});await unlink(temporary).catch(()=>{})}
 }
 return Object.freeze({
  retire:()=>owner.retire(),drain:()=>owner.drain(),
  async list(source){return serial(async()=>{const state=await read(),version=generation;
   const rows=structuredClone(state.records.filter(row=>row.waba===source.waba&&row.phone===source.phone&&row.epoch===source.epoch));
   return Object.defineProperties(rows,{revision:{value:state.revision},usage:{value:Object.freeze({storedBytes:state.storedBytes??0,journalRows:state.records.length,sourceRows:rows.length,maxBytes,maxRows,retention:'retain-all',automaticDeletion:false})},assertCurrent:{enumerable:false,value:()=>{if(owner.retired||fault||version!==generation)throw fail()}}});
  })},
  async ingest(messages,assertCurrent){
   if(!Array.isArray(messages)||messages.length>100||typeof assertCurrent!=='function')throw fail();
   return serial(async()=>{
    assertCurrent();const state=await read(),rows=new Map(state.records.map(row=>[key(row),row]));let changed=false,duplicates=0,conflicts=0;
    for(const message of messages){
     const identity={waba:message.waba,phone:message.phone,epoch:message.epoch,id:message.id},id=key(identity),stamp=hash(message.raw),existing=rows.get(id);
     if(existing){
      if(existing.digest===stamp||existing.conflicts.includes(stamp)){duplicates++;continue}
      if(existing.conflicts.length>=16)throw fail();existing.conflicts.push(stamp);conflicts++;changed=true;
     }else{rows.set(id,{...identity,message:structuredClone(message),digest:stamp,conflicts:[],receivedAt:new Date().toISOString()});changed=true}
    }
    if(changed){state.records=[...rows.values()];state.revision=randomUUID();validate(state);assertCurrent();generation++;await write(state)}
    assertCurrent();return {stored:messages.length-duplicates-conflicts,duplicates,conflicts,persisted:true};
   });
  },
 });
}
