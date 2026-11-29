import {open,lstat,rename,unlink} from 'node:fs/promises';
import {constants} from 'node:fs';
import {join,isAbsolute} from 'node:path';
import {randomUUID} from 'node:crypto';
import {createKernelLeaseOwner} from './KernelLeaseOwner.mjs';
import {metaPushDigest as hash} from './MetaInboxPushProtocol.mjs';
const maxBytes=16*1024*1024,maxRows=10000;
const fail=()=>Error('Der private Meta-Eingang ist nicht sicher verfügbar. Keine Lieferung wird bestätigt.');
const owned=s=>typeof process.getuid!=='function'||BigInt(s.uid)===BigInt(process.getuid());
const key=r=>JSON.stringify([r.channel,r.login,r.account,r.id]);
const exact=(v,k)=>!!v&&typeof v==='object'&&!Array.isArray(v)&&Object.keys(v).sort().join()===k.slice().sort().join();
const num=v=>typeof v==='string'&&/^[1-9]\d{0,27}$/.test(v),hex=v=>typeof v==='string'&&/^[a-f0-9]{64}$/.test(v);
function validate(state){
 if(!exact(state,['version','revision','records'])||state.version!==1||typeof state.revision!=='string'||!/^[a-f0-9-]{36}$/.test(state.revision)||!Array.isArray(state.records)||state.records.length>maxRows||Buffer.byteLength(JSON.stringify(state))>maxBytes)throw fail();const seen=new Set();
 for(const r of state.records){if(!exact(r,['channel','login','account','epoch','id','message','digest','conflicts','receivedAt'])||!['facebook','instagram'].includes(r.channel)||!['facebook-page','instagram-login'].includes(r.login)||r.channel==='facebook'&&r.login!=='facebook-page'||!num(r.account)||!(typeof r.epoch==='string'&&/^[a-f0-9-]{36}$/.test(r.epoch))||typeof r.id!=='string'||!/^[-A-Za-z0-9_:+=/.$]{1,512}$/.test(r.id)||seen.has(key(r)))throw fail();seen.add(key(r));const m=r.message;
 if(!exact(m,['channel','login','account','epoch','id','recipient','timestamp','text','replyable','readonlyReason','raw'])||['channel','login','account','epoch','id'].some(k=>m[k]!==r[k])||!num(m.recipient)||!Number.isSafeInteger(m.timestamp)||m.timestamp<1||typeof m.text!=='string'||Buffer.byteLength(m.text)>200000||typeof m.replyable!=='boolean'||m.readonlyReason!==null&&typeof m.readonlyReason!=='string'||!m.raw||m.raw.message?.mid!==r.id||m.raw.sender?.id!==m.recipient||m.raw.recipient?.id!==m.account||m.raw.timestamp!==m.timestamp||typeof m.raw.message?.text==='string'&&m.raw.message.text!==m.text||m.replyable&&(m.readonlyReason!==null||m.raw.message?.is_echo===true||m.raw.message?.is_unsupported===true||m.raw.message?.attachments!==undefined||!m.text)||!hex(r.digest)||hash(m.raw)!==r.digest||!Array.isArray(r.conflicts)||r.conflicts.length>16||r.conflicts.some(x=>!hex(x)||x===r.digest)||new Set(r.conflicts).size!==r.conflicts.length||typeof r.receivedAt!=='string'||new Date(r.receivedAt).toISOString()!==r.receivedAt)throw fail();
 }return state;
}
// A caller never supplies a writer-proof flag. Production admission is always
// acquired from the fixed, pinned native KernelLeaseOwner implementation.
export async function createMetaInboxPushJournal(directory){
 if(typeof directory!=='string'||!isAbsolute(directory))throw fail();
 const owner=await createKernelLeaseOwner(directory),file=join(directory,'messages-v1.json');
 let tail=Promise.resolve(),fault=false,generation=0;
 const serial=callback=>{const next=tail.then(()=>owner.run(callback));tail=next.catch(()=>{});return next};
 async function read(){
  owner.assertCurrent();if(fault)throw fail();
  let before;try{before=await lstat(file,{bigint:true})}catch(error){if(error.code==='ENOENT')return {version:1,revision:randomUUID(),records:[]};throw fail()}
  if(!before.isFile()||before.nlink!==1n||!owned(before)||(before.mode&0o077n)!==0n||before.size>BigInt(maxBytes))throw fail();
  const handle=await open(file,constants.O_RDONLY|constants.O_NOFOLLOW);
  try{
   const opened=await handle.stat({bigint:true});if(opened.ino!==before.ino||opened.dev!==before.dev)throw fail();
   const bytes=await handle.readFile(),after=await handle.stat({bigint:true}),named=await lstat(file,{bigint:true});
   if(bytes.length>maxBytes||['dev','ino','size','mtimeNs','ctimeNs'].some(field=>before[field]!==after[field]||before[field]!==named[field])||bytes[0]===0xef&&bytes[1]===0xbb&&bytes[2]===0xbf)throw fail();
   return validate(JSON.parse(new TextDecoder('utf-8',{fatal:true,ignoreBOM:true}).decode(bytes)));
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
   const rows=structuredClone(state.records.filter(row=>row.channel===source.channel&&row.login===source.login&&row.account===source.account&&row.epoch===source.epoch));
   return Object.defineProperty(rows,'assertCurrent',{enumerable:false,value:()=>{if(owner.retired||fault||version!==generation)throw fail()}});
  })},
  async ingest(messages,assertCurrent){
   if(!Array.isArray(messages)||messages.length>1000||typeof assertCurrent!=='function')throw fail();
   return serial(async()=>{
    assertCurrent();const state=await read(),rows=new Map(state.records.map(row=>[key(row),row]));let changed=false,duplicates=0,conflicts=0;
    for(const message of messages){
     const identity={channel:message.channel,login:message.login,account:message.account,epoch:message.epoch,id:message.id},id=key(identity),stamp=hash(message.raw),existing=rows.get(id);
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

const hosted=new Set();
export function hostedMetaInboxPushJournal(directory){let loading,loaded,retired=false;const load=()=>{if(retired)throw fail();return loading??=createMetaInboxPushJournal(directory).then(j=>{loaded=j;if(retired)j.retire();return j})};const proxy=Object.freeze({ingest:async(...args)=>{const j=await load();if(retired)throw fail();return j.ingest(...args)},list:async(...args)=>{const j=await load();if(retired)throw fail();return j.list(...args)},retire(){retired=true;loaded?.retire()},async drain(){if(!retired)throw fail();if(loading)await(await loading).drain()}});hosted.add(proxy);return proxy}
export function retireHostedMetaInboxPush(){for(const j of hosted)j.retire()}
export async function drainHostedMetaInboxPush(){await Promise.all([...hosted].map(j=>j.drain()))}
