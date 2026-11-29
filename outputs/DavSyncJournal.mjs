import {constants} from 'node:fs';
import {mkdir,open,readdir,rename,unlink} from 'node:fs/promises';
import {randomUUID} from 'node:crypto';
import {join,resolve} from 'node:path';

const maximumBytes=5_000_000;
const maximumResources=1000;
const writes=new Map();

function reject(code){
 throw Object.assign(new Error('DAV journal: '+code),{code});
}

const uuid=value=>typeof value==='string'&&/^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/.test(value);
const token=value=>value===null||(typeof value==='string'&&value.length>0&&value.length<=4096&&!/[\x00-\x20\x7f]/.test(value));
const etag=value=>typeof value==='string'&&value.length<=256&&(value===''||/^(?:W\/)?"[!#-~\u0080-\u00ff]*"$/.test(value));
const validHref=value=>typeof value==='string'&&value.startsWith('/')&&!value.startsWith('//')&&value.length<=2048&&
 !/[^a-zA-Z0-9._~!$&'()*+,;=:@/%-]|%(?![\da-fA-F]{2})/.test(value);

function references(entries,types,code){
 if(!Array.isArray(entries)||entries.length>maximumResources)reject(code);
 const seen=new Set();
 return entries.map(entry=>{
  if(!validHref(entry?.href)||seen.has(entry.href))reject(code);
  seen.add(entry.href);
  const {href,kind}=entry;
  if(!types){
   if(!etag(entry.etag))reject(code);
   return {href,etag:entry.etag};
  }
  if(kind==='remove')return {href,kind};
  if(kind!=='upsert'||!etag(entry.etag))reject(code);
  if(entry.digest!==undefined&&(typeof entry.digest!=='string'||!/^[a-f0-9]{64}$/.test(entry.digest)))reject(code);
  return {href,kind,etag:entry.etag,...(entry.digest?{digest:entry.digest}:{})};
 });
}

function stagedBatch(batch,code){
 if(!uuid(batch?.baseRevision)||!token(batch.nextToken))reject(code);
 return {
  baseRevision:batch.baseRevision,nextToken:batch.nextToken,
  resources:references(batch.resources,false,code),changes:references(batch.changes,true,code)
 };
}

function validate(value){
 const check=value?.checkpoint;
 if(value?.version!==1||!uuid(check?.revision)||!token(check.token)||
    (check.appliedPendingId!==null&&!uuid(check.appliedPendingId)))reject('corrupt');
 const view={version:1,checkpoint:{revision:check.revision,token:check.token,appliedPendingId:check.appliedPendingId,
  resources:references(check.resources,false,'corrupt')},pending:null};
 if(value.pending!==null){
  if(!uuid(value.pending?.id)||value.pending.baseRevision!==check.revision)reject('corrupt');
  view.pending={id:value.pending.id,...stagedBatch(value.pending,'corrupt')};
 }
 return view;
}

function serialize(path,operation){
 const next=(writes.get(path)||Promise.resolve()).then(operation);
 const queueTail=next.catch(()=>{});
 writes.set(path,queueTail);
 return next.finally(()=>{if(writes.get(path)===queueTail)writes.delete(path)});
}

export function davSyncJournal(directory){
 const root=resolve(directory);
 const file=id=>{
  if(!uuid(id))reject('settings');
  return join(root,id+'.json');
 };

 async function load(path){
  let handle;
  try{handle=await open(path,constants.O_RDONLY|constants.O_NOFOLLOW)}catch(error){
   if(error.code==='ENOENT')return null;
   if(error.code==='ELOOP')reject('corrupt');
   throw error;
  }
  try{
   const stats=await handle.stat();
   if(!stats.isFile()||stats.size>maximumBytes)reject('corrupt');
   const bytes=await handle.readFile();
   if(bytes.length>maximumBytes)reject('corrupt');
   let parsed;
   try{parsed=JSON.parse(bytes.toString('utf8'))}catch{reject('corrupt')}
   return validate(parsed);
  }finally{
   await handle.close();
  }
 }

 async function syncDirectory(){
  const directory=await open(root,'r');
  try{await directory.sync()}finally{await directory.close()}
 }

 async function clearTemporary(id){
  const prefix=id+'.json.';
  let removed=false;
  let entries;
  try{entries=await readdir(root)}catch(error){if(error.code==='ENOENT')return false;throw error}
  for(const name of entries){
   if(name.startsWith(prefix)&&name.endsWith('.tmp')&&uuid(name.slice(prefix.length,-4))){
    await unlink(join(root,name));
    removed=true;
   }
  }
  return removed;
 }

 async function write(path,value){
  const payload=JSON.stringify(value);
  if(Buffer.byteLength(payload)>maximumBytes)reject('limit');
  await mkdir(root,{recursive:true,mode:0o700});
  const temporary=path+'.'+randomUUID()+'.tmp';
  try{
   const handle=await open(temporary,'wx',0o600);
   try{
    await handle.writeFile(payload,'utf8');
    await handle.sync();
   }finally{
    await handle.close();
   }
   await rename(temporary,path);
   await syncDirectory();
  }finally{
   await unlink(temporary).catch(error=>{if(error.code!=='ENOENT')throw error});
  }
  return value;
 }

 function update(id,operation){
  const path=file(id);
  return serialize(path,async()=>operation(path,await load(path)));
 }

 return {
  open:id=>update(id,async(path,current)=>{
   if(await clearTemporary(id))await syncDirectory();
   return current||write(path,{
    version:1,checkpoint:{revision:randomUUID(),token:null,appliedPendingId:null,resources:[]},pending:null
   });
  }),
  read:async id=>load(file(id)),
  stage:(id,batch)=>update(id,(path,current)=>{
   const pending=stagedBatch(batch,'settings');
   if(!current||current.checkpoint.revision!==pending.baseRevision)reject('stale');
   if(current.pending)reject('pending');
   return write(path,{...current,pending:{id:randomUUID(),...pending}});
  }),
  commit:(id,pendingId)=>update(id,(path,current)=>{
   if(!uuid(pendingId))reject('settings');
   if(current?.checkpoint.appliedPendingId===pendingId)return current;
   if(current?.pending?.id!==pendingId)reject('stale');
   const {nextToken,resources}=current.pending;
   return write(path,{
    version:1,checkpoint:{revision:randomUUID(),token:nextToken,appliedPendingId:pendingId,resources},pending:null
   });
  }),
  discard:(id,pendingId)=>update(id,(path,current)=>{
   if(!uuid(pendingId))reject('settings');
   if(current?.pending?.id!==pendingId)reject('stale');
   return write(path,{...current,pending:null,checkpoint:{...current.checkpoint,revision:randomUUID()}});
  }),
  async forget(id){
   const path=file(id);
   return serialize(path,async()=>{
    let removed=await clearTemporary(id);
    try{await unlink(path);removed=true}catch(error){if(error.code!=='ENOENT')throw error}
    if(removed)await syncDirectory();
    return removed;
   });
  }
 };
}
