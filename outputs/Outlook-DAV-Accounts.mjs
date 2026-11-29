import {randomUUID,createHash} from 'node:crypto';
import {davBridge} from './Outlook-DAV.mjs';

const limit=20;
const error=(status,message)=>({status,result:{error:message}});
const missing=()=>error(404,'Die DAV-Sammlung wurde entfernt oder ist nicht mehr verbunden.');
const unavailable=()=>error(409,'Der macOS-Schlüsselbund für DAV-Sammlungen ist nicht verfügbar.');
const vaultFailure=()=>error(503,'Der macOS-Schlüsselbund für DAV-Sammlungen konnte nicht gelesen oder geändert werden.');
const invalid=()=>error(400,'Prüfen Sie die DAV-Kontodaten.');
const stale=()=>error(409,'Die DAV-Anmeldedaten wurden inzwischen geändert. Öffnen Sie die Verbindung erneut.');
const validPassword=value=>typeof value==='string'&&value.length>0&&value.length<=2048&&!/[\x00-\x1f\x7f]/.test(value);

function collectionConfig(input){
 const {kind,url,username,password}=input||{};
 if(!['caldav','carddav'].includes(kind)||
  ![url,username,password].every(value=>typeof value==='string'&&value.length>0&&value.length<=2048)||
  !/^[\x21-\x7e]+$/.test(url)||url.includes('\\')||url.includes('?')||url.includes('#')||
  /[:\x00-\x1f\x7f]/.test(username)||!validPassword(password))
  return null;
 let target;
 try{target=new URL(url)}catch{return null}
 if(target.protocol!=='https:'||target.username||target.password||target.port==='0'||!/^https:\/\//i.test(url))return null;
 return {kind,url:target.href,username,password};
}

const identity=config=>JSON.stringify([config.kind,config.url,config.username]);
export const davStableIdentityDigest=config=>createHash('sha256').update(identity(config)).digest('hex');
const validId=id=>typeof id==='string'&&/^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i.test(id);
const cleanName=name=>typeof name==='string'?name.replace(/[\x00-\x1f\x7f]/g,' ').trim().slice(0,300):'';

export function davAccountManager(vault=null,bridge=davBridge,clock=Date.now){
 const accounts=new Map(),health=new Map(),photoGenerations=new WeakMap();
 const photoGeneration=account=>{if(!photoGenerations.has(account))photoGenerations.set(account,createHash("sha256").update(randomUUID()).digest("hex"));return photoGenerations.get(account)};
 let loaded=false,loading=null,updates=Promise.resolve();

 function serialize(operation){
  const next=updates.then(operation);
  updates=next.catch(()=>{});
  return next;
 }

 function restore(){
  if(!vault||loaded)return Promise.resolve(true);
  if(!loading){
   loading=Promise.resolve().then(async()=>{
    const stored=await vault.read();
    if(!Array.isArray(stored)||stored.length>limit)throw new Error();
    const restored=[],ids=new Set(),identities=new Set();
    for(const row of stored){
     const config=collectionConfig(row?.config);
     if(!validId(row?.id)||!config||ids.has(row.id)||identities.has(identity(config)))throw new Error();
     restored.push({id:row.id,config,name:cleanName(row.name),remembered:true});
     ids.add(row.id);
     identities.add(identity(config));
    }
    for(const row of restored)accounts.set(row.id,row);
    loaded=true;
    return true;
   }).catch(()=>false).finally(()=>{loading=null});
  }
  return loading;
 }

 function summary(account){
  const {id,config,name,remembered}=account;
  return {id,kind:config.kind,url:config.url,stableIdentityDigest:davStableIdentityDigest(config),name:name||new URL(config.url).hostname,remembered,...(config.kind==='caldav'?{connectionGeneration:photoGeneration(account)}:{}),
   ...(health.has(id)?{health:health.get(id)}:{})};
 }

 function noteHealth(id,response,{checked=false}={}){
  if(!response||typeof response!=='object')return;
  const {status,result}=response;
  const auth=result?.code==='auth'||(result?.ok===false&&result.kind==='auth');
  if(auth){
   health.set(id,{state:'auth',code:'auth',checkedAt:clock()});
  }else if(checked){
   const errorCode=result?.code;
   const code=['certificate','connection','redirect','collection_type','runtime','response'].includes(errorCode)?errorCode:'response';
   health.set(id,status===200?{state:'ready',code:'',checkedAt:clock()}:
    {state:'unavailable',code,checkedAt:clock()});
  }
 }

 function snapshot(excludedId,added){
  const persisted=[...accounts.values()].filter(row=>row.remembered&&row.id!==excludedId);
  if(added)persisted.push(added);
  return persisted.map(({id,config,name})=>({id,config,name}));
 }

 async function write(rows){
  try{await vault.write(rows);return true}catch{return false}
 }

 async function use(action,input,signal){
  if(!validId(input?.id))return invalid();
  if(!await restore())return vaultFailure();
  const account=accounts.get(input.id);
  if(!account)return missing();
  signal?.throwIfAborted();
  const response=await bridge(action,{...account.config,start:input.start,end:input.end},signal);
  signal?.throwIfAborted();
  if(accounts.get(input.id)!==account)return missing();
  noteHealth(input.id,response,{checked:action==='check'||response.status===200});
  return response;
 }

 return {
  // Read-only availability may use a session-only connection. Never reuse this
  // resolver for writes, synchronization or dispatch receipts.
  async withReadAccount(id,operation,{sourceIdentityDigest}={}){
   if(!validId(id)||typeof operation!=='function'||
    typeof sourceIdentityDigest!=='string'||!/^[0-9a-f]{64}$/.test(sourceIdentityDigest))return invalid();
   if(!await restore())return vaultFailure();
   const account=accounts.get(id);
   if(!account||account.config.kind!=='caldav')return missing();
   if(davStableIdentityDigest(account.config)!==sourceIdentityDigest)return stale();
   const current=()=>accounts.get(id)===account&&davStableIdentityDigest(account.config)===sourceIdentityDigest;
   const binding=Object.freeze({sourceIdentityDigest,isCurrent:current});
   const result=await operation(account.config,binding);
   if(!current())return stale();
   noteHealth(id,result);
   return result;
  },
  async contactPhotoSources(){if(!await restore())return vaultFailure();return {status:200,result:{accounts:[...accounts.values()].filter(a=>a.config.kind==='carddav').map(a=>({...summary(a),photoGeneration:photoGeneration(a)}))}}},
  async withContactPhotoAccount(id,operation,{sourceIdentityDigest,connectionGeneration}={}){
   if(!validId(id)||typeof operation!=='function'||typeof connectionGeneration!=='string'||!/^[a-f0-9]{64}$/.test(connectionGeneration)||
    typeof sourceIdentityDigest!=='string'||!/^[0-9a-f]{64}$/.test(sourceIdentityDigest))return invalid();
   if(!await restore())return vaultFailure();
   const account=accounts.get(id);
   if(!account||account.config.kind!=='carddav')return missing();
   if(davStableIdentityDigest(account.config)!==sourceIdentityDigest||photoGeneration(account)!==connectionGeneration)return stale();
   const current=()=>accounts.get(id)===account&&davStableIdentityDigest(account.config)===sourceIdentityDigest&&photoGeneration(account)===connectionGeneration;
   const binding=Object.freeze({sourceIdentityDigest,isCurrent:current});
   const result=await operation(account.config,binding);
   if(!current())return stale();
   noteHealth(id,result);
   return result;
  },
  async withAccount(id,operation,options={}){
   if(!validId(id))return invalid();
   if(!await restore())return vaultFailure();
   const account=accounts.get(id);
   if(!account||!account.remembered)return missing();
   const expected=options.sourceIdentityDigest;
   if(expected!==undefined&&(!/^[a-f0-9]{64}$/.test(expected)||davStableIdentityDigest(account.config)!==expected))return {status:409,result:{kind:'source',error:'Die DAV-Quelle wurde geändert. Öffnen Sie die bestätigte Ansicht erneut.'}};
   const current=()=>accounts.get(id)===account;
   const result=await operation(account.config,Object.freeze({sourceIdentityDigest:davStableIdentityDigest(account.config),isCurrent:current}));
   if(!current()){
    if(options.preserveDispatchReceipt===true&&result?.result?.dispatched===true)return {...result,result:{...result.result,sourceChanged:true}};
    return missing();
   }
   noteHealth(id,result);
   return result;
  },
  async list(){
   const ready=await restore();
   return {status:200,result:{accounts:[...accounts.values()].map(summary),
    vault:{available:!!vault,error:ready?'':vaultFailure().result.error}}};
  },
  async save(input,signal){
   const config=collectionConfig(input);
   if(!config||(input.id!==undefined&&!validId(input.id)))return invalid();
   if(input.remember===true&&!vault)return unavailable();
   const ready=await restore();
   if(vault&&!ready)return vaultFailure();
   const id=input.id;
   const existing=id===undefined?null:accounts.get(id);
   if(id!==undefined&&!existing)return missing();
   signal?.throwIfAborted();
   const verified=await bridge('check',config,signal);
   signal?.throwIfAborted();
   if(verified.status!==200)return verified;
   const name=cleanName(verified.result.name);
   return serialize(async()=>{
    signal?.throwIfAborted();
    if(existing&&accounts.get(id)!==existing)return missing();
    const same=[...accounts.values()].find(row=>identity(row.config)===identity(config));
    if(existing&&same&&same!==existing)return error(409,'Diese DAV-Sammlung ist bereits verbunden.');
    const previous=existing||same;
    if(!previous&&accounts.size>=limit)return error(409,'Es sind bereits 20 DAV-Sammlungen verbunden.');
    const newRow={id:previous?.id||randomUUID(),config,name,remembered:input.remember===true};
    if((newRow.remembered||previous?.remembered)&&!await write(snapshot(newRow.id,newRow.remembered?newRow:null)))
     return vaultFailure();
    accounts.set(newRow.id,newRow);
    health.delete(newRow.id);
    return {status:200,result:{account:summary(newRow)}};
   });
  },
  async status(input,signal){
   if(!validId(input?.id))return invalid();
   if(!await restore())return vaultFailure();
   const account=accounts.get(input.id);
   if(!account)return missing();
   signal?.throwIfAborted();
   const response=await bridge('check',account.config,signal);
   signal?.throwIfAborted();
   if(accounts.get(input.id)!==account)return stale();
   noteHealth(input.id,response,{checked:true});
   return {status:200,result:{account:summary(account)}};
  },
  async updatePassword(input,signal){
   if(!validId(input?.id)||!validPassword(input.password)||Object.keys(input).some(key=>key!=='id'&&key!=='password'))
    return invalid();
   if(!await restore())return vaultFailure();
   const {id,password}=input;
   const previous=accounts.get(id);
   if(!previous)return missing();
   const config={...previous.config,password};
   signal?.throwIfAborted();
   const verified=await bridge('check',config,signal);
   signal?.throwIfAborted();
   if(verified.status!==200)return verified;
   return serialize(async()=>{
    signal?.throwIfAborted();
    if(!accounts.has(id))return missing();
    if(accounts.get(id)!==previous)return stale();
    const next={...previous,config};
    if(next.remembered&&!await write(snapshot(id,next)))return vaultFailure();
    accounts.set(id,next);
    noteHealth(id,verified,{checked:true});
    return {status:200,result:{account:summary(next)}};
   });
  },
  read:(input,signal)=>use('read',input,signal),
  check:(input,signal)=>use('check',input,signal),
  async forget(input,signal){
   if(!validId(input?.id))return invalid();
   return serialize(async()=>{
    if(!await restore())return vaultFailure();
    signal?.throwIfAborted();
    const row=accounts.get(input.id);
    if(!row)return missing();
    if(row.remembered&&!await write(snapshot(row.id)))return vaultFailure();
    accounts.delete(row.id);
    health.delete(row.id);
    return {status:200,result:{removed:true}};
   });
  }
 };
}
