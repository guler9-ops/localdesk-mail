import {open,mkdir,lstat,rename,unlink} from 'node:fs/promises';import {constants} from 'node:fs';import {isAbsolute,resolve,dirname,basename,join} from 'node:path';import {randomBytes} from 'node:crypto';
import {digest,exact,fail} from './VacationWire.mjs';import {normalizeSettings,fingerprint} from './VacationSettings.mjs';
const chains=new Map(),states=['prepared','dispatching','confirmed','observed','acknowledged','rejected','conflict','cancelled'],terminal=new Set(states.filter(state=>!['prepared','dispatching'].includes(state)));
const error=()=>fail('Der private Abwesenheitsverlauf ist nicht sicher verfügbar. Es wurde kein neuer Auftrag gestartet.','vacation-journal');
function validate(row){
 if(!exact(row,['id','owner','providerIdentity','version','state','createdAt','expiresAt','source','beforeFingerprint','before','after','observedFingerprint'])||!digest(row.id)||!digest(row.owner)||!digest(row.providerIdentity)||!Number.isSafeInteger(row.version)||row.version<1||!states.includes(row.state)||!Number.isSafeInteger(row.createdAt)||row.createdAt<0||!Number.isSafeInteger(row.expiresAt)||row.expiresAt<=row.createdAt||row.expiresAt-row.createdAt>300000||!exact(row.source,['accountId','identity','generation'])||!Object.values(row.source).every(digest)||Object.keys(row.source).length!==3||!digest(row.beforeFingerprint)||row.observedFingerprint!==undefined&&!digest(row.observedFingerprint))throw error();
 const before=normalizeSettings(row.before).settings,after=normalizeSettings(row.after,{complete:true}).settings;
 if(fingerprint(before)!==row.beforeFingerprint||JSON.stringify(before)!==JSON.stringify(row.before)||JSON.stringify(after)!==JSON.stringify(row.after)||
  ['observed','acknowledged'].includes(row.state)&&!digest(row.observedFingerprint)||row.state==='observed'&&row.observedFingerprint!==fingerprint(after)||Buffer.byteLength(JSON.stringify(row))>500000)throw error();return row;
}
export function openGmailVacationJournal(input,{now=Date.now}={}){
 if(typeof input!=='string'||!isAbsolute(input)||!basename(input)||['.','..'].includes(basename(input)))throw error();const path=resolve(input),directory=dirname(path),uid=process.getuid?.();
 async function read(){
  await mkdir(directory,{recursive:true,mode:0o700});const info=await lstat(directory);if(!info.isDirectory()||info.isSymbolicLink()||(info.mode&0o777)!==0o700||uid!==undefined&&info.uid!==uid)throw error();
  let file;try{file=await open(path,constants.O_RDONLY|constants.O_NOFOLLOW|constants.O_NONBLOCK)}catch(cause){if(cause.code==='ENOENT')return [];throw error()}
  try{const stat=await file.stat();if(!stat.isFile()||stat.nlink!==1||(stat.mode&0o777)!==0o600||stat.size>5000000||uid!==undefined&&stat.uid!==uid)throw error();const chunks=[];let total=0;while(total<=5000000){const buffer=Buffer.alloc(Math.min(65536,5000001-total)),{bytesRead}=await file.read(buffer,0,buffer.length,null);if(!bytesRead)break;chunks.push(buffer.subarray(0,bytesRead));total+=bytesRead}if(total>5000000)throw error();const bytes=Buffer.concat(chunks);if(bytes.subarray(0,3).equals(Buffer.from([239,187,191])))throw error();let value;try{value=JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(bytes))}catch{throw error()}
   if(!exact(value,['version','rows'])||value.version!==1||!Array.isArray(value.rows)||value.rows.length>50)throw error();const ids=new Set();for(const row of value.rows){validate(row);if(ids.has(row.id))throw error();ids.add(row.id)}return value.rows;
  }finally{await file.close()}
 }
 async function write(rows){
  const bytes=Buffer.from(JSON.stringify({version:1,rows}));if(bytes.length>5000000)throw error();const temp=join(directory,'.'+basename(path)+'.'+randomBytes(16).toString('hex')+'.tmp');let file;
  try{file=await open(temp,constants.O_WRONLY|constants.O_CREAT|constants.O_EXCL|constants.O_NOFOLLOW,0o600);await file.writeFile(bytes);await file.sync();await file.close();file=null;await rename(temp,path);const dir=await open(directory,constants.O_RDONLY);try{await dir.sync()}finally{await dir.close()}}
  finally{if(file)await file.close();await unlink(temp).catch(()=>{})}
 }
 function transaction(action){const previous=chains.get(path)||Promise.resolve(),request=previous.then(async()=>{const rows=await read(),result=action(rows);if(result.write)await write(rows);return structuredClone(result.value)}),settled=request.catch(()=>{});chains.set(path,settled);settled.finally(()=>{if(chains.get(path)===settled)chains.delete(path)});return request}
 return Object.freeze({
  get:(id,owner)=>transaction(rows=>({value:rows.find(row=>row.id===id&&row.owner===owner)||null})),
  unresolved:identity=>transaction(rows=>({value:rows.some(row=>row.providerIdentity===identity&&row.state==='dispatching')})),
  pending:owner=>transaction(rows=>({value:rows.filter(row=>row.owner===owner&&row.state==='dispatching').map(row=>({recoveryId:row.id,createdAt:row.createdAt,source:row.source}))})),
  insert(input){const row=structuredClone(input);validate(row);if(row.state!=='prepared'||row.version!==1||row.createdAt>now()||row.expiresAt<=now())return Promise.reject(error());return transaction(rows=>{if(rows.some(value=>value.id===row.id))throw error();for(let i=rows.length-1;i>=0;i--)if(rows[i].state==='prepared'&&rows[i].expiresAt<=now()||terminal.has(rows[i].state)&&rows[i].createdAt<now()-86400000)rows.splice(i,1);while(rows.length>=50){const index=rows.findIndex(value=>terminal.has(value.state));if(index<0)break;rows.splice(index,1)}if(rows.length>=50)throw error();rows.push(row);return {write:true,value:row}})},
  transition(id,owner,version,state,observedFingerprint){return transaction(rows=>{const row=rows.find(row=>row.id===id&&row.owner===owner);if(!row||row.version!==version||!(row.state==='prepared'?['dispatching','cancelled','conflict','rejected']:row.state==='dispatching'?['confirmed','observed','acknowledged','rejected']:[]).includes(state)||row.state==='prepared'&&row.expiresAt<=now())throw error();if(state==='dispatching'&&rows.some(other=>other.id!==id&&other.providerIdentity===row.providerIdentity&&other.state==='dispatching'))throw fail('Für dieses Google-Konto ist bereits ein Abwesenheitsauftrag unbestätigt.','vacation-uncertain');Object.assign(row,{state,version:row.version+1,...(observedFingerprint?{observedFingerprint}:{})});validate(row);return {write:true,value:row}})}
 });
}
