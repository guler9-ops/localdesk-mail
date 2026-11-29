// Isolated authoritative public-certificate configuration. Explicit path only;
// no product bootstrap, general API, user keychain or private-key storage.
import {open,lstat,realpath,rename,unlink} from 'node:fs/promises';
import {constants} from 'node:fs';
import {isAbsolute,dirname,basename,join} from 'node:path';
import {randomBytes,createHash} from 'node:crypto';
import {inspectSmimeCertificates} from './SmimeCertificates.mjs';
// One authoritative server process; realpath aliases share a queue. This is
// deliberately not a lock against unrelated OS processes editing the file.
const queues=new Map(),maximum=512000;
const failure=code=>Object.assign(new Error('Die lokale Zertifikatskonfiguration ist nicht sicher verfügbar.'),{code});
const exact=(value,keys)=>value&&typeof value==='object'&&!Array.isArray(value)&&Object.keys(value).length===keys.length&&keys.every(key=>Object.hasOwn(value,key));
const hex=value=>typeof value==='string'&&/^[a-f0-9]{64}$/.test(value);
function configuration(value){
 if(!exact(value,['anchors','recipients'])||!Array.isArray(value.anchors)||value.anchors.length>16||!Array.isArray(value.recipients)||value.recipients.length>32)throw failure('configuration');
 const fingerprints=new Set(),mailboxes=new Set();let bytes=0;
 const anchors=value.anchors.map(pem=>{
  const certs=inspectSmimeCertificates(pem);if(certs.length!==1||!certs[0].certificateAuthority||fingerprints.has(certs[0].fingerprintSha256))throw failure('anchor');
  fingerprints.add(certs[0].fingerprintSha256);bytes+=Buffer.byteLength(certs[0].pem);return certs[0];
 }).sort((a,b)=>a.fingerprintSha256<b.fingerprintSha256?-1:a.fingerprintSha256>b.fingerprintSha256?1:0);
 const recipients=value.recipients.map(row=>{
  if(!exact(row,['mailbox','pem']))throw failure('recipient');const certs=inspectSmimeCertificates(row.pem,{expectedMailbox:row.mailbox});
  if(certs.length!==1||certs[0].certificateAuthority||!['subject-alternative-name','subject-email'].includes(certs[0].mailboxMatch)||mailboxes.has(certs[0].expectedMailbox))throw failure('recipient');
  mailboxes.add(certs[0].expectedMailbox);bytes+=Buffer.byteLength(certs[0].pem);return {mailbox:certs[0].expectedMailbox,pem:certs[0].pem};
 }).sort((a,b)=>a.mailbox<b.mailbox?-1:a.mailbox>b.mailbox?1:0);
 if(bytes>256000)throw failure('quota');return {anchors:anchors.map(cert=>cert.pem),recipients};
}
const revision=state=>createHash('sha256').update(JSON.stringify(state)).digest('hex');
function decode(bytes){
 let state;try{state=JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(bytes))}catch{throw failure('format')}
 if(!exact(state,['version','generation','anchors','recipients'])||state.version!==1||!hex(state.generation))throw failure('format');
 return {version:1,generation:state.generation,...configuration({anchors:state.anchors,recipients:state.recipients})};
}
export function openSmimeTrustStore(path,{authorize=()=>false}={}){
 if(typeof path!=='string'||!isAbsolute(path)||!basename(path)||['.','..'].includes(basename(path))||typeof authorize!=='function')throw failure('configuration');
 const uid=process.getuid?.(),check=(guard=()=>true)=>{for(const policy of [authorize,guard]){if(typeof policy!=='function')throw failure('permission');const result=policy();if(result!==true){result?.catch?.(()=>{});throw failure('permission')}}};
 async function location(guard){
  check(guard);const directory=dirname(path),info=await lstat(directory);check(guard);
  if(!info.isDirectory()||info.isSymbolicLink()||(info.mode&0o777)!==0o700||uid!==undefined&&info.uid!==uid)throw failure('directory');
  const physical=await realpath(directory);check(guard);return {directory:physical,path:join(physical,basename(path))};
 }
 async function readAt(filePath,guard){
  check(guard);let file;try{file=await open(filePath,constants.O_RDONLY|constants.O_NOFOLLOW)}catch(error){check(guard);if(error.code==='ENOENT')return null;throw failure('file')}
  try{
   check(guard);const info=await file.stat();check(guard);if(!info.isFile()||info.nlink!==1||(info.mode&0o777)!==0o600||info.size>maximum||uid!==undefined&&info.uid!==uid)throw failure('file');
   const pieces=[];let length=0;while(length<=maximum){const chunk=Buffer.alloc(Math.min(65536,maximum+1-length)),{bytesRead}=await file.read(chunk,0,chunk.length,null);check(guard);if(!bytesRead)break;length+=bytesRead;pieces.push(chunk.subarray(0,bytesRead))}
   if(length>maximum)throw failure('quota');return decode(Buffer.concat(pieces));
  }finally{await file.close()}
 }
 async function writeAt(target,state,guard){
  const bytes=Buffer.from(JSON.stringify(state));if(bytes.length>maximum)throw failure('quota');
  const temp=join(target.directory,'.'+basename(target.path)+'.'+randomBytes(16).toString('hex')+'.tmp');let file,renamed=false,durable=false;
  try{
   check(guard);file=await open(temp,constants.O_WRONLY|constants.O_CREAT|constants.O_EXCL|constants.O_NOFOLLOW,0o600);check(guard);await file.writeFile(bytes);check(guard);await file.sync();check(guard);await file.close();file=null;check(guard);await rename(temp,target.path);renamed=true;check(guard);
   const directory=await open(target.directory,constants.O_RDONLY|constants.O_DIRECTORY|constants.O_NOFOLLOW);try{await directory.sync();durable=true;check(guard)}finally{await directory.close()}check(guard);
  }catch(error){const result=failure(error.code==='permission'?'permission':'write');if(renamed){result.smimeConfigurationUncertain=true;result.smimeConfigurationReplaced=true;if(durable)result.smimeConfigurationCommitted=true;}throw result}
  finally{if(file)await file.close().catch(()=>{});if(!renamed)await unlink(temp).catch(()=>{})}
 }
 async function transaction(operation,guard=()=>true){
  const target=await location(guard),prior=queues.get(target.path)||Promise.resolve();
  const request=prior.then(async()=>{check(guard);const state=await readAt(target.path,guard);check(guard);return operation(state,target)}),settled=request.catch(()=>{});queues.set(target.path,settled);settled.finally(()=>{if(queues.get(target.path)===settled)queues.delete(target.path)});return request;
 }
 const snapshot=state=>state?{revision:revision(state),anchors:[...state.anchors],recipients:state.recipients.map(row=>({...row}))}:{revision:null,anchors:[],recipients:[]};
 return Object.freeze({
  read(){return transaction(state=>snapshot(state))},
  compareAndSwap(expected,value,{isCurrent:guard=()=>true}={}){
   try{check(guard);if(expected!==null&&!hex(expected))throw failure('revision');value=configuration(value)}catch(error){return Promise.reject(error)}
   return transaction(async(state,target)=>{if((state?revision(state):null)!==expected)throw failure('conflict');const next={version:1,generation:randomBytes(32).toString('hex'),...value};await writeAt(target,next,guard);try{check(guard)}catch(error){error.smimeConfigurationUncertain=true;error.smimeConfigurationReplaced=true;error.smimeConfigurationCommitted=true;throw error}return snapshot(next)},guard);
  }
 });
}
// Shared pure validator for the future server-owned setup preview.
export {configuration as normalizeSmimePublicConfiguration};
