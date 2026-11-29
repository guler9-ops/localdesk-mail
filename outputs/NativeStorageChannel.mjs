import {fstatSync} from 'node:fs';
import {Socket} from 'node:net';
import {randomBytes,randomUUID} from 'node:crypto';
const instances=new WeakSet(),maxFrame=2_250_000,maxPending=32,deadline=10000;
const object=x=>x&&typeof x==='object'&&!Array.isArray(x),exact=(x,keys)=>object(x)&&Object.keys(x).sort().join(',')===[...keys].sort().join(','),hex=x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x),uuid=x=>typeof x==='string'&&/^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/.test(x);
const fields=new Map([['owner-proof',[]],['status',[]],['inspect',[]],['legacy',[]],['prepare-sources',['expected']],['begin',['expectedSources']],['recover',['transitionId']],['stage',['transitionId']],['activate',['transitionId']],['read',[]],['guard',[]],['cas',['expected','payload']]]);
const fail=(code='storage-owner-lost',extra={})=>Object.assign(Error('Die private Speicherverbindung ist nicht mehr verfügbar. Prüfen Sie den ursprünglichen lokalen Status; einen begonnenen Auftrag nicht automatisch wiederholen.'),{code,...extra});
const authorityFailures=new Set(['lease-lost','commit-unconfirmed','admission','owner-record','owner-record-stale','owner-record-missing','legacy-owner','source-stale','source-alias','foreign-intent','foreign-freeze','path']);
export function parseNativeStorageJSON(bytes){
 if(bytes.length>maxFrame||bytes.subarray(0,3).equals(Buffer.from([239,187,191])))throw fail('storage-frame-encoding');const text=new TextDecoder('utf-8',{fatal:true,ignoreBOM:true}).decode(bytes);let position=0,tokens=0;
 const white=()=>{while(/[ \t\r\n]/.test(text[position]||'!'))position++};
 function string(){const start=position;if(text[position++]!=='"')throw fail('storage-frame-encoding');for(;position<text.length;position++){if(text[position]==='\\'){position++;continue}if(text[position]==='"'){position++;const value=JSON.parse(text.slice(start,position));if(/[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/u.test(value))throw fail('storage-frame-encoding');return value}}throw fail('storage-frame-encoding')}
 function value(depth){if(depth>64||++tokens>500000)throw fail('storage-frame-limit');white();const start=position,char=text[position];
  if(char==='"'){string();return}if(char==='{'){position++;white();const seen=new Set();if(text[position]==='}'){position++;return}for(;;){white();const key=string();if(seen.has(key))throw fail('storage-frame-duplicate');seen.add(key);white();if(text[position++]!==':')throw fail('storage-frame-encoding');value(depth+1);white();const end=text[position++];if(end==='}')return;if(end!==',')throw fail('storage-frame-encoding')}}
  if(char==='['){position++;white();if(text[position]===']'){position++;return}for(;;){value(depth+1);white();const end=text[position++];if(end===']')return;if(end!==',')throw fail('storage-frame-encoding')}}
  for(const word of ['true','false','null'])if(text.startsWith(word,position)){position+=word.length;return}
  const number=/^-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?/.exec(text.slice(position));if(!number||!Number.isFinite(Number(number[0])))throw fail('storage-frame-encoding');position+=number[0].length;if(position===start)throw fail('storage-frame-encoding');
 }
 value(0);white();if(position!==text.length)throw fail('storage-frame-encoding');return JSON.parse(text);
}
let attempted=false;
export const isNativeStorageCoordinator=value=>instances.has(value);
// Only the admitted early entry may use this fixed inherited lane. This is
// process-local wiring, not a standalone host/package admission attestation.
// No stream, FD number, path, owner claim or ENV override is accepted.
export async function openNativeStorageChannel(){
 if(attempted)throw fail();attempted=true;
 const a=fstatSync(7,{bigint:true}),b=fstatSync(8,{bigint:true});if(!a.isFIFO()||!b.isFIFO()||a.dev===b.dev&&a.ino===b.ino)throw fail('storage-private-pipe');
 const input=new Socket({fd:7,readable:true,writable:false,allowHalfOpen:true}),output=new Socket({fd:8,readable:false,writable:true,allowHalfOpen:true}),clientNonce=randomBytes(32).toString('hex'),helloId=randomUUID();
 let alive=true,accepting=true,ready=false,buffer=Buffer.alloc(0),nativeNonce,epoch,proof,sequence=0,active=null,helloResolve,helloReject,finishedResolve;
 const waiting=[],hello=new Promise((resolve,reject)=>{helloResolve=resolve;helloReject=reject}),finished=new Promise(resolve=>finishedResolve=resolve);let inputClosed=false,outputClosed=false;
 function lost(code='storage-owner-lost'){
  if(!alive)return;alive=false;clearTimeout(helloTimer);helloReject(fail(code));
  if(active){clearTimeout(active.timer);active.reject(fail(code,{nativeCommitUnconfirmed:active.command==='cas',nativeTransitionUnconfirmed:['prepare-sources','begin','recover','stage','activate'].includes(active.command)}));active=null}
  for(const item of waiting)item.reject(fail(code,{nativeCommandNotDispatched:true}));waiting.length=0;input.destroy();output.destroy();
 }
 const helloTimer=setTimeout(()=>lost('storage-owner-timeout'),deadline);helloTimer.unref?.();
 input.on('error',()=>lost());output.on('error',()=>lost());input.on('end',()=>lost());input.on('close',()=>{inputClosed=true;lost();if(outputClosed)finishedResolve()});output.on('close',()=>{outputClosed=true;lost();if(inputClosed)finishedResolve()});
 function sendNext(){
  if(!accepting&&!active){lost();return}
  if(!alive||!ready||active||!waiting.length)return;
  if(sequence>=Number.MAX_SAFE_INTEGER){lost('storage-counter');return}
  const row=waiting.shift();active=row;row.sequence=++sequence;
  const bytes=Buffer.from(JSON.stringify({version:1,domain:'NJP1',type:'command',id:row.id,clientNonce,nativeNonce,epoch,sequence:row.sequence,command:row.command,input:row.input})+'\n');
  if(bytes.length>maxFrame){active=null;row.reject(fail('storage-frame-limit',{nativeCommandNotDispatched:true}));sendNext();return}
  row.timer=setTimeout(()=>lost('storage-owner-timeout'),deadline);row.timer.unref?.();output.write(bytes,error=>{if(error)lost()});
 }
 function receive(value){
  if(!ready){
   const keys=['version','domain','type','id','clientNonce','nativeNonce','epoch','profileIdentity','configDigest','sourceSetDigest','root','sourceNames'];
   if(!exact(value,keys)||value.version!==1||value.domain!=='NJP1'||value.type!=='hello'||value.id!==helloId||value.clientNonce!==clientNonce||!['nativeNonce','epoch','profileIdentity','configDigest','sourceSetDigest'].every(key=>hex(value[key]))||typeof value.root!=='string'||!value.root.startsWith('/')||value.root.length>4096||/[\0\r\n]/.test(value.root)||!exact(value.sourceNames,['folders','transfers'])||value.sourceNames.folders!=='folder-intents-v1.json'||value.sourceNames.transfers!=='transfer-intents-v1.json')return lost('storage-owner-proof');
   clearTimeout(helloTimer);nativeNonce=value.nativeNonce;epoch=value.epoch;proof=Object.freeze({profileIdentity:value.profileIdentity,configDigest:value.configDigest,sourceSetDigest:value.sourceSetDigest,root:value.root,sourceNames:Object.freeze({...value.sourceNames})});ready=true;helloResolve();return;
  }
  const row=active,common=['version','domain','type','id','clientNonce','nativeNonce','epoch','sequence'];
  if(!row||!exact(value,[...common,value.type==='result'?'result':'code'])||value.version!==1||value.domain!=='NJP1'||!['result','error'].includes(value.type)||value.id!==row.id||value.clientNonce!==clientNonce||value.nativeNonce!==nativeNonce||value.epoch!==epoch||value.sequence!==row.sequence)return lost('storage-frame-binding');
  if(value.type==='error'&&(typeof value.code!=='string'||!/^[a-z][a-z0-9-]{0,79}$/.test(value.code)))return lost('storage-frame-binding');
  clearTimeout(row.timer);active=null;
  if(value.type==='result')row.resolve(value.result);
  else{row.reject(fail(value.code,{nativeCommitUnconfirmed:row.command==='cas'&&value.code==='commit-unconfirmed',nativeTransitionUnconfirmed:['prepare-sources','begin','recover','stage','activate'].includes(row.command)&&value.code==='commit-unconfirmed'}));if(authorityFailures.has(value.code))return lost(value.code)}
  sendNext();
 }
 input.on('data',chunk=>{
  if(!alive)return;buffer=Buffer.concat([buffer,chunk]);
  for(;;){const end=buffer.indexOf(10);if(end<0){if(buffer.length>=maxFrame)lost('storage-frame-limit');return}if(end+1>maxFrame){lost('storage-frame-limit');return}
   const raw=buffer.subarray(0,end);buffer=buffer.subarray(end+1);let value;try{value=parseNativeStorageJSON(raw)}catch{return lost('storage-frame-encoding')}
   receive(value);if(!alive)return;
  }
 });
 output.write(JSON.stringify({version:1,domain:'NJP1',type:'hello',id:helloId,nonce:clientNonce})+'\n',error=>{if(error)lost()});
 try{await hello;if(!alive)throw fail()}catch(error){lost();throw error}
 const proxy=Object.freeze({session:epoch,proof,
  assertAlive(){if(!alive||!accepting||!ready)throw fail();return true},
  call(command,input={}){
   if(!alive||!accepting)return Promise.reject(fail('storage-owner-lost',{nativeCommandNotDispatched:true}));if(!fields.has(command)||!exact(input,fields.get(command)))return Promise.reject(fail('storage-command',{nativeCommandNotDispatched:true}));
   if(waiting.length+(active?1:0)>=maxPending)return Promise.reject(fail('storage-capacity',{nativeCommandNotDispatched:true}));
   let captured;try{captured=structuredClone(input);if(Buffer.byteLength(JSON.stringify(captured))>maxFrame-2048)throw Error()}catch{return Promise.reject(fail('storage-command',{nativeCommandNotDispatched:true}))}
   return new Promise((resolve,reject)=>{waiting.push({id:randomUUID(),command,input:captured,resolve,reject});sendNext()});
  },retire(){if(!accepting)return finished;accepting=false;for(const item of waiting)item.reject(fail('storage-owner-lost',{nativeCommandNotDispatched:true}));waiting.length=0;if(!active)lost();return finished},close(){lost();return finished},finished,
  toJSON(){throw fail('storage-not-serializable')}
 });instances.add(proxy);return proxy;
}
