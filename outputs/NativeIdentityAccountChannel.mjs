import {isNativeAccountAuthority} from './NativeIdentityAccountAuthority.mjs';
import {sealNativeIdentityFDs} from './NativeIdentityFDs.mjs';
import {fstatSync} from 'node:fs';
import {Socket} from 'node:net';
import {randomUUID} from 'node:crypto';
const attached=new WeakSet();let channelActive=false;
const uuid=x=>typeof x==='string'&&/^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/.test(x);
const hex=x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x);
function keys(o,names){if(!o||typeof o!=='object'||Array.isArray(o)||Object.keys(o).join('|')!==names.join('|'))throw Error('NIA protocol')}
export function parseNiaJSON(bytes){
 let p=0,tokens=0;const s=new TextDecoder('utf-8',{fatal:true}).decode(bytes);
 function str(){if(s[p++]!=='"')throw Error('NIA string');const start=p;while(p<s.length&&s[p]!=='"'){const c=s.charCodeAt(p++);if(c<32||c>126||c===92)throw Error('NIA ASCII')};if(s[p++]!=='"')throw Error('NIA string');return s.slice(start,p-1)}
 function value(depth=0){if(depth>5||++tokens>1024)throw Error('NIA limits');const c=s[p];
  if(c==='"')return str();if(c==='{'){p++;const o=Object.create(null);if(s[p]==='}'){p++;return o}for(;;){const k=str();if(Object.hasOwn(o,k)||s[p++]!==':')throw Error('NIA duplicate');o[k]=value(depth+1);if(s[p]==='}'){p++;return o}if(s[p++]!==',')throw Error('NIA object')}}
  if(c==='['){p++;const a=[];if(s[p]===']'){p++;return a}for(;;){a.push(value(depth+1));if(s[p]===']'){p++;return a}if(s[p++]!==',')throw Error('NIA array')}}
  for(const [word,v]of [['true',true],['false',false],['null',null]])if(s.startsWith(word,p)){p+=word.length;return v}
  const m=/^(?:0|[1-9][0-9]*)/.exec(s.slice(p));if(!m)throw Error('NIA value');p+=m[0].length;const n=Number(m[0]);if(!Number.isSafeInteger(n))throw Error('NIA number');return n;
 }
 const result=value();if(p!==s.length)throw Error('NIA tail');return result;
}
export function encodeNiaFrame(value){const body=Buffer.from(JSON.stringify(value));if(!body.length||body.length>16384)throw Error('NIA size');const prefix=Buffer.alloc(8);prefix.write('NIA1');prefix.writeUInt32BE(body.length,4);return Buffer.concat([prefix,body])}
export function createNativeIdentityAccountChannel({inputFD,outputFD,authority}){
 if(channelActive||!isNativeAccountAuthority(authority)||attached.has(authority))throw Error('NIA authority');
 if(inputFD!==5||outputFD!==6)throw Error('NIA fixed private descriptors');sealNativeIdentityFDs();
 if(!Number.isInteger(inputFD)||!Number.isInteger(outputFD)||inputFD<3||outputFD<3||inputFD===outputFD)throw Error('NIA descriptors');
 const a=fstatSync(inputFD,{bigint:true}),b=fstatSync(outputFD,{bigint:true});if(!a.isFIFO()||!b.isFIFO()||a.dev===b.dev&&a.ino===b.ino)throw Error('NIA private pipes');
 attached.add(authority);channelActive=true;let inputClosed=false,outputClosed=false,finish;const finished=new Promise(resolve=>finish=resolve);let closed=false,buffer=Buffer.alloc(0),session=null,sequence=0;const contexts=new Map(),process=randomUUID();
 const input=new Socket({fd:inputFD,readable:true,writable:false,allowHalfOpen:true}),output=new Socket({fd:outputFD,readable:false,writable:true,allowHalfOpen:true});
 function close(){if(closed)return;closed=true;for(const h of contexts.values())h.close();contexts.clear();authority.releaseAll();input.destroy();output.destroy();buffer=Buffer.alloc(0)}
 function request(q){keys(q,['v','channel','process','requestId','nonce','seq','method','payload']);if(q.v!==1||!uuid(q.channel)||!uuid(q.requestId)||!hex(q.nonce)||!Number.isSafeInteger(q.seq)||q.seq!==sequence+1)throw Error('NIA binding');sequence=q.seq;
  let result;
  if(!session){if(q.method!=='hello'||q.process!=='')throw Error('NIA admission');keys(q.payload,['owner']);if(!hex(q.payload.owner))throw Error('NIA owner');session={channel:q.channel,owner:q.payload.owner};result={owner:session.owner}}
  else{for(const[token,h]of contexts)if(!h.current()){h.close();contexts.delete(token)}if(q.channel!==session.channel||q.process!==process||q.method==='hello')throw Error('NIA incarnation');
   if(q.method==='list'){keys(q.payload,[]);const accounts=authority.list();if(accounts.length>20)throw Error('NIA list');result={accounts}}
   else if(q.method==='open'){keys(q.payload,['accountId']);if(typeof q.payload.accountId!=='string'||!/^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/i.test(q.payload.accountId)||contexts.size>=32)throw Error('NIA capture');const h=authority.capture({accountId:q.payload.accountId,owner:session.owner,channel:session.channel,process});if(h){const token=randomUUID();contexts.set(token,h);result={token,context:h.metadata}}else result={token:'',context:null}}
   else if(q.method==='current'){keys(q.payload,['token']);if(!uuid(q.payload.token))throw Error('NIA token');const h=contexts.get(q.payload.token),context=h?.current()||null;if(!context&&h){h.close();contexts.delete(q.payload.token)}result={current:!!context,context}}
   else if(q.method==='release'){keys(q.payload,['token']);if(!uuid(q.payload.token))throw Error('NIA token');contexts.get(q.payload.token)?.close();contexts.delete(q.payload.token);result={released:true}}
   else throw Error('NIA method');
  }
  const reply={v:1,channel:session.channel,process,requestId:q.requestId,nonce:q.nonce,seq:q.seq,method:q.method,result};const bytes=encodeNiaFrame(reply);if(output.writableLength+bytes.length>131072)throw Error('NIA backpressure');output.write(bytes);
 }
 input.on('data',chunk=>{if(closed)return;try{if(buffer.length+chunk.length>65536)throw Error('NIA buffer');buffer=Buffer.concat([buffer,chunk]);while(buffer.length>=8){if(buffer.subarray(0,4).toString()!=='NIA1')throw Error('NIA magic');const size=buffer.readUInt32BE(4);if(!size||size>16384)throw Error('NIA size');if(buffer.length<8+size)break;const bytes=buffer.subarray(8,8+size);buffer=buffer.subarray(8+size);request(parseNiaJSON(bytes))}}catch{close()}});
 for(const e of ['error','end'])input.on(e,close);output.on('error',close);const finalize=()=>{if(inputClosed&&outputClosed){attached.delete(authority);channelActive=false;finish()}};input.on('close',()=>{inputClosed=true;close();finalize()});output.on('close',()=>{outputClosed=true;close();finalize()});
 return Object.freeze({close,finished,get closed(){return closed},toJSON(){throw Error('NIA private channel')}});
}
