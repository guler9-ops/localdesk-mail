import {Socket} from 'node:net';import {randomBytes,randomUUID} from 'node:crypto';
import {sealNativeSigningLaneFDs} from './NativeSigningFDs.mjs';
import {parseSigningJSON as parseJSON} from './SigningJSON.mjs';
const clients=new WeakSet(),receipts=new WeakMap(),grants=new WeakMap(),hex=x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x),nonce=()=>randomBytes(32).toString('hex');
const fail=code=>Object.assign(Error('Die native Signaturfreigabe ist nicht verfügbar. Es wurde nicht gesendet.'),{code});
export const isNativeSigningClient=x=>clients.has(x);
export function privateSigningReceipt(value){const actual=receipts.get(value);if(!actual)throw fail('sign-receipt');const {assertCurrent,claimed,...metadata}=actual;return Object.freeze({...metadata,request:structuredClone(metadata.request),cms:Buffer.from(metadata.cms)})}
export function consumeNativeSendGrant(value){const row=grants.get(value);if(!row||row.used)throw fail('sign-send-grant');row.used=true;row.assertCurrent();return Object.freeze({...row.data,cms:Buffer.from(row.data.cms),request:structuredClone(row.request),assertCurrent:row.assertCurrent})}
export async function openNativeSigningClient(){
 sealNativeSigningLaneFDs();const input=new Socket({fd:9,readable:true,writable:false,allowHalfOpen:true}),output=new Socket({fd:10,readable:false,writable:true,allowHalfOpen:true});
 const channel=randomUUID();let epoch='',seq=0,alive=true,buffer=Buffer.alloc(0);const pending=new Map(),activeReceipts=new Map();
 function retire(){if(!alive)return;alive=false;for(const row of pending.values()){clearTimeout(row.timer);clearTimeout(row.abortTimer);row.signal?.removeEventListener('abort',row.abort);row.reject(fail('sign-channel-retired'))}pending.clear();input.destroy();output.destroy()}
 function write(value){const body=Buffer.from(JSON.stringify(value));if(body.length>16000000||output.writableLength+body.length>18000000)throw fail('sign-channel-size');const frame=Buffer.alloc(8+body.length);frame.write('NSC1');frame.writeUInt32BE(body.length,4);body.copy(frame,8);output.write(frame,error=>{if(error)retire()})}
 function message(method,payload,{assertCurrent,signal}={}){
  if(!alive||pending.size||method==='sign'&&activeReceipts.size) return Promise.reject(fail('sign-channel-busy'));signal?.throwIfAborted();
  const id=randomUUID(),n=nonce(),sequence=++seq;
  return new Promise((resolve,reject)=>{const row={id,nonce:n,seq:sequence,method,payload,assertCurrent,resolve,reject,signal};row.abort=()=>{if(row.aborting)return;row.aborting=true;try{write({v:1,domain:'NSC1',channel,epoch,kind:'cancel',id,nonce:n})}catch{retire();return}if(method!=='sign'){retire();return}row.abortTimer=setTimeout(retire,5000)};row.timer=setTimeout(row.abort,method==='sign'?300000:5000);pending.set(id,row);signal?.addEventListener('abort',row.abort,{once:true});try{write({v:1,domain:'NSC1',channel,epoch,kind:'request',id,nonce:n,seq:sequence,method,payload})}catch{retire()}});
 }
 input.on('error',retire);input.on('end',retire);output.on('error',retire);
 input.on('data',part=>{try{buffer=Buffer.concat([buffer,part]);if(buffer.length>17000000)throw fail('sign-channel-size');while(buffer.length>=8){if(buffer.subarray(0,4).toString()!=='NSC1')throw fail('sign-channel-protocol');const n=buffer.readUInt32BE(4);if(!n||n>16000000)throw fail('sign-channel-size');if(buffer.length<8+n)break;const q=parseJSON(buffer.subarray(8,8+n));buffer=buffer.subarray(8+n);
   if(q.kind==='expired'){if(Object.keys(q).sort().join('|')!=='channel|domain|epoch|kind|operationID|revision|v'||q.v!==1||q.domain!=='NSC1'||q.channel!==channel||q.epoch!==epoch||!hex(q.operationID)||!hex(q.revision))throw fail('sign-channel-protocol');const receipt=activeReceipts.get(q.operationID);if(receipt&&receipt.revision===q.revision){receipt.expired=true;activeReceipts.delete(q.operationID)}continue}
   const row=pending.get(q.id);if(!row||q.v!==1||q.domain!=='NSC1'||q.channel!==channel||q.nonce!==row.nonce||!hex(q.epoch)||epoch&&q.epoch!==epoch)throw fail('sign-channel-protocol');
   if(q.kind==='current'){
    if(Object.keys(q).sort().join('|')!=='challenge|channel|domain|epoch|id|kind|nonce|v'||!hex(q.challenge)||!['sign','claim'].includes(row.method))throw fail('sign-channel-protocol');let current=false;try{row.signal?.throwIfAborted();current=row.assertCurrent()===true}catch{}
    if(!row.aborting)write({v:1,domain:'NSC1',channel,epoch,kind:'current-reply',id:row.id,nonce:row.nonce,challenge:q.challenge,current});continue;
   }
   if(Object.keys(q).sort().join('|')!=='channel|domain|epoch|id|kind|nonce|result|seq|v'||q.kind!=='response'||q.seq!==row.seq)throw fail('sign-channel-protocol');
   if(row.method==='hello'){if(epoch||q.result?.purpose!=='manual-smime-signing'||q.result?.epoch!==q.epoch)throw fail('sign-channel-protocol');epoch=q.epoch}
   clearTimeout(row.timer);clearTimeout(row.abortTimer);row.signal?.removeEventListener('abort',row.abort);pending.delete(row.id);row.resolve(q.result);
  }}catch{retire()}});
 await message('hello',{purpose:'manual-smime-signing'});
 const client=Object.freeze({
  async sign(request,{assertCurrent,signal}={}){
   if(typeof assertCurrent!=='function'||assertCurrent()!==true)throw fail('sign-source');
   const result=await message('sign',request,{assertCurrent,signal});signal?.throwIfAborted();if(assertCurrent()!==true)throw fail('sign-source');
   if(!result||Object.keys(result).sort().join('|')!=='cms|entityDigest|envelopeDigest|fingerprint|identityGeneration|identityID|mimeDigest|nativeGeneration|operationID|pairedOwner|registryRevision|revision|state'||result.state!=='signed'||['operationID','revision','pairedOwner','mimeDigest','entityDigest','envelopeDigest'].some(k=>result[k]!==request[k])||!hex(result.fingerprint)||!hex(result.registryRevision)||!['identityID','identityGeneration','nativeGeneration'].every(k=>typeof result[k]==='string'&&/^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/.test(result[k]))||typeof result.cms!=='string'||! /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(result.cms))throw fail('sign-native-result');
   const cms=Buffer.from(result.cms,'base64');if(!cms.length||cms.length>10000000)throw fail('sign-native-result');const value=Object.freeze({purpose:'native-signed-receipt'}),record={...result,cms:Buffer.from(cms),epoch,request:structuredClone(request),assertCurrent,claimed:false};receipts.set(value,record);activeReceipts.set(result.operationID,record);return value;
  },async cancelReceipt(value){const row=receipts.get(value);if(!row||row.claimed||row.expired)return false;row.claimed=true;activeReceipts.delete(row.operationID);const result=await message('cancel-receipt',{operationID:row.operationID,revision:row.revision});if(result?.state!=='cancelled')throw fail('sign-cancel-unconfirmed');return true},async claimReceipt(value,{signal}={}){
   const row=receipts.get(value);if(!row||row.claimed||row.expired||row.epoch!==epoch)throw fail('sign-receipt');row.claimed=true;activeReceipts.delete(row.operationID);signal?.throwIfAborted();if(row.assertCurrent()!==true)throw fail('sign-source');
   const result=await message('claim',{operationID:row.operationID,revision:row.revision},{assertCurrent:row.assertCurrent,signal});if(!result||Object.keys(result).sort().join('|')!=='operationID|revision|state'||result.state!=='authorized'||result.operationID!==row.operationID||result.revision!==row.revision)throw fail('sign-authority-unavailable');const assertCurrent=()=>{if(!alive||row.assertCurrent()!==true)throw fail('sign-source');return true};signal?.throwIfAborted();assertCurrent();const grant=Object.freeze({purpose:'native-authorized-exact-send'});grants.set(grant,{data:privateSigningReceipt(value),request:row.request,assertCurrent,used:false});return grant;
  },current(){if(!alive)throw fail('sign-channel-retired');return true},close:retire,toJSON(){throw fail('sign-private')}
 });clients.add(client);return client;
}
