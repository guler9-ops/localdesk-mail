import {Socket} from 'node:net';
import {createHash,randomBytes,randomUUID} from 'node:crypto';
import {sealNativeProtectionLaneFDs} from './NativeProtectionFDs.mjs';
import {parseSigningJSON as parseJSON} from './SigningJSON.mjs';
const clients=new WeakSet(),receipts=new WeakMap(),grants=new WeakMap(),hex=x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x),uuid=x=>typeof x==='string'&&/^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/.test(x),hash=x=>createHash('sha256').update(x).digest('hex');
const exact=(x,keys)=>x&&typeof x==='object'&&!Array.isArray(x)&&Object.keys(x).length===keys.length&&keys.every(key=>Object.hasOwn(x,key));
const fail=code=>Object.assign(Error('Die private Verschlüsselungsfreigabe ist nicht mehr verfügbar. Es wurde keine neue Nachricht gesendet und kein Original verändert.'),{code});
const base64=(value,cap)=>{if(typeof value!=='string'||!value.length||value.length>Math.ceil(cap/3)*4||value.length%4||!/^[A-Za-z0-9+/]*={0,2}$/.test(value))throw fail('protection-payload');const bytes=Buffer.from(value,'base64');if(bytes.length>cap||bytes.toString('base64')!==value)throw fail('protection-payload');return bytes};
export const isNativeProtectionClient=value=>clients.has(value);
export function privateProtectionReceipt(value){const row=receipts.get(value);if(!row)throw fail('protection-receipt');const {receiptToken,cms,...data}=row.metadata;return Object.freeze({...data,request:structuredClone(row.request),...(cms?{cms:Buffer.from(cms)}:{})})}
export function consumeEncryptionSendGrant(value){const grant=grants.get(value);if(!grant||grant.used)throw fail('protection-grant');grant.used=true;return Object.freeze({...privateProtectionReceipt(grant.receipt),assertCurrent:grant.assertCurrent,finish:grant.finish})}

export async function openNativeProtectionClient({enableLegacyRead=false}={}){
 sealNativeProtectionLaneFDs();
 const input=new Socket({fd:11,readable:true,writable:false,allowHalfOpen:true}),output=new Socket({fd:12,readable:false,writable:true,allowHalfOpen:true}),channel=randomUUID();
 let legacyEnabled=false;const wantsLegacy=enableLegacyRead===true;let epoch='',sequence=0,alive=true,buffer=Buffer.alloc(0),processing=false;const pending=new Map(),active=new Set();
 function retire(){if(!alive)return;alive=false;for(const row of pending.values()){clearTimeout(row.timer);clearTimeout(row.abortTimer);row.signal?.removeEventListener('abort',row.abort);row.reject(fail('protection-channel-retired'))}pending.clear();for(const row of active)row.finished=true;active.clear();buffer.fill(0);buffer=Buffer.alloc(0);input.destroy();output.destroy()}
 function write(value){if(!alive)throw fail('protection-channel-retired');const body=Buffer.from(JSON.stringify(value));if(body.length>36_000_000||output.writableLength+body.length>38_000_000)throw fail('protection-size');const frame=Buffer.alloc(8+body.length);frame.write('NCE1');frame.writeUInt32BE(body.length,4);body.copy(frame,8);output.write(frame,error=>{if(error)retire()})}
 async function message(method,payload,{assertCurrent,signal}={}){
  if(!alive||pending.size)throw fail('protection-channel-busy');signal?.throwIfAborted();if(assertCurrent&&await assertCurrent()!==true)throw fail('protection-stale');if(!alive||pending.size)throw fail('protection-channel-busy');signal?.throwIfAborted();
  const id=randomUUID(),nonce=randomBytes(32).toString('hex'),seq=++sequence;
  return new Promise((resolve,reject)=>{
   const row={id,nonce,seq,method,assertCurrent,signal,resolve,reject};
   row.abort=()=>{if(row.aborting)return;row.aborting=true;try{write({v:1,domain:'NCE1',channel,epoch,kind:'cancel',id,nonce})}catch{retire()}row.abortTimer=setTimeout(retire,1500);row.abortTimer.unref()};
   row.timer=setTimeout(()=>{retire()},['protect','unlock','unlock-legacy'].includes(method)?305_000:['claim','current-grant'].includes(method)?60_000:10_000);row.timer.unref();pending.set(id,row);signal?.addEventListener('abort',row.abort,{once:true});
   try{write({v:1,domain:'NCE1',channel,epoch,kind:'request',id,nonce,seq,method,payload});if(signal?.aborted)row.abort()}catch{retire()}
  });
 }
 async function drain(){
  if(processing)return;processing=true;
  try{while(alive&&buffer.length>=8){if(buffer.subarray(0,4).toString()!=='NCE1')throw fail('protection-domain');const n=buffer.readUInt32BE(4);if(!n||n>36_000_000)throw fail('protection-size');if(buffer.length<n+8)break;
   const bytes=buffer.subarray(8,n+8);let q;try{q=parseJSON(bytes)}finally{bytes.fill(0)}buffer=buffer.subarray(n+8);
   const row=pending.get(q.id);if(!row||q.v!==1||q.domain!=='NCE1'||q.channel!==channel||q.nonce!==row.nonce||!hex(q.epoch)||epoch&&q.epoch!==epoch)throw fail('protection-protocol');
   if(q.kind==='current'){
    if(!exact(q,['v','domain','channel','epoch','kind','id','nonce','challenge'])||!hex(q.challenge)||!['protect','unlock','unlock-legacy','claim','current-grant','claim-display','current-display'].includes(row.method))throw fail('protection-protocol');let yes=false;
    try{row.signal?.throwIfAborted();yes=await row.assertCurrent?.()===true;row.signal?.throwIfAborted()}catch{}
    if(!row.aborting&&alive&&pending.get(row.id)===row)write({v:1,domain:'NCE1',channel,epoch,kind:'current-reply',id:row.id,nonce:row.nonce,challenge:q.challenge,current:yes});continue;
   }
   if(!exact(q,['v','domain','channel','epoch','kind','id','nonce','seq','result'])||q.kind!=='response'||q.seq!==row.seq)throw fail('protection-protocol');
   if(row.method==='hello'){if(epoch||!exact(q.result,wantsLegacy?['purpose','epoch','legacyReadOnly']:['purpose','epoch'])||wantsLegacy&&typeof q.result.legacyReadOnly!=='boolean'||q.result.purpose!=='manual-smime-protection'||q.result.epoch!==q.epoch)throw fail('protection-protocol');epoch=q.epoch;legacyEnabled=wantsLegacy&&q.result.legacyReadOnly===true}
   clearTimeout(row.timer);clearTimeout(row.abortTimer);row.signal?.removeEventListener('abort',row.abort);pending.delete(row.id);row.resolve(q.result);
  }}catch{retire()}finally{processing=false}
 }
 input.on('data',chunk=>{if(!alive)return;try{if(buffer.length+chunk.length>36_000_008)throw fail('protection-size');buffer=Buffer.concat([buffer,chunk]);void drain()}catch{retire()}});
 for(const event of ['error','end'])input.on(event,retire);output.on('error',retire);
 await message('hello',{purpose:'manual-smime-protection',...(wantsLegacy?{legacyReadOnly:true}:{})});
 function current(row){if(!alive||row.finished||row.epoch!==epoch)throw fail('protection-stale');return true}
 function token(row){return {operationID:row.request.operationID,revision:row.request.revision,receiptToken:row.metadata.receiptToken}}
 function read(value){const row=receipts.get(value);if(!row)throw fail('protection-receipt');current(row);return row}
 async function finish(value){const row=receipts.get(value);if(!row||row.finished)return false;row.finished=true;active.delete(row);if(!alive)return false;const result=await message('finish',token(row));if(result?.state!=='finished')throw fail('protection-finish');return true}
 async function approve(method,request,{assertCurrent,signal}={}){
  if(active.size||typeof assertCurrent!=='function')throw fail('protection-channel-busy');
  let result;try{
  result=await message(method,request,{assertCurrent,signal});signal?.throwIfAborted();if(await assertCurrent()!==true)throw fail('protection-stale');
  const identity=['identityID','identityGeneration','nativeGeneration'];
  if(method==='protect'){
   if(!exact(result,['state','operationID','revision','pairedOwner','mimeDigest','entityDigest','envelopeDigest','certificatePlanDigest','certificateRevision','sign','identityID','identityGeneration','fingerprint','nativeGeneration','registryRevision','protectionDigest','cms','receiptToken'])||result.state!=='encrypted'||['operationID','revision','pairedOwner','mimeDigest','entityDigest','envelopeDigest','certificatePlanDigest','sign'].some(key=>result[key]!==request[key])||typeof result.sign!=='boolean'||!hex(result.certificateRevision)||!hex(result.protectionDigest))throw fail('protection-result');
   const revision=JSON.parse(request.certificatePlanJSON).revision;if(result.certificateRevision!==revision||result.protectionDigest!==hash(Buffer.from([request.sign?'sign-encrypt':'encrypt',revision,request.certificatePlanDigest,result.identityID,result.identityGeneration,result.fingerprint,result.nativeGeneration,result.registryRevision,request.mimeDigest,request.envelopeDigest].join('\0'))))throw fail('protection-result');
   result.cms=base64(result.cms,16_000_000);
  }else if(method==='unlock-legacy'){
   if(!legacyEnabled||!exact(result,['state','operationID','revision','pairedOwner','originalDigest','viewDigest','cmsDigest','identityID','identityGeneration','fingerprint','nativeGeneration','registryRevision','integrity','legacyReadOnly','profile','receiptToken'])||result.state!=='legacy-decrypted'||result.integrity!=='not-provided'||result.legacyReadOnly!==true||result.profile!==request.profile||!['aes-128-cbc','aes-256-cbc'].includes(result.profile)||['operationID','revision','pairedOwner','originalDigest','viewDigest','cmsDigest'].some(key=>result[key]!==request[key]))throw fail('protection-result');
  }else if(!exact(result,['state','operationID','revision','pairedOwner','originalDigest','viewDigest','cmsDigest','identityID','identityGeneration','fingerprint','nativeGeneration','registryRevision','receiptToken'])||result.state!=='decrypted'||['operationID','revision','pairedOwner','originalDigest','viewDigest','cmsDigest'].some(key=>result[key]!==request[key]))throw fail('protection-result');
  if(!identity.every(key=>uuid(result[key]))||!['fingerprint','registryRevision','receiptToken'].every(key=>hex(result[key])))throw fail('protection-result');
  const value=Object.freeze({purpose:method==='protect'?'native-encrypted-receipt':method==='unlock-legacy'?'native-legacy-read-receipt':'native-decrypted-receipt'}),row={metadata:result,request:structuredClone(request),assertCurrent,epoch,claimed:false,finished:false};receipts.set(value,row);active.add(row);return value;
  }catch(error){if(alive&&result?.operationID===request.operationID&&result?.revision===request.revision&&hex(result?.receiptToken))try{await message('cancel-receipt',{operationID:request.operationID,revision:request.revision,receiptToken:result.receiptToken})}catch{retire()}throw error}
 }
 async function consumeDisplay(value,{signal,retainLease=false}={},legacy=false){const row=read(value);if(row.claimed||row.metadata.state!==(legacy?'legacy-decrypted':'decrypted'))throw fail('protection-consumed');row.claimed=true;let content,keep=false;
   try{const result=await message('claim-display',token(row),{assertCurrent:row.assertCurrent,signal});if(!exact(result,legacy?['state','operationID','revision','contentBase64','contentDigest','integrity','legacyReadOnly']:['state','operationID','revision','contentBase64','contentDigest'])||result.state!==(legacy?'legacy-display':'display')||legacy&&(result.integrity!=='not-provided'||result.legacyReadOnly!==true)||result.operationID!==row.request.operationID||result.revision!==row.request.revision||!hex(result.contentDigest))throw fail('protection-result');content=base64(result.contentBase64,20_000_000);if(hash(content)!==result.contentDigest)throw fail('protection-result');current(row);signal?.throwIfAborted();if(await row.assertCurrent()!==true)throw fail('protection-stale');const proof=await message('current-display',token(row),{assertCurrent:row.assertCurrent,signal});if(!exact(proof,['state','operationID','revision'])||proof.state!=='current'||proof.operationID!==row.request.operationID||proof.revision!==row.request.revision)throw fail('protection-stale');current(row);signal?.throwIfAborted();if(await row.assertCurrent()!==true)throw fail('protection-stale');keep=retainLease===true;return content}catch(error){content?.fill(0);throw error}finally{if(!keep){try{await finish(value)}catch{retire()}row.finished=true;active.delete(row)}}
 }
 const client=Object.freeze({
  protect:(request,options)=>approve('protect',request,options),unlock:(request,options)=>approve('unlock',request,options),
  unlockLegacy:(request,options)=>{if(!legacyEnabled)throw fail('legacy-unavailable');return approve('unlock-legacy',request,options)},supportsLegacyRead:()=>alive&&legacyEnabled,
  async claimReceipt(value,{signal}={}){const row=read(value);if(row.claimed||row.metadata.state!=='encrypted')throw fail('protection-consumed');row.claimed=true;const result=await message('claim',token(row),{assertCurrent:row.assertCurrent,signal});if(!exact(result,['state','operationID','revision'])||result.state!=='authorized'||result.operationID!==row.request.operationID||result.revision!==row.request.revision)throw fail('protection-authority');
   const assertCurrent=async()=>{current(row);if(await row.assertCurrent()!==true)throw fail('protection-stale');const proof=await message('current-grant',token(row),{assertCurrent:row.assertCurrent,signal});if(!exact(proof,['state','operationID','revision'])||proof.state!=='current'||proof.operationID!==row.request.operationID||proof.revision!==row.request.revision)throw fail('protection-stale');current(row);if(await row.assertCurrent()!==true)throw fail('protection-stale');return true};
   await assertCurrent();const grant=Object.freeze({purpose:'native-encrypted-send'});grants.set(grant,{receipt:value,assertCurrent,finish:()=>finish(value),used:false});return grant;
  },
  claimDisplay:(value,options)=>consumeDisplay(value,options,false),
  claimLegacyDisplay:(value,options)=>consumeDisplay(value,options,true),
  async assertDisplayCurrent(value,{signal}={}){const row=read(value);if(!row.claimed||!['decrypted','legacy-decrypted'].includes(row.metadata.state))throw fail('protection-consumed');if(await row.assertCurrent()!==true)throw fail('protection-stale');const proof=await message('current-display',token(row),{assertCurrent:row.assertCurrent,signal});if(!exact(proof,['state','operationID','revision'])||proof.state!=='current'||proof.operationID!==row.request.operationID||proof.revision!==row.request.revision)throw fail('protection-stale');current(row);signal?.throwIfAborted();if(await row.assertCurrent()!==true)throw fail('protection-stale');return true},
  cancelReceipt:finish,current(){if(!alive)throw fail('protection-channel-retired');return true},close:retire,toJSON(){throw fail('protection-private')}
 });clients.add(client);return client;
}
