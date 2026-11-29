import {randomBytes} from 'node:crypto';
import {isNativeSigningClient,privateSigningReceipt} from './NativeSigningClient.mjs';
import {createSmimeMimeSnapshot} from './SmimeMimeSnapshot.mjs';
import {signingDigest} from './SignDispatchJournal.mjs';
const nonce=()=>randomBytes(32).toString('hex'),hex=x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x);
const fail=(code,message='Die Signaturvorbereitung ist nicht mehr aktuell. Die Nachricht wurde nicht gesendet.')=>Object.assign(Error(message),{code});
const exact=(x,keys)=>x&&typeof x==='object'&&!Array.isArray(x)&&Object.keys(x).every(k=>keys.includes(k));
const allowedMessage=['id','accountSource','connectionRevision','to','cc','bcc','subject','body','html','files','senderName','replyTo','importance','sensitivity','requestReadReceipt','requestDeliveryReceipt','inReplyTo','references','sentFolder'];
export function createSmimeComposeService({manager,signer,journal,now=Date.now}={}){
 if(!manager?.prepareSmime||!manager?.sendSigned||!isNativeSigningClient(signer)||!journal?.begin||!journal?.finishClaim||!journal?.list)throw fail('sign-service-unavailable');
 const operations=new Map();let last=0;
 const clock=()=>{const value=now();if(!Number.isSafeInteger(value)||value<last)throw fail('sign-clock');last=value;return value};
 const ownerCheck=owner=>{if(!hex(owner))throw fail('sign-owner')};
 function current(body,owner,states,sourceCheck=true){ownerCheck(owner);if(!exact(body,['id','revision'])||Object.keys(body).length!==2||!hex(body.id)||!hex(body.revision))throw fail('sign-input');const row=operations.get(body.id);if(!row||row.owner!==owner||row.revision!==body.revision||!states.includes(row.state)||clock()-row.createdAt>300000)throw fail('sign-operation-stale');if(sourceCheck)try{row.prepared.assertCurrent()}catch(error){error.smimeSendNotStarted=true;throw error}return row}
 const view=row=>({id:row.id,revision:row.revision,state:row.state,sender:row.prepared.source.email,...(row.fingerprint?{fingerprint:row.fingerprint}:{}),...(row.delivery?{delivery:structuredClone(row.delivery)}:{})});
 async function prepare(body,{owner,signal}={}){
  ownerCheck(owner);signal?.throwIfAborted();if(!exact(body,['draft','message'])||Object.keys(body).length!==2||!exact(body.draft,['id','revision'])||Object.keys(body.draft).length!==2||typeof body.draft.id!=='string'||!body.draft.id.length||body.draft.id.length>2048||/[\0\r\n]/.test(body.draft.id)||typeof body.draft.revision!=='string'||!body.draft.revision.length||body.draft.revision.length>2048||/[\0\r\n]/.test(body.draft.revision)||!exact(body.message,allowedMessage))throw fail('sign-input');
  const timestamp=clock();for(const [id,row]of operations)if(['accepted','not-sent','cancelled','unknown'].includes(row.state)||timestamp-row.createdAt>300000&&!['native-pending','dispatching'].includes(row.state))operations.delete(id);if(operations.size>=5)throw fail('sign-capacity','Schließe zuerst eine vorhandene Signaturvorbereitung.');
  const input=structuredClone(body.message),draftDigest=signingDigest(JSON.stringify([body.draft,input])),resourceDigest=signingDigest(JSON.stringify([input.accountSource,body.draft.id]));
  if(journal.list().some(row=>row.resource===resourceDigest&&row.state==='unknown'))throw fail('sign-dispatch-unconfirmed','Für diesen Entwurf ist ein früherer Versand ungeklärt. Prüfe zuerst das Postfach. Es wird nicht erneut signiert oder gesendet.');
  if(journal.history(owner).rows.length>=100)throw fail('sign-journal-capacity','Der Signaturverlauf ist voll. Speichere diese E-Mail zuerst als Entwurf und öffne E-Mail-Konten → Signatur-Versandverlauf.');
  const prepared=await manager.prepareSmime(input,{owner,draftDigest,resourceDigest,signal});signal?.throwIfAborted();prepared.assertCurrent();
  const snapshot=createSmimeMimeSnapshot(prepared.originalBytes,{expectedSender:prepared.source.email.toLowerCase()}),envelopeJSON=JSON.stringify(prepared.envelope),envelopeDigest=signingDigest(envelopeJSON),id=nonce(),revision=nonce();
  const request=Object.freeze({operationID:id,revision,pairedOwner:owner,accountID:prepared.source.id,accountSource:prepared.source.source,mailbox:prepared.source.email.toLowerCase(),draftDigest,mimeDigest:snapshot.rawSha256,entityDigest:snapshot.entitySha256,envelopeDigest,contentBase64:snapshot.entityBytes.toString('base64'),subject:prepared.preview.subject,envelopeJSON,files:prepared.preview.files});
  const row={id,revision,owner,createdAt:timestamp,state:'prepared',prepared,snapshot,request,resourceDigest,draftDigest,envelopeDigest,cancel:new AbortController()};operations.set(id,row);return view(row);
 }
 async function approve(body,{owner,signal}={}){
  const row=current(body,owner,['prepared']);row.state='native-pending';const abort=()=>row.cancel.abort(signal.reason);signal?.addEventListener('abort',abort,{once:true});
  try{signal?.throwIfAborted();row.native=await signer.sign(row.request,{assertCurrent:()=>{if(row.cancel.signal.aborted||!['native-pending','signed','dispatching'].includes(row.state))throw fail('sign-cancelled');return row.prepared.assertCurrent()},signal:row.cancel.signal});
   if(row.cancel.signal.aborted||row.state!=='native-pending')throw fail('sign-cancelled');row.prepared.assertCurrent();
   const native=privateSigningReceipt(row.native),entity=Buffer.from('Content-Type: application/pkcs7-mime; smime-type=signed-data\r\nContent-Transfer-Encoding: base64\r\n\r\n'+native.cms.toString('base64').match(/.{1,76}/g).join('\r\n')+'\r\n');
   row.sealed=row.snapshot.attachSealedEntity(entity,{kind:'opaque-signed'});row.identityDigest=signingDigest(JSON.stringify([native.identityID,native.identityGeneration,native.fingerprint,native.nativeGeneration,native.registryRevision]));row.fingerprint=native.fingerprint;row.state='signed';return view(row);
  }catch(error){row.state='not-sent';if(row.native)try{await signer.cancelReceipt(row.native)}catch{}throw error}finally{signal?.removeEventListener('abort',abort)}
 }
 async function confirm(body,{owner,signal}={}){
  const row=current(body,owner,['signed']);row.state='dispatching';let claim,providerStarted=false;
  try{
   signal?.throwIfAborted();claim=await journal.begin({owner,resource:row.resourceDigest,sourceDigest:signingDigest(JSON.stringify(row.prepared.source)),draftDigest:row.draftDigest,mimeDigest:row.snapshot.rawSha256,envelopeDigest:row.envelopeDigest,wireDigest:row.sealed.wireSha256,identityDigest:row.identityDigest},{operationID:row.id});
   const grant=await signer.claimReceipt(row.native,{signal});row.prepared.assertCurrent();signal?.throwIfAborted();providerStarted=true;
   const delivery=await manager.sendSigned(row.prepared,grant,claim,{signal});row.delivery=delivery;row.state='accepted';
   try{await journal.finishClaim(claim,'accepted')}catch{row.delivery={...delivery,journalUnconfirmed:true}}
   return view(row);
  }catch(error){const known=!providerStarted||error.smimeSendNotStarted===true||error.mailSendRejected===true;row.state=known?'not-sent':'unknown';if(known)error.mailSendRejected=true;if(!providerStarted)try{await signer.cancelReceipt(row.native)}catch{}if(claim)try{await journal.finishClaim(claim,known?'rejected':'unknown')}catch{}throw error}
 }
 function status(body,{owner}={}){ownerCheck(owner);if(!exact(body,['id'])||Object.keys(body).length!==1||!hex(body.id))throw fail('sign-input');const row=operations.get(body.id);if(row&&row.owner===owner)return view(row);const stored=journal.list().find(row=>row.id===body.id&&row.owner===owner);if(!stored)throw fail('sign-operation-stale');return {id:stored.id,state:stored.state,recovered:true}}
 async function cancel(body,{owner}={}){const row=current(body,owner,['prepared','native-pending','signed'],false);row.state='cancelled';row.cancel.abort();if(row.native)try{await signer.cancelReceipt(row.native)}catch{}return {id:row.id,state:'cancelled'}}
 return Object.freeze({prepare,approve,confirm,status,cancel,availability(){try{return {available:signer.current()===true,manualOnly:true}}catch{return {available:false,reason:'Die private Signaturverbindung wurde beendet. Starte die native App erneut. Es wurde kein neuer Versand begonnen.'}}},pending({owner}={}){ownerCheck(owner);return journal.list().filter(row=>row.owner===owner&&row.state==='unknown').map(row=>({id:row.id,state:'unknown'}))}});
}
