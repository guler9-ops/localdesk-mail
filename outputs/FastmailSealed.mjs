import {createSmimeProtectionMimeTools} from './SmimeProtectedMime.mjs';
import {createHash} from 'node:crypto';
import {scanMailMimeEnvelope,singleMailEnvelopeFrom,classifySmimeEnvelope} from './MailMimeEnvelope.mjs';
const protectionMime=createSmimeProtectionMimeTools({scanMailMimeEnvelope,classifySmimeEnvelope});
const sha=b=>createHash('sha256').update(b).digest('hex'),id=x=>typeof x==='string'&&/^[A-Za-z0-9_-]{1,255}$/.test(x),mail=x=>typeof x==='string'&&x.length<=254&&/^[^\s@<>\x00-\x1f\x7f]+@[^\s@<>.]+(?:\.[^\s@<>.]+)+$/.test(x);
const fail=(code,message)=>Object.assign(Error(message),{code});
// Internal transport only. Normal manager already consumed BOTH the native
// exact-message authorization and a durable dedicated dispatch claim.
export async function sendFastmailSealed(jmap,context,sealed,{signal}={}){
 let submissionDispatched=false;
 try{
  if(context.sendAuthorized!==true||context.sendCapable!==true||context.accountReadOnly)throw fail('scope','Diese Fastmail-Verbindung erlaubt den Versand nicht.');
  if(!sealed||Object.keys(sealed).some(k=>!['wireBase64','wireSha256','sender','recipients','messageId','sentDate','requestDeliveryReceipt'].includes(k))||sealed.sender!==context.email||!Array.isArray(sealed.recipients)||!sealed.recipients.length||sealed.recipients.length>150||!sealed.recipients.every(mail)||typeof sealed.wireBase64!=='string'||sealed.wireBase64.length>26_666_668)throw fail('input','Die private signierte Nachricht ist ungültig.');
  if(sealed.requestDeliveryReceipt===true)throw fail('unsupported','Fastmail unterstützt die angeforderte Zustellbestätigung in diesem Versandprofil nicht. Entferne diese Option vor dem Signieren.');
  const wire=Buffer.from(sealed.wireBase64,'base64');if(wire.toString('base64')!==sealed.wireBase64||!wire.length||wire.length>20_000_000||sha(wire)!==sealed.wireSha256)throw fail('input','Die signierten Nachrichtenbytes wurden geändert.');
  const parsed=scanMailMimeEnvelope(wire),from=singleMailEnvelopeFrom(parsed);if(from.status!=='single'||from.address!==context.email.toLowerCase()||parsed.headerFields.some(h=>h.name==='bcc'||h.name==='resent-bcc')||!['opaque-signed','encrypted'].includes(classifySmimeEnvelope(parsed).kind)||parsed.headerFields.filter(h=>h.name==='message-id').length!==1||parsed.headerFields.find(h=>h.name==='message-id').value!==sealed.messageId)throw fail('input','Absender oder Signaturhülle passen nicht zur vorbereiteten Nachricht.');
  const kind=classifySmimeEnvelope(parsed).kind;
  if(kind==='opaque-signed'&&(wire.length>8_000_000||sealed.wireBase64.length>12_000_000))throw fail('input','Die signierten Nachrichtenbytes überschreiten das bestehende Signaturprofil.');
  if(kind==='encrypted'&&protectionMime.extractOriginal(wire).profile!=='aes-256-gcm')throw fail('input','Die verschlüsselten Nachrichtenbytes passen nicht zum freigegebenen Profil.');
  await context.assertCurrent();signal?.throwIfAborted();
  const identities=await jmap.identities(context,{signal}),matches=identities.filter(row=>row.email.toLowerCase()===context.email.toLowerCase());if(matches.length!==1)throw fail('identity','Fastmail hat den Absender nicht eindeutig bestätigt.');
  const boxes=await jmap.mailboxes(context,{signal}),drafts=boxes.filter(b=>b.role==='drafts'&&b.myRights.mayAddItems===true),sent=boxes.filter(b=>b.role==='sent'&&b.myRights.mayAddItems===true);if(drafts.length!==1||sent.length!==1)throw fail('folder','Fastmail hat die Entwurfs-/Gesendet-Ordner nicht eindeutig freigegeben.');
  const before=await jmap.call(context,'Email/get',{ids:[],properties:['id']},{signal});if(typeof before.state!=='string'||! /^[\x21-\x7e]{1,512}$/.test(before.state)||!Array.isArray(before.list)||before.list.length)throw fail('response','Fastmail hat keinen aktuellen Nachrichtenstand bestätigt.');
  const uploaded=await jmap.uploadExactMessage(context,wire,{signal});
  await context.assertCurrent();signal?.throwIfAborted();
  const imported=await jmap.call(context,'Email/import',{ifInState:before.state,emails:{sealed:{blobId:uploaded.blobId,mailboxIds:{[drafts[0].id]:true},keywords:{$draft:true,$seen:true}}}},{signal});
  if(imported.notCreated?.sealed)throw fail('import-rejected','Fastmail hat das signierte Original nicht neu übernommen. Ein vorhandener Entwurf wird nicht automatisch versendet.');
  const email=imported.created?.sealed;
  if(!email||!id(email.id)||email.blobId!==uploaded.blobId||email.size!==wire.length||Object.keys(imported.created).length!==1||imported.notCreated&&Object.keys(imported.notCreated).length)throw fail('import-changed','Fastmail hat das bytegleiche signierte Original nicht eindeutig bestätigt. Prüfe den Serverentwurf; es wurde kein Versandauftrag erteilt.');
  // RFC8621 permits repair only with a different blobId. Additionally download
  // the imported blob and compare actual bytes before creating any submission.
  const observed=await jmap.download(context,email.blobId,{signal,max:wire.length});if(!observed.equals(wire))throw fail('import-changed','Fastmail hat das gespeicherte Original verändert. Es wird nicht versendet.');
  await context.assertCurrent();signal?.throwIfAborted();
  const result=await jmap.call(context,'EmailSubmission/set',{create:{sealed:{identityId:matches[0].id,emailId:email.id,envelope:{mailFrom:{email:context.email},rcptTo:[...new Set(sealed.recipients)].map(email=>({email}))}}},onSuccessUpdateEmail:{'#sealed':{['mailboxIds/'+drafts[0].id]:null,['mailboxIds/'+sent[0].id]:true,'keywords/$draft':null}}},{signal,submission:true,onDispatch:()=>{submissionDispatched=true}});
  if(result.created?.sealed&&result.notCreated?.sealed)throw fail('submission-unconfirmed','Fastmail hat widersprüchliche Versandantworten geliefert. Nicht erneut senden.');
  if(result.notCreated?.sealed){const error=fail('provider-rejected','Fastmail hat den signierten Versandauftrag abgelehnt.');error.mailSendRejected=true;throw error}
  if(!id(result.created?.sealed?.id))throw fail('submission-unconfirmed','Fastmail hat den Versand nicht eindeutig bestätigt. Prüfe das Postfach; es wird nicht automatisch wiederholt.');
  return {ok:true,id:sealed.messageId,sentDate:sealed.sentDate,refused:[],providerAccepted:true,sentCopy:Object.hasOwn(result.implicitEmailResult?.updated||{},email.id)&&!Object.hasOwn(result.implicitEmailResult?.notUpdated||{},email.id)?'saved':'unconfirmed'};
 }catch(error){if(!submissionDispatched)error.mailSendRejected=true;throw error}
}
