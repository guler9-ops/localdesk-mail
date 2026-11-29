import {validateInlineMailAssets} from './MailInlineAssets.mjs';
import {createHash,randomBytes} from 'node:crypto';
const digest=value=>createHash('sha256').update(value).digest('hex');
const fail=(code,message,known=false)=>Object.assign(new Error(message),{code,...(known?{mailSendRejected:true}:{})});
const id=value=>typeof value==='string'&&/^[A-Za-z0-9_-]{1,255}$/.test(value);
const mail=value=>typeof value==='string'&&value.length<=254&&/^[^\s@<>\x00-\x1f\x7f]+@[^\s@<>.]+(?:\.[^\s@<>.]+)+$/.test(value);
const line=(value,max)=>typeof value==='string'&&value.length<=max&&!/[\r\n\x00-\x1f\x7f]/.test(value);
const activeByJournal=new Map();
const cloneSource=source=>({provider:'fastmail',identity:source.identity,connection:digest(JSON.stringify(['fastmail-submission-public-binding-v1',source.identity,source.generation]))});
export function fastmailSubmission({jmap,journal,now=Date.now}){
 if(!jmap||!journal)throw TypeError('Durable submission dependencies required');
 const runtimeKey=journal.runtimeKey||journal,active=activeByJournal.get(runtimeKey)||new Set();activeByJournal.set(runtimeKey,active);
 async function send(context,message,{owner,signal}={}){
  if(context.sendAuthorized!==true||context.sendCapable!==true||context.accountReadOnly)throw fail('scope','Diese Fastmail-Verbindung erlaubt den Versand nicht.',true);
  if(typeof owner!=='string'||!/^[a-f0-9]{64}$/.test(owner)||!message||!line(message.subject,998)||typeof message.body!=='string'||message.body.length>50_000||typeof message.html!=='string'||message.html.length>100_000||!['to','cc','bcc'].every(key=>Array.isArray(message[key])&&message[key].length<=50&&message[key].every(mail))||![...message.to,...message.cc,...message.bcc].length||!Array.isArray(message.files)||message.files.length>30)throw fail('input','Prüfen Sie Empfänger, Nachricht und Anlagen.',true);
  const allowed=['to','cc','bcc','subject','body','html','files','senderName','replyTo','importance','sensitivity','requestReadReceipt','requestDeliveryReceipt','inReplyTo','references'];if(Object.keys(message).some(key=>!allowed.includes(key))||message.importance!==undefined&&!['normal','high','low'].includes(message.importance)||message.sensitivity!==undefined&&!['normal','personal','private','confidential'].includes(message.sensitivity)||['requestReadReceipt','requestDeliveryReceipt'].some(key=>message[key]!==undefined&&typeof message[key]!=='boolean'))throw fail('input','Die Versandeinstellungen sind ungültig.',true);
  if(message.inReplyTo!==undefined||message.references!==undefined){if(typeof message.inReplyTo!=='string'||!/^<[\x21-\x3B\x3D\x3F-\x7E]{1,500}>$/.test(message.inReplyTo)||!Array.isArray(message.references)||message.references.length>20||message.references.some(value=>typeof value!=='string'||!/^<[\x21-\x3B\x3D\x3F-\x7E]{1,500}>$/.test(value)))throw fail('input','Die Nachrichtenreferenzen sind ungültig.',true);}
  if(message.requestDeliveryReceipt)throw fail('unsupported','Für Fastmail ist die angeforderte Zustellbestätigung noch nicht eingerichtet. Entfernen Sie diese Option vor dem Versand.',true);
  const inlinePlan=validateInlineMailAssets(message.html,message.files);
  const identities=await jmap.identities(context,{signal}),matches=identities.filter(identity=>identity.email.toLowerCase()===context.email.toLowerCase());if(matches.length!==1)throw fail('identity','Fastmail hat keinen eindeutigen freigegebenen Absender für diese Adresse bestätigt.',true);
  const boxes=await jmap.mailboxes(context,{signal}),drafts=boxes.filter(box=>box.role==='drafts'&&box.myRights.mayAddItems===true),sent=boxes.filter(box=>box.role==='sent'&&box.myRights.mayAddItems===true);if(drafts.length!==1||sent.length!==1)throw fail('folder','Fastmail hat die Ordner für Entwürfe und gesendete Nachrichten nicht eindeutig bestätigt.',true);
  const files=message.files.map(file=>{if(!line(file.name,240)||!file.name||typeof file.type!=='string'||!/^[\w.+-]+\/[\w.+-]+$/.test(file.type)||typeof file.content!=='string'||!/^[A-Za-z0-9+/]*={0,2}$/.test(file.content))throw fail('input','Eine Anlage ist ungültig.',true);const bytes=Buffer.from(file.content,'base64');if(bytes.toString('base64')!==file.content||bytes.length>2_100_000)throw fail('input','Eine Anlage ist ungültig oder zu groß.',true);return {...file,bytes}});if(files.reduce((sum,file)=>sum+file.bytes.length,0)>2_100_000)throw fail('input','Die Anlagen sind zu groß.',true);
  if(message.senderName&&!line(message.senderName,120)||message.replyTo&&!mail(message.replyTo))throw fail('input','Prüfen Sie Absendername und Antwortadresse.',true);
  signal?.throwIfAborted();await context.assertCurrent();
  const key=randomBytes(32).toString('hex'),messageId='<'+randomBytes(32).toString('hex')+'@outlook-local.invalid>';
  let row;try{row=await journal.claim({id:key,owner,source:cloneSource(context.source),fingerprint:digest(JSON.stringify(message)),messageId})}catch(failure){if(!['submission-unconfirmed','journal-conflict'].includes(failure.code))failure.mailSendRejected=true;throw failure}let submissionDispatched=false;active.add(key);
  try{
   const attachments=[],inlineParts=[];
   for(const file of files){signal?.throwIfAborted();await context.assertCurrent();const uploaded=await jmap.upload(context,file.bytes,file.type,{signal});const part={blobId:uploaded.blobId,name:file.name,type:file.type,disposition:'attachment'};if(file.type==='text/calendar'){const text=file.bytes.toString('utf8').toUpperCase(),preamble=text.split('BEGIN:VEVENT',1)[0];if(preamble.startsWith('BEGIN:VCALENDAR')){const method=preamble.match(/(?:^|\r?\n)METHOD:(REQUEST|REPLY|CANCEL)(?:\r?\n|$)/)?.[1];if(method){delete part.type;part['header:Content-Type:asText']='text/calendar; charset=UTF-8; method='+method}}}if(file.disposition==='inline'){part.cid=file.cid;part.disposition='inline';inlineParts.push(part)}else attachments.push(part)}
   signal?.throwIfAborted();await context.assertCurrent();
   const email={mailboxIds:{[drafts[0].id]:true},keywords:{$draft:true,$seen:true},from:[{email:context.email,...(message.senderName?{name:message.senderName}:{})}],to:message.to.map(email=>({email})),cc:message.cc.map(email=>({email})),bcc:message.bcc.map(email=>({email})),subject:message.subject,messageId:[messageId.slice(1,-1)],sentAt:new Date(now()).toISOString(),textBody:[{partId:'text',type:'text/plain'}],bodyValues:{text:{value:message.body}},...(attachments.length?{attachments}:{})};
   if(message.html){email.htmlBody=[{partId:'html',type:'text/html'}];email.bodyValues.html={value:message.html}}
   if(inlinePlan.inlineIds.length){const alternative={type:'multipart/alternative',subParts:[{partId:'text',type:'text/plain'},{type:'multipart/related',subParts:[{partId:'html',type:'text/html'},...inlineParts]}]};email.bodyStructure=attachments.length?{type:'multipart/mixed',subParts:[alternative,...attachments]}:alternative;delete email.textBody;delete email.htmlBody;delete email.attachments;}
   if(message.replyTo)email.replyTo=[{email:message.replyTo}];if(message.requestReadReceipt)email['header:Disposition-Notification-To:asText']=context.email;
   if(message.importance&&message.importance!=='normal')email['header:Importance:asText']=message.importance;
   if(message.sensitivity&&message.sensitivity!=='normal')email['header:Sensitivity:asText']={personal:'Personal',private:'Private',confidential:'Company-Confidential'}[message.sensitivity];
   if(message.inReplyTo){if(!/^<[\x21-\x3B\x3D\x3F-\x7E]{1,500}>$/.test(message.inReplyTo)||!Array.isArray(message.references)||message.references.some(value=>!/^<[\x21-\x3B\x3D\x3F-\x7E]{1,500}>$/.test(value)))throw fail('input','Die Antwortreferenz ist ungültig.',true);email.inReplyTo=[message.inReplyTo.slice(1,-1)];email.references=message.references.map(value=>value.slice(1,-1))}
   const created=await jmap.call(context,'Email/set',{create:{draft:email}},{signal});
   if(created.notCreated?.draft)throw fail('provider-rejected','Fastmail hat den Nachrichtenentwurf abgelehnt.',true);
   const emailId=created.created?.draft?.id;if(!id(emailId))throw fail('draft-unconfirmed','Fastmail hat den Serverentwurf nicht eindeutig bestätigt. Es wurde kein Versandauftrag erteilt. Prüfen Sie den Entwurfsordner.',true);
   row=await journal.update(row.id,owner,row.revision,{state:'draft-created',emailId});
   signal?.throwIfAborted();await context.assertCurrent();row=await journal.update(row.id,owner,row.revision,{state:'submitting'});signal?.throwIfAborted();await context.assertCurrent();
   const result=await jmap.call(context,'EmailSubmission/set',{create:{submission:{identityId:matches[0].id,emailId,envelope:{mailFrom:{email:context.email},rcptTo:[...new Set([...message.to,...message.cc,...message.bcc])].map(email=>({email}))}}},onSuccessUpdateEmail:{'#submission':{['mailboxIds/'+drafts[0].id]:null,['mailboxIds/'+sent[0].id]:true,'keywords/$draft':null}}},{signal,submission:true,onDispatch:()=>{submissionDispatched=true}});
   if(result.notCreated?.submission&&result.created?.submission)throw fail('submission-unconfirmed','Fastmail hat widersprüchliche Versandantworten geliefert. Nicht automatisch wiederholen.');
   if(result.notCreated?.submission)throw fail('provider-rejected','Fastmail hat den Versandauftrag abgelehnt.',true);
   const submissionId=result.created?.submission?.id;if(!id(submissionId))throw fail('submission-unconfirmed','Fastmail hat den Versandstatus nicht eindeutig bestätigt. Prüfen Sie den Status; es wird nicht automatisch erneut gesendet.');
   let statusWarning=false;try{row=await journal.update(row.id,owner,row.revision,{state:'accepted',submissionId})}catch{statusWarning=true}
   return {ok:true,id:messageId,sentDate:new Date(now()).toISOString(),providerAccepted:true,fastmailStatusId:key,sentCopy:Object.hasOwn(result.implicitEmailResult?.updated||{},emailId)&&!Object.hasOwn(result.implicitEmailResult?.notUpdated||{},emailId)?'saved':'unconfirmed',...(statusWarning?{fastmailStatusUnconfirmed:true}:{})};
  }catch(error){
   const known=!submissionDispatched||error.mailSendRejected===true;
   try{await journal.update(row.id,owner,row.revision,{state:known?'rejected':'unknown'})}catch{}
   if(known)error.mailSendRejected=true;
   if(submissionDispatched&&!known){error.code='submission-unconfirmed';error.message='Der Fastmail-Versandstatus ist ungeklärt. Prüfen Sie ihn vor einem erneuten Versand; es wird nicht automatisch wiederholt.'}
   error.fastmailStatusId=key;throw error;
  }finally{active.delete(key)}
 }
 async function status(context,statusId,{owner,signal}={}){
  const row=await journal.get(statusId,owner);if(!row||row.source.identity!==context.source.identity)throw fail('source-stale','Dieser Versandstatus gehört nicht zur aktuellen Fastmail-Identität.');
  if(['accepted','observed','rejected','reviewed'].includes(row.state))return {id:row.id,state:row.state,providerAccepted:row.state==='accepted',...(row.state==='observed'?{observedSubmission:true}:{})};
  if(!row.emailId||context.sendAuthorized!==true||context.sendCapable!==true)return {id:row.id,state:row.state,providerAccepted:false,verificationRequired:true};
  await context.assertCurrent();signal?.throwIfAborted();const query=await jmap.call(context,'EmailSubmission/query',{filter:{emailIds:[row.emailId]},limit:10},{signal,submission:true});if(!Array.isArray(query.ids)||query.ids.length>10||query.ids.some(value=>!id(value)))throw fail('response','Fastmail hat keine gültige Statusliste geliefert.');
  if(!query.ids.length)return {id:row.id,state:row.state,providerAccepted:false,verificationRequired:true};
  const details=await jmap.call(context,'EmailSubmission/get',{ids:query.ids,properties:['id','emailId','identityId','undoStatus','deliveryStatus']},{signal,submission:true});await context.assertCurrent();if(!Array.isArray(details.list)||details.list.some(item=>!query.ids.includes(item.id)||item.emailId!==row.emailId||!['pending','final','canceled'].includes(item.undoStatus)))throw fail('response','Fastmail hat keinen eindeutigen Versandstatus geliefert.');
  const active=details.list.filter(item=>item.undoStatus!=='canceled');if(active.length!==1)return {id:row.id,state:row.state,providerAccepted:false,verificationRequired:true};
  try{await journal.update(row.id,owner,row.revision,{state:'observed',submissionId:active[0].id})}catch{}
  return {id:row.id,state:'observed',providerAccepted:false,observedSubmission:true,deliveryStatus:active[0].deliveryStatus||null};
 }
 async function review(source,statusId,{owner,confirm,assertCurrent,signal}={}){signal?.throwIfAborted();const row=await journal.get(statusId,owner);if(confirm!==true||!row||row.source.identity!==source.identity||!['unknown','drafting','draft-created','submitting'].includes(row.state)||active.has(row.id))throw fail('source-stale','Dieser Versandvorgang ist noch nicht sicher für eine manuelle Klärung verfügbar. Prüfen Sie den aktuellen Status.');signal?.throwIfAborted();assertCurrent?.();await journal.update(row.id,owner,row.revision,{state:'reviewed'});return {id:row.id,state:'reviewed',manuallyReviewed:true,providerAccepted:false};}
 return Object.freeze({send,status,review,list:owner=>journal.list(owner)});
}
