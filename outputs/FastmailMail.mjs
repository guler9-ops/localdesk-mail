import {folderTree} from './FastmailFolderTree.mjs';
import {sendFastmailSealed} from './FastmailSealed.mjs';
import {fastmailSearch} from './FastmailSearch.mjs';
import {decodeMailUid,mailUid} from './FastmailJmap.mjs';
const readActions=new Set(['read','receive','search','search-open','download','folders','verify-imap','check']);
const error=(code,message)=>Object.assign(new Error(message),{code});
export function fastmailMail({oauth,jmap,submission,folders=null,folderOwner,transfers=null}){
 const searchAdapter=fastmailSearch(jmap);
 const validateConfig=config=>{if(!oauth||config.fastmailOwner!==oauth.referenceOwner()||config.fastmailNeedsReconnect)throw error('source-stale','Melden Sie das Fastmail-Konto mit derselben Appkonfiguration erneut an.')};
 return Object.freeze({
  referenceOwner:()=>oauth.referenceOwner(),beginInstall:(...args)=>oauth.beginInstall(...args),settleInstall:(...args)=>oauth.settleInstall(...args),retire:(...args)=>oauth.retire(...args),describe:(...args)=>oauth.describe(...args),start:(...args)=>oauth.start(...args),callback:(...args)=>oauth.callback(...args),status:(...args)=>oauth.status(...args),cancel:(...args)=>oauth.cancel(...args),availability:()=>oauth.availability(),forget:(...args)=>oauth.forget(...args),
  async resolve(source,options){return oauth.resolve(source,options)},
  async perform({action,config,...input},signal){
   validateConfig(config);if(!['read','receive','search','search-open','download','folders','transfer-prepare','move','copy','folder-prepare','folder-create','folder-rename','folder-reparent','folder-delete','verify','verify-imap','verify-smtp','check','seen','flagged','send','send-sealed'].includes(action))throw error('unsupported','Diese Serveraktion ist für Fastmail noch nicht freigegeben. Verwenden Sie vorerst die lokale Ansicht.');const write=!readActions.has(action);
   if(write&&config.fastmailSendAuthorized!==true)throw Object.assign(error('scope','Diese Fastmail-Verbindung erlaubt in dieser App nur das Lesen.'),{mailSendRejected:['send','send-sealed'].includes(action)});
   const checkBinding=()=>{input.assertMailConnection?.();signal?.throwIfAborted()};checkBinding();
   let submissionStarted=false,folderStarted=false,transferStarted=false;
   try{
   const resolved=await oauth.resolve(config.fastmailSource,{send:write,signal});const context={...resolved,assertDispatch:checkBinding,assertCurrent:async()=>{checkBinding();await resolved.assertCurrent();checkBinding();return true}};if(context.email.toLowerCase()!==config.email.toLowerCase())throw error('identity','Die Fastmail-Kontoverknüpfung entspricht nicht der Adresse.');await context.assertCurrent();signal?.throwIfAborted();
   const mailbox=input.mailbox||'INBOX';
   if(['verify','verify-imap','verify-smtp','check'].includes(action)){
    await jmap.folder(context,'INBOX',{signal});if(action!=='verify-imap'&&config.fastmailSendAuthorized){const identities=await jmap.identities(context,{signal});if(identities.filter(item=>item.email.toLowerCase()===config.email.toLowerCase()).length!==1)throw error('identity','Fastmail hat keinen eindeutigen Absender bestätigt.')}
    await context.assertCurrent();return {ok:true};
   }
   if(action==='transfer-prepare'){if(!transfers)throw error('transfer-journal','Der lokale Transferverlauf ist nicht verfügbar. Es wurde keine Änderung begonnen.');return await transfers.prepare(context,{owner:folderOwner||oauth.referenceOwner(),source:{...input.transferAccount,providerAccountId:context.accountId},operation:input.operation,intent:input.intent,mailbox:input.mailbox,destination:input.destination,fromSource:input.fromSource,toSource:input.toSource,uids:input.uids},{signal})}
   if(action==='move'||action==='copy'){if(!transfers)throw error('transfer-journal','Der lokale Transferverlauf ist nicht verfügbar. Es wurde keine Änderung begonnen.');transferStarted=true;return await transfers.confirm(context,{owner:folderOwner||oauth.referenceOwner(),source:{...input.transferAccount,providerAccountId:context.accountId},operation:action,intent:input.intent,mailbox:input.mailbox,destination:input.destination,fromSource:input.fromSource,toSource:input.toSource,uids:input.uids,transferIntent:input.transferIntent},{signal})}
   if(action==='folder-prepare'){if(!folders)throw error('folder-journal','Der lokale Ordnerverlauf ist nicht verfügbar. Es wurde keine Änderung begonnen.');return folders.prepare(context,{owner:folderOwner||oauth.referenceOwner(),source:input.folderAccount,operation:input.operation,mailbox:input.mailbox,name:input.name,parentMailbox:input.parentMailbox},{signal})}
   if(['folder-create','folder-rename','folder-reparent','folder-delete'].includes(action)){if(!folders)throw error('folder-journal','Der lokale Ordnerverlauf ist nicht verfügbar. Es wurde keine Änderung begonnen.');folderStarted=true;return await folders.confirm(context,{owner:folderOwner||oauth.referenceOwner(),source:input.folderAccount,intent:input.folderIntent,operation:action.slice(7),mailbox:input.mailbox,name:input.name,parentMailbox:input.parentMailbox},{signal})}
   if(action==='folders'){const boxes=await jmap.mailboxes(context,{signal});await context.assertCurrent();return {ok:true,folders:folderTree(boxes).publicRows.map(row=>({...row,hierarchyAvailable:folders?.hierarchyReady()===true}))}}
   if(action==='receive'){const value=await jmap.receive(context,{known:input.known,mailbox,before:input.before,signal});await context.assertCurrent();return value}
   if(action==='search'){const {assertMailConnection,searchConnectionRevision,...criteria}=input;if(typeof searchConnectionRevision!=='string'||searchConnectionRevision.length>128||!searchConnectionRevision)throw error('source-stale','Aktualisieren Sie die Kontoverbindung vor der Serversuche.');return await searchAdapter.search(context,{...criteria,binding:[config.fastmailSource,searchConnectionRevision]},{signal})}
   if(action==='search-open'&&input.metadataOnly===true)return await searchAdapter.metadata(context,{uid:input.uid,mailbox,signal});
   if(action==='download'||action==='search-open'){
    const emailId=decodeMailUid(input.uid,context.accountId),box=await jmap.folder(context,mailbox,{signal}),details=await jmap.call(context,'Email/get',{ids:[emailId],properties:['id','blobId','mailboxIds','keywords','size']},{signal});const row=details.list?.find(item=>item.id===emailId&&item.mailboxIds?.[box.id]===true);if(!row)throw error('source-stale','Diese Fastmail-Nachricht ist nicht mehr im gewählten Ordner.');
    const content=await jmap.download(context,row.blobId,{signal});await context.assertCurrent();return action==='download'?{ok:true,eml:content.toString('base64')}:{ok:true,messages:[{uid:input.uid,eml:content.toString('base64'),unread:row.keywords?.$seen!==true,flagged:row.keywords?.$flagged===true}],skipped:0};
   }
   if(action==='seen'||action==='flagged'){
    const box=await jmap.folder(context,mailbox,{signal}),permission=action==='seen'?'maySetSeen':'maySetKeywords';if(box.myRights[permission]!==true)throw error('rights','Fastmail erlaubt diese Statusänderung in diesem Ordner nicht.');
    const field=action==='seen'?'unread':'flagged',updates=input.updates||(Array.isArray(input.uids)&&input.validity==='jmap'?input.uids.map(uid=>({uid:'jmap:'+uid,[field]:input[field]})):null);if(!Array.isArray(updates)||!updates.length||updates.length>100)throw error('input','Ungültige Fastmail-Statusänderung.');const update=Object.create(null);for(const item of updates){const emailId=decodeMailUid(item.uid,context.accountId),value=action==='seen'?item.unread:item.flagged;if(typeof value!=='boolean')throw error('input','Ungültiger Nachrichtenstatus.');update[emailId]={[action==='seen'?'keywords/$seen':'keywords/$flagged']:action==='seen'?!value||null:value||null}}
    const ids=Object.keys(update),details=await jmap.call(context,'Email/get',{ids,properties:['id','mailboxIds']},{signal});if(!Array.isArray(details.list)||ids.some(id=>!details.list.some(item=>item.id===id&&item.mailboxIds?.[box.id]===true)))throw error('source-stale','Eine Nachricht wurde inzwischen verschoben.');await context.assertCurrent();const result=await jmap.call(context,'Email/set',{update},{signal});if(ids.some(id=>!Object.hasOwn(result.updated||{},id)))throw Object.assign(error('status-unconfirmed','Fastmail hat die Statusänderung nicht vollständig bestätigt.'),{mailFolderUnconfirmed:true});return {ok:true,updated:updates.length};
   }
   if(action==='send-sealed'){submissionStarted=true;return await sendFastmailSealed(jmap,context,input.sealed,{signal})}
   if(action==='send'){submissionStarted=true;return await submission.send(context,input.message,{owner:oauth.referenceOwner(),signal})}
   if(action==='archive-sent')return {ok:false,kind:'unsupported'};
   throw error('unsupported','Diese Serveraktion wird für Fastmail noch nicht unterstützt. Es wurde keine Änderung gestartet.');
   }catch(failure){if(['move','copy','transfer-prepare'].includes(action)&&!transferStarted)failure.mailFolderNotStarted=true;if(action.startsWith('folder-')&&!folderStarted)failure.mailFolderNotStarted=true;if(['send','send-sealed'].includes(action)&&!submissionStarted)failure.mailSendRejected=true;if(['reauth','refresh-unconfirmed','identity','source-stale'].includes(failure.code)){config.fastmailNeedsReconnect=true;failure.mailReceiveIssue='disconnected';}throw failure}
  },
  async transferPreflight(input){try{if(!transfers)throw error('transfer-journal','Der lokale Transferverlauf ist nicht verfügbar.');return await transfers.preflight({...input,owner:folderOwner||oauth.referenceOwner()})}catch(error){error.mailFolderNotStarted=true;throw error}},
  async transferPending(){if(!transfers)throw error('transfer-journal','Der lokale Transferverlauf ist nicht verfügbar.');return transfers.list(folderOwner||oauth.referenceOwner())},
  async transferCancel(id,revision){if(!transfers)throw error('transfer-journal','Der lokale Transferverlauf ist nicht verfügbar.');return transfers.cancel(id,folderOwner||oauth.referenceOwner(),revision)},
  async transferClarify(id,revision,options){if(!transfers)throw error('transfer-journal','Der lokale Transferverlauf ist nicht verfügbar.');return transfers.clarify(id,folderOwner||oauth.referenceOwner(),revision,options)},
  folderAvailable:()=>!!folders,
  async folderPreflight(input){try{if(!folders)throw error('folder-journal','Der lokale Ordnerverlauf ist nicht verfügbar. Es wurde keine Änderung begonnen.');return await folders.preflight({...input,owner:folderOwner||oauth.referenceOwner()})}catch(error){error.mailFolderNotStarted=true;throw error}},
  async folderPending(){if(!folders)throw error('folder-journal','Der lokale Ordnerverlauf ist nicht verfügbar.');return folders.list(folderOwner||oauth.referenceOwner())},
  async folderCancel(id,revision){if(!folders)throw error('folder-journal','Der lokale Ordnerverlauf ist nicht verfügbar.');return folders.cancel(id,folderOwner||oauth.referenceOwner(),revision)},
  async folderClarify(id,revision,options){if(!folders)throw error('folder-journal','Der lokale Ordnerverlauf ist nicht verfügbar.');return folders.clarify(id,folderOwner||oauth.referenceOwner(),revision,options)},
  async pending(){return submission.list(oauth.referenceOwner())},
  async reviewSubmission(source,id,{confirm,assertCurrent,signal}={}){signal?.throwIfAborted();assertCurrent?.();return submission.review(source,id,{owner:oauth.referenceOwner(),confirm,assertCurrent,signal})},
  async submissionStatus(source,id,{signal,assertCurrent}={}){assertCurrent?.();const resolved=await oauth.resolve(source,{send:true,signal});assertCurrent?.();const context={...resolved,assertDispatch:()=>{assertCurrent?.();signal?.throwIfAborted()},assertCurrent:async()=>{assertCurrent?.();await resolved.assertCurrent();assertCurrent?.();return true}};const result=await submission.status(context,id,{owner:oauth.referenceOwner(),signal});await context.assertCurrent();return result}
 });
}
