import {isNativeFolderJournal} from './MailStorageFolderJournal.mjs';
import {fastmailFolderName,folderLimits,folderTreeTarget,treeDigest} from './FastmailFolderTree.mjs';
import {createHash} from 'node:crypto';
const hash=value=>createHash('sha256').update(JSON.stringify(value)).digest('hex');
const fail=(code,message,more={})=>Object.assign(new Error(message),{code,...more});
const object=x=>x&&typeof x==='object'&&!Array.isArray(x);
const id=x=>typeof x==='string'&&/^[A-Za-z0-9_-]{1,255}$/.test(x);
const state=x=>typeof x==='string'&&/^[\x21-\x7e]{1,256}$/.test(x);
const name=value=>{if(typeof value!=='string'||value!==value.trim()||[...value].length<1||[...value].length>45||/[\p{Cc}\p{Cs}/\\]/u.test(value)||value.toUpperCase()==='INBOX')throw fail('folder-input','Verwenden Sie einen einzelnen Ordnernamen mit bis zu 45 Zeichen, ohne Schrägstrich. INBOX ist reserviert.');return value};
const key=value=>Buffer.from(value,'latin1').toString('base64url');
export function fastmailFolders({jmap,journal}){
 if(!jmap||!journal)throw TypeError('Own folder journal and JMAP adapter required');
 const hierarchy=isNativeFolderJournal(journal);
 const upgrade=()=>{throw fail('folder-upgrade-required','Diese zusätzliche Ordnerfunktion ist für das vorhandene Profil noch nicht freigegeben. Vorhandene Ordner bleiben erhalten.');};
 const publicRow=row=>({...Object.fromEntries(['parentId','previousParentId','parentName','previousParentName'].filter(key=>Object.hasOwn(row,key)).map(key=>[key,row[key]])),id:row.id,revision:row.revision,state:row.state,operation:row.operation,name:row.name,previousName:row.previousName,mailboxId:row.mailboxId,source:{...row.source},createdAt:row.createdAt,...(row.dispatchedAt===undefined?{}:{dispatchedAt:row.dispatchedAt}),...(row.completedAt===undefined?{}:{completedAt:row.completedAt}),...(row.resultId?{resultId:row.resultId}:{}),...(row.detail?{detail:row.detail}:{})});
 const binding=(context,source)=>{if(!source||source.identity!==context.identity||typeof source.email!=='string'||source.email.toLowerCase()!==context.email.toLowerCase())throw fail('source-stale','Die ursprüngliche Fastmail-Quelle ist nicht mehr verbunden.');};
 async function snapshot(context,{signal}={}){
  if(context.accountReadOnly!==false||context.sendAuthorized!==true)throw fail('scope','Diese Fastmail-Verbindung erlaubt in der App nur das Lesen.');
  const result=await jmap.call(context,'Mailbox/get',{ids:null,properties:['id','name','parentId','role','myRights','totalEmails']},{signal});
  if(!state(result.state)||!Array.isArray(result.list)||result.list.length>1000||!Array.isArray(result.notFound||[])||(result.notFound||[]).length||result.list.some(row=>!object(row)||!id(row.id)||typeof row.name!=='string'||row.name.length>1000||!(row.parentId===null||id(row.parentId))||!(row.role===null||typeof row.role==='string'&&/^[a-z][a-z0-9-]{0,40}$/.test(row.role))||!object(row.myRights)||Object.values(row.myRights).some(value=>typeof value!=='boolean')||!Number.isSafeInteger(row.totalEmails)||row.totalEmails<0)||new Set(result.list.map(row=>row.id)).size!==result.list.length)throw fail('folder-response','Fastmail hat keine vollständige sichere Ordnerübersicht geliefert.');
  const index=new Map(result.list.map(row=>[row.id,row]));
  for(const row of result.list){const seen=new Set([row.id]);let parent=row.parentId;while(parent!==null){if(!index.has(parent)||seen.has(parent))throw fail('folder-response','Die Fastmail-Ordnerstruktur konnte nicht sicher bestätigt werden.');seen.add(parent);parent=index.get(parent).parentId}}
  return {state:result.state,list:result.list};
 }
 function target(snapshot,operation,mailbox,newName,parentMailbox,context){
  if(hierarchy)return folderTreeTarget(snapshot,operation,mailbox,newName,parentMailbox,folderLimits(context));
  if(operation==='reparent'||parentMailbox!=null||typeof newName==='string'&&newName.length>45)upgrade();
  if(!['create','rename','delete'].includes(operation))throw fail('folder-input','Ungültige Ordneraktion.');
  if(operation==='create'){name(newName);if(mailbox!==undefined&&mailbox!==null&&mailbox!=='')throw fail('folder-input','Hier können zunächst nur neue Ordner auf oberster Ebene erstellt werden.');if(snapshot.list.some(row=>row.parentId===null&&row.name.normalize('NFC').toLowerCase()===newName.normalize('NFC').toLowerCase()))throw fail('folder-denied','Ein gleichnamiger Ordner ist bereits vorhanden.');return {mailboxId:null,mailboxRole:null,name:newName,previousName:''}}
  if(!id(mailbox)||mailbox==='INBOX')throw fail('folder-denied','Wählen Sie einen bestätigten eigenen Ordner. Der Posteingang bleibt geschützt.');
  const row=snapshot.list.find(row=>row.id===mailbox);if(!row||row.parentId!==null||row.role==='inbox')throw fail('folder-denied','Hier können zunächst nur bestätigte Ordner auf oberster Ebene bearbeitet werden. Der Posteingang bleibt geschützt.');
  if(row.myRights[operation==='rename'?'mayRename':'mayDelete']!==true)throw fail('folder-denied','Fastmail erlaubt diese Änderung für diesen Ordner nicht.');
  if(operation==='delete'){
   if(row.role!==null)throw fail('folder-denied','Dieser besondere Serverordner bleibt geschützt.');
   if(row.totalEmails!==0)throw fail('folder-not-empty','Leeren Sie den Serverordner zuerst. Es werden keine Nachrichten mitgelöscht.');
   if(snapshot.list.some(child=>child.parentId===row.id))throw fail('folder-has-children','Dieser Ordner enthält Unterordner. Sie werden nicht mitgelöscht.');
   try{name(row.name)}catch{throw fail('folder-unsupported','Dieser vorhandene Ordnername wird in diesem ersten Teil noch nicht unterstützt. Es wurde nichts gelöscht.');}
  }else{name(newName);if(snapshot.list.some(other=>other.id!==row.id&&other.parentId===null&&other.name.normalize('NFC').toLowerCase()===newName.normalize('NFC').toLowerCase()))throw fail('folder-denied','Ein gleichnamiger Ordner ist bereits vorhanden.');}
  return {mailboxId:row.id,mailboxRole:row.role,name:operation==='delete'?row.name:newName,previousName:row.name};
 }
 const detail=type=>type==='stateMismatch'?'state-mismatch':type==='mailboxHasEmail'?'not-empty':type==='mailboxHasChild'?'has-children':['forbidden','invalidProperties','notFound'].includes(type)?'denied':'provider-rejected';
 const denial=type=>fail('folder-rejected',type==='mailboxHasEmail'?'Der Ordner enthält inzwischen Nachrichten. Es wurde nichts gelöscht.':type==='mailboxHasChild'?'Der Ordner enthält inzwischen Unterordner. Es wurde nichts gelöscht.':type==='stateMismatch'?'Die Serverordner haben sich verändert. Öffnen Sie eine neue Vorschau.':'Fastmail hat diese Ordneränderung abgelehnt.');
 async function prepare(context,{owner,source,operation,mailbox,name:newName,parentMailbox},{signal}={}){
  binding(context,source);if(operation==='create'||operation==='rename'){if(hierarchy)fastmailFolderName(newName);else{if(typeof newName==='string'&&[...newName].length>45)upgrade();name(newName)}}if(!hierarchy&&(operation==='reparent'||parentMailbox!=null))upgrade();
  const current=await snapshot(context,{signal}),selected=target(current,operation,mailbox,newName,parentMailbox,context);await context.assertCurrent();signal?.throwIfAborted();
  // A root-create namespace fence avoids guessing the provider's Unicode/name
  // equivalence rules after an unknown create. A fresh explicit operation is
  // required after clarification, even if another spelling was prepared earlier.
  const resource=hierarchy?hash(['fastmail-folder-tree-v2',source.identity]):hash(['fastmail-folder-resource-v1',source.identity,operation==='create'?['root-creation']:['mailbox',selected.mailboxId]]);
  const {parentDisplayName,previousParentDisplayName,...stored}=selected;const row=await journal.prepare({owner,source:{...source},resource,operation,...stored,mailboxState:current.state});await context.assertCurrent();signal?.throwIfAborted();return {...publicRow(row),...(hierarchy?{parentDisplayName,previousParentDisplayName}:{})};
 }
 async function preflight({owner,source,intent,operation,mailbox,name:newName,parentMailbox}){
  if(!intent||Object.keys(intent).some(key=>!['id','revision'].includes(key))||!['id','revision'].every(key=>typeof intent[key]==='string'&&/^[a-f0-9]{64}$/.test(intent[key])))throw fail('folder-input','Öffnen Sie zuerst die Vorschau und bestätigen Sie diese ausdrücklich.');
  const prepared=await journal.inspect(intent.id,owner,intent.revision);
  if(treeDigest(prepared.source)!==treeDigest(source)||prepared.operation!==operation||operation==='create'&&mailbox||operation!=='create'&&prepared.mailboxId!==mailbox||['create','rename'].includes(operation)&&prepared.name!==newName||hierarchy&&['create','reparent'].includes(operation)&&(parentMailbox==='INBOX'?prepared.parentMailbox!==parentMailbox:prepared.parentMailbox!==(parentMailbox??null)))throw fail('folder-stale','Diese Ordnerbestätigung gehört zu einer anderen Verbindung oder Änderung. Starten Sie einen bewusst neuen Vorgang.');
  return prepared;
 }
 async function confirm(context,{owner,source,intent,operation,mailbox,name:newName,parentMailbox},{signal}={}){
  let dispatched=false,providerAccepted=false;
  try{
  binding(context,source);const prepared=await preflight({owner,source,intent,operation,mailbox,name:newName,parentMailbox});
  const current=await snapshot(context,{signal}),selected=target(current,operation,mailbox,newName,parentMailbox,context);
  if(current.state!==prepared.mailboxState||selected.mailboxRole!==prepared.mailboxRole||selected.previousName!==prepared.previousName||hierarchy&&['parentId','previousParentId','dependencyDigest','capabilityDigest'].some(key=>selected[key]!==prepared[key]))throw fail('folder-stale','Die Ordner oder ihre Freigaben haben sich verändert. Öffnen Sie eine neue Vorschau.');
  await context.assertCurrent();signal?.throwIfAborted();
  return await journal.dispatch(prepared.id,owner,prepared.revision,async claim=>{
   try{
    await context.assertCurrent();signal?.throwIfAborted();
    const creationId='folder'+claim.id,args={ifInState:claim.mailboxState,...(operation==='create'?{create:{[creationId]:{name:claim.name,parentId:hierarchy?claim.parentId:null,role:null}}}:['rename','reparent'].includes(operation)?{update:{[claim.mailboxId]:operation==='reparent'?{parentId:claim.parentId}:{name:claim.name}}}:{destroy:[claim.mailboxId],onDestroyRemoveEmails:false})};
    const result=await jmap.call(context,'Mailbox/set',args,{signal,onDispatch:()=>{dispatched=true}});
    for(const [field,allowed] of [['created',operation==='create'?[creationId]:[]],['notCreated',operation==='create'?[creationId]:[]],['updated',['rename','reparent'].includes(operation)?[claim.mailboxId]:[]],['notUpdated',['rename','reparent'].includes(operation)?[claim.mailboxId]:[]],['notDestroyed',operation==='delete'?[claim.mailboxId]:[]]])if(result[field]!=null&&(!object(result[field])||Object.keys(result[field]).some(key=>!allowed.includes(key))))throw fail('folder-response','Fastmail hat eine fremde oder widersprüchliche Ordnerantwort geliefert.');
    if(result.destroyed!=null&&(!Array.isArray(result.destroyed)||result.destroyed.length>1||result.destroyed.some(id=>operation!=='delete'||id!==claim.mailboxId)))throw fail('folder-response','Fastmail hat keine eindeutige Löschantwort geliefert.');
    const success=operation==='create'?result.created?.[creationId]:['rename','reparent'].includes(operation)&&Object.hasOwn(result.updated||{},claim.mailboxId)?{id:claim.mailboxId}:operation==='delete'&&Array.isArray(result.destroyed)&&result.destroyed.includes(claim.mailboxId)?{id:claim.mailboxId}:null;
    const rejected=operation==='create'?result.notCreated?.[creationId]:['rename','reparent'].includes(operation)?result.notUpdated?.[claim.mailboxId]:result.notDestroyed?.[claim.mailboxId];
    if(success&&rejected||result.oldState!==claim.mailboxState||!state(result.newState))throw fail('folder-response','Fastmail hat die Ordneränderung nicht eindeutig bestätigt.');
    if(!success){if(object(rejected)&&typeof rejected.type==='string')throw Object.assign(denial(rejected.type),{knownRejection:true,detail:detail(rejected.type)});throw fail('folder-response','Fastmail hat die Ordneränderung nicht eindeutig bestätigt.')}
    if(!id(success.id)||operation==='create'&&current.list.some(row=>row.id===success.id))throw fail('folder-response','Fastmail hat keine bestätigte neue Ordnerkennung geliefert.');
    providerAccepted=true;let journalUnconfirmed=false;try{await journal.settle(claim.id,owner,claim.revision,{state:'accepted',resultId:success.id})}catch{journalUnconfirmed=true}
    return {ok:true,providerAccepted:true,folderIntentId:claim.id,...(journalUnconfirmed?{journalUnconfirmed:true}:{}),...(operation==='create'?{created:true}:['rename','reparent'].includes(operation)?{renamed:[{previous:key(claim.mailboxId),key:key(claim.mailboxId),name:claim.name}]}:{})};
   }catch(error){
    if(providerAccepted)throw error;
    const known=!dispatched||error.knownRejection===true||error.methodError==='stateMismatch';
    try{await journal.settle(claim.id,owner,claim.revision,{state:known?'rejected':'unknown',detail:error.detail|| (error.methodError==='stateMismatch'?'state-mismatch':known?'denied':'response-unconfirmed')})}catch{}
    if(error.methodError==='stateMismatch')error=denial('stateMismatch');
    if(!known)throw fail('folder-unconfirmed','Fastmail hat auf die Ordneränderung nicht eindeutig geantwortet. Starten Sie sie nicht erneut. Prüfen Sie zuerst den Ordnerverlauf.',{mailFolderUnconfirmed:true,folderIntentId:claim.id});
    throw Object.assign(error,{mailFolderNotStarted:!dispatched,folderIntentId:claim.id});
   }
  })}catch(error){if(!dispatched&&!error.mailFolderUnconfirmed)error.mailFolderNotStarted=true;throw error}
 }
 return Object.freeze({hierarchyReady:()=>{if(isNativeFolderJournal(journal))try{journal.assertAlive()}catch{return false}return hierarchy},prepare,preflight,confirm,list:async owner=>(await journal.list(owner)).map(publicRow),cancel:async(id,owner,revision)=>publicRow(await journal.cancel(id,owner,revision)),clarify:async(id,owner,revision,options)=>publicRow(await journal.clarify(id,owner,revision,options))});
}
