import {folderTree,treeDigest} from './FastmailFolderTree.mjs';
import {createHash} from 'node:crypto';
import {mailUid,decodeMailUid} from './FastmailJmap.mjs';
const sha=x=>createHash('sha256').update(JSON.stringify(x)).digest('hex');
const object=x=>x&&typeof x==='object'&&!Array.isArray(x);
const id=x=>typeof x==='string'&&/^[A-Za-z0-9_-]{1,255}$/.test(x);
const state=x=>typeof x==='string'&&/^[\x21-\x7e]{1,256}$/.test(x);
const fail=(code,message,extra={})=>Object.assign(new Error(message),{code,...extra});
const reasons=type=>type==='stateMismatch'?'state-mismatch':['forbidden','accountReadOnly','invalidProperties'].includes(type)?'denied':type==='notFound'?'not-found':'provider-rejected';
export function fastmailTransfers({jmap,journal,hierarchyReady=()=>false,assertHierarchyCurrent=async()=>{}}){
 const publicRow=row=>({id:row.id,revision:row.revision,state:row.state,source:{...row.source},from:{...row.from},to:{...row.to},fromSource:row.fromSource,toSource:row.toSource,operation:row.operation,intent:row.intent,createdAt:row.createdAt,...(row.dispatchedAt===undefined?{}:{dispatchedAt:row.dispatchedAt}),verificationRequired:row.verificationRequired,items:row.items.map(item=>({uid:mailUid(row.source.providerAccountId,item.emailId),state:item.state,reason:item.reason,reportedAccepted:item.reportedAccepted}))});
 const binding=(context,source)=>{if(!source||source.identity!==context.identity||source.providerAccountId!==context.accountId||typeof source.email!=='string'||source.email.toLowerCase()!==context.email.toLowerCase())throw fail('source-stale','Die ursprüngliche Fastmail-Quelle ist nicht mehr aktuell.')};
 function selection(context,uids){const limit=Math.min(25,context.limits?.get||25,context.limits?.set||50);if(!Array.isArray(uids)||!uids.length||uids.length>limit||new Set(uids).size!==uids.length)throw fail('transfer-limit','Wählen Sie bewusst 1 bis '+limit+' verschiedene Nachrichten für diesen Transfer. Die übrige Auswahl wird nicht automatisch übernommen.');return uids.map(uid=>decodeMailUid(uid,context.accountId))}
 async function boxes(context,{signal}={}){await assertHierarchyCurrent();
  if(context.sendAuthorized!==true||context.accountReadOnly!==false)throw fail('scope','Diese Fastmail-Verbindung erlaubt in der App nur das Lesen.');
  const response=await jmap.call(context,'Mailbox/get',{ids:null,properties:['id','name','role','parentId','myRights']},{signal});
  if(!state(response.state)||!Array.isArray(response.list)||response.list.length>1000||!Array.isArray(response.notFound||[])||(response.notFound||[]).length||response.list.some(row=>!object(row)||!id(row.id)||typeof row.name!=='string'||!row.name.length||row.name.length>1000||!(row.parentId===null||id(row.parentId))||!(row.role===null||typeof row.role==='string'&&/^[a-z][a-z0-9-]{0,40}$/.test(row.role))||!object(row.myRights)||Object.values(row.myRights).some(value=>typeof value!=='boolean'))||new Set(response.list.map(row=>row.id)).size!==response.list.length)throw fail('transfer-response','Die tatsächlichen Serverordner konnten nicht vollständig bestätigt werden.');if(hierarchyReady())folderTree(response.list,{complete:true});return response;
 }
 function targets(snapshot,mailbox,destination,intent){
  const resolve=value=>value==='INBOX'?snapshot.list.filter(row=>row.role==='inbox'):snapshot.list.filter(row=>row.id===value),froms=resolve(mailbox||'INBOX'),tos=resolve(destination);
  if(froms.length!==1||tos.length!==1||froms[0].id===tos[0].id)throw fail('transfer-input','Wählen Sie einen anderen eindeutig bestätigten Zielordner aus demselben Konto.');
  const from=froms[0],to=tos[0];
  for(const box of [from,to])if(!hierarchyReady()&&(box.parentId!==null||[...box.name].length>45)||box.role==='drafts'||box.myRights.mayReadItems!==true)throw fail('transfer-unsupported','Hier werden zunächst lesbare Ordner auf oberster Ebene bis 45 Zeichen unterstützt. Entwurfsordner bleiben geschützt.');
  if(intent==='archive'&&to.role!=='archive'||intent==='trash'&&to.role!=='trash')throw fail('transfer-stale','Die bestätigte Archiv- oder Papierkorbrolle hat sich geändert. Wählen Sie das Ziel erneut.');
  const box=row=>({id:row.id,name:row.name,role:row.role,parentId:row.parentId});
  const right=row=>({id:row.id,name:row.name,role:row.role,parentId:row.parentId,read:row.myRights.mayReadItems===true,add:row.myRights.mayAddItems===true,remove:row.myRights.mayRemoveItems===true});
  return {from,to,fromPublic:box(from),toPublic:box(to),digest:sha([right(from),right(to)])};
 }
 async function emails(context,ids,from,to,operation,{signal}={}){
  const response=await jmap.call(context,'Email/get',{ids,properties:['id','mailboxIds','blobId','keywords']},{signal});
  if(!state(response.state)||!Array.isArray(response.list)||!Array.isArray(response.notFound||[])||(response.notFound||[]).length||response.list.length!==ids.length||new Set(response.list.map(row=>row.id)).size!==ids.length)throw fail('transfer-stale','Eine ausgewählte Nachricht fehlt oder ist nicht mehr eindeutig verfügbar.');
  const items=ids.map(emailId=>{const row=response.list.find(value=>value.id===emailId);if(!row||!id(row.blobId)||!object(row.mailboxIds)||!Object.keys(row.mailboxIds).length||Object.keys(row.mailboxIds).length>1000||Object.entries(row.mailboxIds).some(([key,value])=>!id(key)||value!==true)||!object(row.keywords)||Object.keys(row.keywords).length>1000||Object.values(row.keywords).some(value=>value!==true))throw fail('transfer-response','Die Nachrichten-Mitgliedschaften sind nicht vollständig bestätigt.');
   if(row.keywords.$draft===true)throw fail('transfer-unsupported','Serverentwürfe werden in diesem Ablauf nicht verschoben oder kopiert.');if(row.mailboxIds[from.id]!==true)throw fail('transfer-stale','Eine Nachricht gehört nicht mehr zum bestätigten Quellordner.');
   const targetMember=row.mailboxIds[to.id]===true;if(!targetMember&&to.myRights.mayAddItems!==true||operation==='move'&&from.myRights.mayRemoveItems!==true)throw fail('transfer-denied','Fastmail erlaubt das tatsächliche Hinzufügen oder Entfernen in diesem Ordner nicht.');
   return {emailId,blobId:row.blobId,membershipDigest:sha(Object.keys(row.mailboxIds).sort()),targetMember};
  });return {state:response.state,items};
 }
 function operation(input){if(!['copy','move'].includes(input.operation)||!['copy','move','archive','trash'].includes(input.intent)||input.operation==='copy'&&input.intent!=='copy'||input.operation==='move'&&input.intent==='copy')throw fail('transfer-input','Ungültige Transferabsicht.');}
 async function prepare(context,input,{signal}={}){
  operation(input);binding(context,input.source);const ids=selection(context,input.uids),snapshot=await boxes(context,{signal}),target=targets(snapshot,input.mailbox,input.destination,input.intent),selected=await emails(context,ids,target.from,target.to,input.operation,{signal});await context.assertCurrent();signal?.throwIfAborted();
  await assertHierarchyCurrent();const row=await journal.prepare({owner:input.owner,source:{...input.source},from:target.fromPublic,to:target.toPublic,fromSource:input.fromSource,toSource:input.toSource,operation:input.operation,intent:input.intent,mailboxDigest:target.digest,preparedEmailState:selected.state,items:selected.items});await context.assertCurrent();signal?.throwIfAborted();return publicRow(row);
 }
 async function preflight(input){
  operation(input);if(!input.transferIntent||Object.keys(input.transferIntent).some(key=>!['id','revision'].includes(key))||!['id','revision'].every(key=>typeof input.transferIntent[key]==='string'&&/^[a-f0-9]{64}$/.test(input.transferIntent[key])))throw fail('transfer-input','Prüfen und bestätigen Sie zuerst die konkrete Transfervorschau.');
  const row=await journal.inspect(input.transferIntent.id,input.owner,input.transferIntent.revision);
  const expectedSource={...input.source,providerAccountId:input.source.providerAccountId||row.source.providerAccountId};
  if(treeDigest(row.source)!==treeDigest(expectedSource)||row.operation!==input.operation||row.intent!==input.intent||row.fromSource!==input.fromSource||row.toSource!==input.toSource||JSON.stringify(row.items.map(item=>mailUid(row.source.providerAccountId,item.emailId)))!==JSON.stringify(input.uids))throw fail('transfer-stale','Diese Bestätigung gehört zu einer anderen Quelle, Auswahl oder Transferabsicht.');
  return row;
 }
 function reply(row,extra={}){const publicResult=publicRow(row),accepted=row.items.filter(item=>item.state==='accepted').length,rejected=row.items.filter(item=>item.state==='rejected').length,unknown=row.items.filter(item=>['unknown','pending'].includes(item.state)).length,noops=row.items.filter(item=>item.state==='noop').length;return {...publicResult,providerAccepted:accepted>0,accepted,rejected,unknown,noops,partial:accepted>0&&(rejected>0||unknown>0),...extra};}
 async function confirm(context,input,{signal}={}){
  let dispatched=false;try{
   binding(context,input.source);const prepared=await preflight(input),ids=selection(context,input.uids),snapshot=await boxes(context,{signal}),target=targets(snapshot,input.mailbox,input.destination,input.intent),fresh=await emails(context,ids,target.from,target.to,input.operation,{signal});
   if(target.digest!==prepared.mailboxDigest||treeDigest(target.fromPublic)!==treeDigest(prepared.from)||treeDigest(target.toPublic)!==treeDigest(prepared.to)||fresh.items.some(item=>{const old=prepared.items.find(row=>row.emailId===item.emailId);return !old||old.membershipDigest!==item.membershipDigest||old.blobId!==item.blobId||old.targetMember!==item.targetMember}))throw fail('transfer-stale','Quelle, Ziel, Rollen oder Mitgliedschaften haben sich geändert. Öffnen Sie eine neue Vorschau.');
   // A fresh final role/ACL read narrows, but cannot make atomic, the cross-type boundary.
   const finalBoxes=targets(await boxes(context,{signal}),input.mailbox,input.destination,input.intent);if(finalBoxes.digest!==target.digest)throw fail('transfer-stale','Die Ordnerrollen haben sich während der Prüfung geändert.');await context.assertCurrent();signal?.throwIfAborted();
   const noopIds=input.operation==='copy'?fresh.items.filter(item=>item.targetMember).map(item=>item.emailId):[];
   await assertHierarchyCurrent();return await journal.run(prepared.id,input.owner,prepared.revision,{emailState:fresh.state,noopIds},async claim=>{
    if(claim.state==='completed')return reply(claim,{observedOnly:true});
    let outcomes,verificationRequired=false;
    try{
     await context.assertCurrent();signal?.throwIfAborted();const update=Object.create(null);for(const item of fresh.items){if(noopIds.includes(item.emailId))continue;const patch=Object.create(null);if(!item.targetMember)patch['mailboxIds/'+target.to.id]=true;if(input.operation==='move')patch['mailboxIds/'+target.from.id]=null;update[item.emailId]=patch}
     await assertHierarchyCurrent();const result=await jmap.call(context,'Email/set',{ifInState:fresh.state,update},{signal,onDispatch:()=>{dispatched=true}}),conditional=result.oldState===fresh.state&&state(result.newState),known=Object.keys(update);
     const foreign=(!object(result.updated)&&result.updated!=null)||(!object(result.notUpdated)&&result.notUpdated!=null)||Object.keys(result.updated||{}).some(emailId=>!known.includes(emailId))||Object.keys(result.notUpdated||{}).some(emailId=>!known.includes(emailId))||result.created!=null&&(!object(result.created)||Object.keys(result.created).length>0)||result.destroyed!=null&&(!Array.isArray(result.destroyed)||result.destroyed.length>0);
     verificationRequired=!!foreign||!conditional;
     outcomes=known.map(emailId=>{const yes=Object.hasOwn(result.updated||{},emailId)&&(result.updated[emailId]===null||object(result.updated[emailId])),no=Object.hasOwn(result.notUpdated||{},emailId)&&object(result.notUpdated[emailId])&&typeof result.notUpdated[emailId].type==='string';return {emailId,state:conditional&&yes&&!no?'accepted':conditional&&no&&!yes?'rejected':'unknown',reason:conditional&&yes&&!no?'none':conditional&&no&&!yes?reasons(result.notUpdated[emailId].type):'response-unconfirmed',reportedAccepted:yes&&!no}});
    }catch(error){const known=!dispatched||error.methodError==='stateMismatch';outcomes=claim.items.filter(item=>item.state==='pending').map(item=>({emailId:item.emailId,state:known?'rejected':'unknown',reason:error.methodError==='stateMismatch'?'state-mismatch':known?'denied':'response-unconfirmed',reportedAccepted:false}));verificationRequired=!known;}
    if(outcomes.some(item=>item.state==='accepted'))try{const after=targets(await boxes(context,{signal}),input.mailbox,input.destination,input.intent);if(after.digest!==target.digest)verificationRequired=true;await context.assertCurrent();}catch{verificationRequired=true}
    let row;try{row=await journal.settle(claim.id,input.owner,claim.revision,{results:outcomes,verificationRequired})}catch{row={...claim,state:outcomes.some(item=>item.state==='unknown')?'unknown':'completed',verificationRequired,items:claim.items.map(item=>({...item,...outcomes.find(result=>result.emailId===item.emailId)}))};return reply(row,{journalUnconfirmed:true})}
    return reply(row);
   });
  }catch(error){if(!dispatched)error.mailFolderNotStarted=true;throw error}
 }
 async function clarify(id,owner,revision,options){
  const row=(await journal.list(owner)).find(item=>item.id===id);
  if(!row||!Array.isArray(options?.uids)||!options.uids.length||options.uids.length>25||new Set(options.uids).size!==options.uids.length)throw fail('transfer-input','Wählen Sie die ursprünglich unbestätigten Nachrichten.');
  const emailIds=options.uids.map(uid=>{const item=row.items.find(item=>mailUid(row.source.providerAccountId,item.emailId)===uid);if(!item)throw fail('transfer-input','Die Auswahl gehört nicht zu diesem ursprünglichen Auftrag.');return item.emailId});
  return reply(await journal.clarify(id,owner,revision,{confirm:options.confirm===true,emailIds}));
 }
 return Object.freeze({prepare,preflight,confirm,list:async owner=>(await journal.list(owner)).map(row=>reply(row)),cancel:async(id,owner,revision)=>publicRow(await journal.cancel(id,owner,revision)),clarify});
}
