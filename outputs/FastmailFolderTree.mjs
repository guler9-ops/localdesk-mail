import {createHash} from 'node:crypto';
const fail=(code,message)=>Object.assign(new Error(message),{code});
const canonical=value=>Array.isArray(value)?value.map(canonical):value&&typeof value==='object'?Object.fromEntries(Object.keys(value).sort().map(key=>[key,canonical(value[key])])):value;
export const treeDigest=value=>createHash('sha256').update(JSON.stringify(canonical(value))).digest('hex');
export const mailboxId=value=>typeof value==='string'&&/^[A-Za-z0-9_-]{1,255}$/.test(value);
export const mailboxKey=value=>Buffer.from(value,'latin1').toString('base64url');
export function fastmailFolderName(value,maximum,{nfc=true}={}){
 if(typeof value!=='string'||!value||value!==value.trim()||nfc&&value!==value.normalize('NFC')||value.length>1000||/[\p{Cc}\p{Cs}/\\]/u.test(value)||value.toUpperCase()==='INBOX')throw fail('folder-input','Verwenden Sie einen einzelnen Ordnernamen ohne Schrägstrich. Der Name darf nicht leer sein; INBOX bleibt reserviert.');
 if(maximum!==undefined&&Buffer.byteLength(value,'utf8')>maximum)throw fail('folder-name-limit','Dieser Name überschreitet die von Fastmail bestätigte Namensgröße. Kürzen Sie den Namen.');return value;
}
export function folderLimits(context){
 const caps=context.raw?.accounts?.[context.accountId]?.accountCapabilities?.['urn:ietf:params:jmap:mail'];
 if(!caps||!Number.isSafeInteger(caps.maxSizeMailboxName)||caps.maxSizeMailboxName<100||!(caps.maxMailboxDepth===null||Number.isSafeInteger(caps.maxMailboxDepth)&&caps.maxMailboxDepth>=1)||typeof caps.mayCreateTopLevelMailbox!=='boolean')throw fail('folder-capability','Fastmail hat die Grenzen für diese zusätzliche Ordnerfunktion nicht bestätigt. Vorhandene Ordner können weiter gelesen werden.');
 return {maxNameBytes:caps.maxSizeMailboxName,maxDepth:caps.maxMailboxDepth,topLevel:caps.mayCreateTopLevelMailbox};
}
export function folderTree(list,{complete=false}={}){
 if(Array.isArray(list))list=list.map(row=>row&&typeof row==='object'?{...row,parentId:row.parentId??null,role:row.role??null}:row);
 if(!Array.isArray(list)||list.length>1000||list.some(row=>!row||!mailboxId(row.id)||typeof row.name!=='string'||!row.name||row.name.length>1000||!(row.parentId===null||mailboxId(row.parentId))||!(row.role===null||typeof row.role==='string'&&/^[a-z][a-z0-9-]{0,40}$/.test(row.role))||!row.myRights||typeof row.myRights!=='object'||Array.isArray(row.myRights)||Object.values(row.myRights).some(value=>typeof value!=='boolean'))||new Set(list.map(row=>row.id)).size!==list.length)throw fail('folder-response','Fastmail hat keine sichere Ordnerstruktur geliefert.');
 const roles=list.filter(row=>row.role!==null).map(row=>row.role);if(new Set(roles).size!==roles.length)throw fail('folder-response','Fastmail hat mehrdeutige besondere Ordner geliefert.');
 const index=new Map(list.map(row=>[row.id,row]));
 for(const row of list){const seen=new Set([row.id]);let parent=row.parentId;while(parent!==null){if(seen.has(parent))throw fail('folder-response','Die Ordnerstruktur enthält eine Schleife.');seen.add(parent);if(!index.has(parent)){if(complete)throw fail('folder-response','Die vollständige übergeordnete Ordnerstruktur konnte nicht geprüft werden.');break}parent=index.get(parent).parentId}}
 const ancestry=row=>{const result=[],seen=new Set();while(row?.parentId!==null){if(seen.has(row.parentId))throw fail('folder-response','Ordnerschleife');seen.add(row.parentId);const parent=index.get(row.parentId);if(!parent){result.unshift(null);break}result.unshift(parent);row=parent}return result};
 const publicRows=list.filter(row=>row.myRights.mayReadItems===true).map(row=>{
  const parent=index.get(row.parentId),visibleParent=parent?.myRights.mayReadItems===true;
  const path=ancestry(row).map(item=>item?.myRights.mayReadItems===true?item.name:'Freigegebener übergeordneter Ordner');path.push(row.name);
  const pathTruncated=path.reduce((size,name)=>size+name.length+3,0)>6000,displayName=pathTruncated?'… › '+path.slice(-3).join(' › ')+' · '+row.id:path.join(' › ');
  return {key:mailboxKey(row.role==='inbox'?'INBOX':row.id),name:row.name,displayName,pathTruncated,parentKey:visibleParent?mailboxKey(parent.role==='inbox'?'INBOX':parent.id):null,parentHidden:row.parentId!==null&&!visibleParent,inbox:row.role==='inbox',trash:row.role==='trash',archive:row.role==='archive',sent:row.role==='sent',mayRename:row.myRights.mayRename===true,mayDelete:row.myRights.mayDelete===true,mayCreateChild:row.myRights.mayCreateChild===true};
 });
 if(new Set(publicRows.map(row=>row.key)).size!==publicRows.length)throw fail('folder-response','Fastmail hat mehrdeutige Ordnerkennungen geliefert.');
 return {index,ancestry,publicRows};
}
export function folderTreeTarget(current,operation,mailbox,newName,parentMailbox,limits){
 const {list}=current,tree=folderTree(list,{complete:true}),resolve=id=>id==='INBOX'?list.find(row=>row.role==='inbox'):tree.index.get(id);
 if(!['create','rename','reparent','delete'].includes(operation))throw fail('folder-input','Ungültige Ordneraktion.');
 const row=operation==='create'?null:resolve(mailbox);if(operation!=='create'&&(!row||row.role==='inbox'))throw fail('folder-denied','Wählen Sie einen bestätigten Ordner. Der Posteingang bleibt geschützt.');
 const moving=['create','reparent'].includes(operation),parent=moving?(parentMailbox==null?null:resolve(parentMailbox)):resolve(row?.parentId);
 if(moving&&parentMailbox!=null&&!parent)throw fail('folder-stale','Der gewählte übergeordnete Ordner ist nicht mehr vorhanden.');
 const parentId=moving?parent?.id??null:row.parentId;
 if(moving&&(parent?parent.myRights.mayReadItems!==true||parent.myRights.mayCreateChild!==true:limits.topLevel!==true))throw fail('folder-denied','Fastmail erlaubt unter diesem Ziel keinen neuen oder verschobenen Ordner.');
 if(row&&(row.myRights.mayReadItems!==true||row.myRights[operation==='delete'?'mayDelete':'mayRename']!==true))throw fail('folder-denied','Fastmail erlaubt diese Ordneränderung nicht.');
 if(row&&moving&&(row.id===parentId||parent&&tree.ancestry(parent).some(item=>item?.id===row.id)))throw fail('folder-cycle','Ein Ordner kann nicht unter sich selbst oder einen eigenen Unterordner verschoben werden.');
 const name=operation==='create'||operation==='rename'?fastmailFolderName(newName,limits.maxNameBytes):fastmailFolderName(row.name,limits.maxNameBytes);
 if(operation==='delete'){
  if(row.role!==null||row.totalEmails!==0)throw fail('folder-not-empty','Nur ein leerer eigener Ordner ohne besondere Funktion kann gelöscht werden.');
  if(list.some(child=>child.parentId===row.id))throw fail('folder-has-children','Dieser Ordner hat Unterordner. Sie werden nicht mitgelöscht.');
 }
 if(list.some(other=>other.id!==row?.id&&other.parentId===parentId&&other.name.normalize('NFC')===name.normalize('NFC')))throw fail('folder-denied','Unter diesem übergeordneten Ordner gibt es bereits einen gleichnamigen Ordner.');
 const depth=parent?tree.ancestry(parent).length+2:1,children=row?list.filter(other=>tree.ancestry(other).some(ancestor=>ancestor?.id===row.id)):[],subtreeHeight=row?Math.max(0,...children.map(child=>tree.ancestry(child).length-tree.ancestry(row).length)):0;
 if(limits.maxDepth!==null&&depth+subtreeHeight>limits.maxDepth)throw fail('folder-depth','Die Ordnerstruktur wäre tiefer als von Fastmail erlaubt. Wählen Sie einen höheren Zielordner.');
 const label=box=>box?tree.publicRows.find(item=>item.key===mailboxKey(box.role==='inbox'?'INBOX':box.id))?.displayName||'Freigegebener übergeordneter Ordner':'';
 return {parentDisplayName:label(parent),previousParentDisplayName:label(tree.index.get(row?.parentId)),parentMailbox:moving?parentMailbox??null:row.parentId,mailboxId:row?.id??null,mailboxRole:row?.role??null,name,previousName:row?.name||'',parentId,previousParentId:row?.parentId??null,parentName:parent?.name||'',previousParentName:tree.index.get(row?.parentId)?.name||'',dependencyDigest:treeDigest(list.map(item=>[item.id,item.name,item.parentId,item.role,item.myRights,item.totalEmails]).sort((a,b)=>a[0].localeCompare(b[0]))),capabilityDigest:treeDigest(limits)};
}
