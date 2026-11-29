// Exact original local planning factories; this module performs no I/O.
export function createJmapViewModel(){
 const object=value=>value&&typeof value==='object'&&!Array.isArray(value);
 const keys=['flag','flagDone','flagDue','flagMyDay'];
 const fail=()=>{throw new Error('Die Fastmail-Ordneransichten sind nicht eindeutig. Prüfen Sie die Nachverfolgung der betroffenen Ansichten; es wurde nichts geändert.')};
 const localId=value=>typeof value==='string'&&/^[A-Za-z0-9_.:-]{1,2048}$/.test(value);
 const source=value=>typeof value==='string'&&/^[a-f0-9]{32}$/.test(value);
 const identities=new WeakMap();
 const day=value=>typeof value==='string'&&(value===''||/^\d{4}-\d{2}-\d{2}$/.test(value)&&Number.isFinite(Date.parse(value))&&new Date(value).toISOString().slice(0,10)===value);
 const annotation=record=>['flag','flagDone'].every(key=>record[key]===undefined||typeof record[key]==='boolean')&&['flagDue','flagMyDay'].every(key=>record[key]===undefined||day(record[key]));
 function uid(value){try{
  if(typeof value!=='string'||!/^jmap:[A-Za-z0-9_-]{1,700}$/.test(value))return false;
  const raw=value.slice(5),text=atob(raw.replaceAll('-','+').replaceAll('_','/')+'='.repeat((4-raw.length%4)%4)),parsed=JSON.parse(text);
  return Array.isArray(parsed)&&parsed.length===2&&parsed.every(value=>typeof value==='string'&&/^[A-Za-z0-9_-]{1,255}$/.test(value))&&'jmap:'+btoa(JSON.stringify(parsed)).replaceAll('+','-').replaceAll('/','_').replace(/=+$/,'')===value;
 }catch{return false}}
 const identity=record=>{if(!object(record))return null;const previous=identities.get(record);if(previous&&previous.source===record.remoteAccountSource&&previous.uid===record.remoteUid)return previous.value;const value=source(record.remoteAccountSource)&&uid(record.remoteUid)?JSON.stringify([record.remoteAccountSource,record.remoteUid]):null;identities.set(record,{source:record.remoteAccountSource,uid:record.remoteUid,value});return value};
 function validOrigin(record){
  const value=record?.jmapViewOrigin;
  return object(value)&&Object.keys(value).length===5&&Object.keys(value).every(key=>['version','kind','accountSource','uid','anchorId'].includes(key))&&value.version===1&&value.kind==='fastmail-membership'&&source(value.accountSource)&&uid(value.uid)&&localId(value.anchorId)&&localId(record.id)&&record.id!==value.anchorId&&value.accountSource===record.remoteAccountSource&&value.uid===record.remoteUid&&!['Entwürfe','Postausgang'].includes(record.folder)&&!record.localTest&&record.sendAt===undefined&&record.scheduledAccount===undefined&&annotation(record);
 }
 function tuple(record){return JSON.stringify([record.flag===true,record.flagDone===true,record.flagDue||'',record.flagMyDay||''])}
 const eligible=record=>!Number.isSafeInteger(record.recoverableAt)&&!['Entwürfe','Postausgang','Gelöschte Elemente','Junk-E-Mail'].includes(record.folder);
 function group(active,retained,target){
  const all=[...active,...retained];if(new Set(all.map(record=>record.id)).size!==all.length)fail();
  let record=typeof target==='string'?all.find(record=>record.id===target):target;
  if(record&&typeof target!=='string'&&!all.some(item=>item.id===record.id&&JSON.stringify(item)===JSON.stringify(record)))fail();
  if(!record&&typeof target==='string')record=all.find(record=>validOrigin(record)&&record.jmapViewOrigin.anchorId===target);
  if(!record)return null;
  const entity=identity(record),origins=entity?all.filter(item=>identity(item)===entity&&Object.hasOwn(item,'jmapViewOrigin')):[];
  if(all.some(item=>item.jmapViewOrigin?.anchorId===record.id&&(!validOrigin(item)||identity(item)!==entity)))fail();
  if(!origins.length){if(Object.hasOwn(record,'jmapViewOrigin'))fail();return {anchorId:record.id,entity:null,members:[record],record,typed:false}}
  if(origins.some(item=>!validOrigin(item)))fail();
  const anchors=new Set(origins.map(item=>item.jmapViewOrigin.anchorId));if(anchors.size!==1)fail();const anchorId=origins[0].jmapViewOrigin.anchorId;
  if(all.some(item=>validOrigin(item)&&item.jmapViewOrigin.anchorId===anchorId&&identity(item)!==entity))fail();
  const anchorRecord=all.find(item=>item.id===anchorId);if(anchorRecord&&(identity(anchorRecord)!==entity||Object.hasOwn(anchorRecord,'jmapViewOrigin')))fail();
  const members=all.filter(item=>identity(item)===entity);
  if(members.some(item=>!annotation(item)||item.id!==anchorId&&!validOrigin(item))||new Set(members.map(tuple)).size!==1)fail();
  return {anchorId,entity,members,record,typed:true};
 }
 function resolve(active,retained,target,{purpose,allow}={}){
  if(!['followup-display','followup-write','linked-navigation','api-read','provider-write'].includes(purpose)||typeof allow!=='function')fail();
  const found=group(active,retained,target);if(!found)return null;
  if(purpose==='followup-write'&&found.members.some(record=>!allow(record)))fail();
  const permitted=found.members.filter(record=>active.includes(record)&&allow(record));
  const visible=permitted.filter(eligible),candidates=purpose==='followup-display'?visible:purpose==='linked-navigation'&&visible.length?visible:permitted;
  const record=candidates.find(record=>record.id===target)||candidates.find(record=>record.id===found.anchorId)||candidates.slice().sort((a,b)=>a.id.localeCompare(b.id))[0];
  return record?{...found,view:record,version:JSON.stringify(found.members.map(item=>[item.id,JSON.stringify(item)]).sort((a,b)=>a[0].localeCompare(b[0])))}:null;
 }
 function patch(active,retained,target,changes,{allow,version}={}){
  if(!object(changes)||!Object.keys(changes).length||Object.entries(changes).some(([key,value])=>!keys.includes(key)||value!==undefined&&(['flag','flagDone'].includes(key)?typeof value!=='boolean':typeof value!=='string'||value!==''&&(!/^\d{4}-\d{2}-\d{2}$/.test(value)||!Number.isFinite(Date.parse(value))||new Date(value).toISOString().slice(0,10)!==value))))fail();
  const found=resolve(active,retained,target,{purpose:'followup-write',allow});if(!found||version!==undefined&&version!==found.version)fail();
  const ids=new Set(found.members.map(item=>item.id)),update=record=>{if(!ids.has(record.id))return record;const result={...record};for(const [key,value]of Object.entries(changes))if(value===undefined)delete result[key];else result[key]=value;return result};
  const nextActive=active.map(update),nextRetained=retained.map(update),after=[...nextActive,...nextRetained].filter(item=>ids.has(item.id));
  return {active:nextActive,retained:nextRetained,receipt:{anchorId:found.anchorId,entity:found.entity,before:found.members.map(item=>structuredClone(item)),after:after.map(item=>structuredClone(item)),activeIds:found.members.filter(item=>active.includes(item)).map(item=>item.id)}};
 }
 function undo(active,retained,receipt,{allow}={}){
  const found=resolve(active,retained,receipt.anchorId,{purpose:'followup-write',allow});if(!found||found.entity!==receipt.entity||found.members.length!==receipt.after.length)fail();
  const byId=new Map(found.members.map(item=>[item.id,item]));
  if(receipt.after.some(item=>JSON.stringify(byId.get(item.id))!==JSON.stringify(item))||found.members.some(item=>active.includes(item)!==receipt.activeIds.includes(item.id)))fail();
  const before=new Map(receipt.before.map(item=>[item.id,item]));return {active:active.map(item=>before.has(item.id)?structuredClone(before.get(item.id)):item),retained:retained.map(item=>before.has(item.id)?structuredClone(before.get(item.id)):item)};
 }
 function originForCopy(active,retained,record){
  const entity=identity(record);if(!entity||!localId(record.id))fail();const all=[...active,...retained],same=all.filter(item=>identity(item)===entity),found=group(active,retained,record);
  if(!found||!annotation(record)||!found.typed&&same.length!==1||same.some(item=>tuple(item)!==tuple(record)))fail();
  return {version:1,kind:'fastmail-membership',accountSource:record.remoteAccountSource,uid:record.remoteUid,anchorId:found.anchorId};
 }
 function batch(active,retained,targets,changes,{allow}={}){
  if(!Array.isArray(targets)||!targets.length||targets.length>100||new Set(targets).size!==targets.length||typeof changes!=='function')fail();
  let nextActive=active,nextRetained=retained;const seen=new Set(),receipts=[];
  // Resolve every group against the unmodified snapshot before planning any
  // update; a hidden sibling or conflict makes the entire batch fail.
  const groups=targets.map(target=>{const found=resolve(active,retained,target,{purpose:'followup-write',allow});if(!found)fail();return found});
  for(const found of groups){if(seen.has(found.anchorId))continue;seen.add(found.anchorId);const change=changes(found.record);if(!change)continue;const result=patch(nextActive,nextRetained,found.anchorId,change,{allow});nextActive=result.active;nextRetained=result.retained;receipts.push(result.receipt)}
  return {active:nextActive,retained:nextRetained,receipts};
 }
 function undoBatch(active,retained,receipts,{allow}={}){
  if(!Array.isArray(receipts)||!receipts.length)fail();let nextActive=active,nextRetained=retained;
  for(const receipt of receipts){const result=undo(nextActive,nextRetained,receipt,{allow});nextActive=result.active;nextRetained=result.retained}
  return {active:nextActive,retained:nextRetained};
 }
 return Object.freeze({localId,uid,identity,validOrigin,tuple,eligible,group,resolve,patch,undo,originForCopy,batch,undoBatch});
}
export function createJmapReconciliationModel(model){
 const fail=message=>{throw new Error(message||'Die Ordneransichten sind nicht mehr eindeutig. Es wurde nichts geändert.')};
 const encode=records=>JSON.stringify(records),tupleKeys=['flag','flagDone','flagDue','flagMyDay'];
 function capture(active,retained,id,{allow}={}){
  if(typeof allow!=='function'||!Array.isArray(active)||!Array.isArray(retained))fail();
  const all=[...active,...retained],target=all.find(item=>item.id===id),entity=model.identity(target);
  if(!entity||new Set(all.map(item=>item.id)).size!==all.length)fail();
  const members=all.filter(item=>model.identity(item)===entity);
  if(members.length<2||members.length>100)fail('Wählen Sie eine Nachricht mit zwei bis 100 gespeicherten Fastmail-Ordneransichten.');
  const origins=members.filter(item=>Object.hasOwn(item,'jmapViewOrigin')),anchors=new Set(origins.map(item=>item.jmapViewOrigin?.anchorId));
  if(origins.some(item=>!model.validOrigin(item))||anchors.size>1)fail();
  const fixedAnchor=origins[0]?.jmapViewOrigin.anchorId||'';
  if(origins.length&&!members.some(item=>item.id!==fixedAnchor&&!Object.hasOwn(item,'jmapViewOrigin')))fail('Diese Ordneransichten sind bereits gemeinsam zugeordnet.');
  if(all.some(item=>item.jmapViewOrigin?.anchorId&&(members.some(row=>row.id===item.jmapViewOrigin.anchorId)||item.jmapViewOrigin.anchorId===fixedAnchor)&&model.identity(item)!==entity))fail();
  if(fixedAnchor){
   const anchor=all.find(item=>item.id===fixedAnchor);
   if(anchor&&(model.identity(anchor)!==entity||Object.hasOwn(anchor,'jmapViewOrigin')))fail();
   const typedMembers=members.filter(item=>item.id===fixedAnchor||Object.hasOwn(item,'jmapViewOrigin'));
   if(new Set(typedMembers.map(model.tuple)).size!==1)fail();
  }
  for(const item of members){
   if(!allow(item))fail('Nicht alle betroffenen Ordner sind für diesen Vorgang freigegeben.');
   if(!model.localId(item.id)||typeof item.remoteAccount!=='string'||!item.remoteAccount||typeof item.remoteSource!=='string'||!/^[a-f0-9]{32}$/.test(item.remoteSource)||item.remoteFolderKey!==undefined&&typeof item.remoteFolderKey!=='string'||['Entwürfe','Postausgang'].includes(item.folder)||item.localTest||['sendAt','scheduledAccount','scheduledError','scheduledRejected','scheduledClaim'].some(key=>Object.hasOwn(item,key)))fail();
   for(const key of tupleKeys)if(item[key]!==undefined&&(['flag','flagDone'].includes(key)?typeof item[key]!=='boolean':typeof item[key]!=='string'||item[key]!==''&&(!/^\d{4}-\d{2}-\d{2}$/.test(item[key])||!Number.isFinite(Date.parse(item[key]))||new Date(item[key]).toISOString().slice(0,10)!==item[key])))fail();
  }
  const activeIds=members.filter(item=>active.includes(item)).map(item=>item.id);
  if(!activeIds.length)fail('Zur Prüfung muss mindestens eine aktuelle Ordneransicht vorhanden sein.');
  return {entity,fixedAnchor,members:structuredClone(members),activeIds,snapshot:encode([active,retained])};
 }
 function plan(active,retained,captured,{anchorId,tupleId,allow}={}){
  if(encode([active,retained])!==captured.snapshot)fail('Die lokalen Ansichten wurden inzwischen geändert. Prüfen Sie erneut.');
  const fresh=capture(active,retained,captured.members[0].id,{allow});
  if(fresh.entity!==captured.entity||fresh.fixedAnchor!==captured.fixedAnchor)fail();
  if(typeof anchorId!=='string'||!anchorId||typeof tupleId!=='string'||!tupleId)fail('Wählen Sie die Aufgabenidentität und die Nachverfolgung ausdrücklich aus.');
  if(fresh.fixedAnchor?anchorId!==fresh.fixedAnchor:!fresh.members.some(item=>item.id===anchorId))fail();
  const chosen=fresh.members.find(item=>item.id===tupleId);if(!chosen)fail();
  const ids=new Set(fresh.members.map(item=>item.id));
  const update=item=>{
   if(!ids.has(item.id))return item;
   const next={...item};for(const key of tupleKeys){if(Object.hasOwn(chosen,key)&&!(key==='flagMyDay'&&chosen[key]===''))next[key]=chosen[key];else delete next[key]}
   if(item.id===anchorId)delete next.jmapViewOrigin;
   else next.jmapViewOrigin={version:1,kind:'fastmail-membership',accountSource:item.remoteAccountSource,uid:item.remoteUid,anchorId};
   return next;
  };
  const result={active:active.map(update),retained:retained.map(update)};
  const group=model.group(result.active,result.retained,anchorId);if(!group?.typed||group.members.length!==fresh.members.length)fail();
  result.receipt={anchorId,entity:fresh.entity,before:fresh.members,after:structuredClone(group.members),activeIds:fresh.activeIds};return result;
 }
 function undo(active,retained,receipt,{allow}={}){return model.undo(active,retained,receipt,{allow})}
 return Object.freeze({capture,plan,undo});
}
