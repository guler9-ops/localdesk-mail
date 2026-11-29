import{createJmapViewModel}from'./JmapReconciliationCore.mjs';
import{canonicalJSON}from'./UnifiedSnapshot.mjs';
const model=createJmapViewModel(),clone=v=>JSON.parse(JSON.stringify(v)),same=(a,b)=>canonicalJSON(a)===canonicalJSON(b),fail=(code,message)=>Object.assign(Error(message),{code});
export function createFastmailSharedFollowup({transaction,prepare,writePrepared,bump}){
 const gate=fn=>{if(typeof fn!=='function'||fn()!==true)throw fail('conflict','The original follow-up view changed')};
 const summary=row=>({version:1,undo:row?.state==='applied'?{operationId:row.operationId,memberIds:row.receipts.flatMap(r=>r.members.map(v=>v.id)),anchorIds:row.receipts.map(r=>r.anchorId)}:null});
 const callModel=fn=>{try{return fn()}catch(cause){throw Object.assign(fail('conflict','Fastmail views are inconsistent'),{cause})}};
 const tuple=value=>Object.fromEntries(['flag','flagDone','flagDue','flagMyDay'].filter(key=>Object.hasOwn(value,key)).map(key=>[key,value[key]]));
 const restoreTuple=(value,fields)=>{const next={...value};for(const key of ['flag','flagDone','flagDue','flagMyDay'])delete next[key];return{...next,...fields}};
 const readFastmailFollowup=()=>transaction(['fastmailFollowups'],'readonly',ctx=>ctx.get('fastmailFollowups','last',row=>ctx.set(summary(row))));
 function plan(captured,commands){
  if(!Array.isArray(captured)||captured.length!==2||!captured.every(Array.isArray)||!Array.isArray(commands)||!commands.length||commands.length>100)throw fail('validation','Invalid shared follow-up commands');
  let [active,retained]=captured;const receipts=[],seen=new Set();
  for(const command of commands){
   if(!command||typeof command.id!=='string'||typeof command.version!=='string'||!Array.isArray(command.changes)||!command.changes.length||command.changes.length>4)throw fail('validation','Invalid shared follow-up change');
   const group=callModel(()=>model.resolve(...captured,command.id,{purpose:'followup-write',allow:()=>true}));if(!group||group.version!==command.version||seen.has(group.anchorId))throw fail('conflict','The displayed Fastmail cohort changed');seen.add(group.anchorId);
   const changes={};for(const entry of command.changes){if(!Array.isArray(entry)||entry.length<1||entry.length>2||!['flag','flagDone','flagDue','flagMyDay'].includes(entry[0])||Object.hasOwn(changes,entry[0]))throw fail('validation','Invalid follow-up field');changes[entry[0]]=entry.length===1?undefined:entry[1]}
   const next=callModel(()=>model.patch(active,retained,command.id,changes,{allow:()=>true,version:command.version}));active=next.active;retained=next.retained;receipts.push(next.receipt);
  }
  if(receipts.reduce((n,r)=>n+r.after.length,0)>10000)throw fail('validation','Too many views for one local follow-up action');return{active,retained,receipts};
 }
 async function changeFastmailFollowup({operationId,captured,commands,expectedHead,expectedRegistryRevision,expectedActivationId,assertCurrent}){
  if(typeof operationId!=='string'||!operationId||operationId.length>200)throw fail('validation','Invalid follow-up operation');const frozen=clone(captured),steps=clone(commands),planned=plan(frozen,steps),before=planned.receipts.flatMap(r=>r.before),after=planned.receipts.flatMap(r=>r.after),prepared=[],preparedBefore=[];gate(assertCurrent);for(const row of before)preparedBefore.push(await prepare(row));for(const row of after)prepared.push(await prepare(row));gate(assertCurrent);const normalizedBefore=new Map(preparedBefore.map(p=>[p.value.id,p.value])),normalizedAfter=new Map(prepared.map(p=>[p.value.id,p.value])),receipts=planned.receipts.map(r=>({...r,before:r.before.map(v=>normalizedBefore.get(v.id)),after:r.after.map(v=>normalizedAfter.get(v.id))}));
  return transaction(['records','blobs','meta','folderRegistry','fastmailFollowups'],'readwrite',ctx=>ctx.get('folderRegistry','active',registry=>{
   if(!registry||registry.revision!==expectedRegistryRevision)throw fail('conflict','Folder registry changed');ctx.get('meta','head',head=>{
    if(head?.revision!==expectedHead)throw fail('conflict','Mail changed before shared follow-up');ctx.get('fastmailFollowups','last',last=>{
     if(last?.operationId===operationId)throw fail('conflict','Follow-up operation was already applied');const request=ctx.tx.objectStore('records').getAll();request.onsuccess=()=>{try{
      const rows=request.result,byId=new Map(rows.map(r=>[r.id,r])),actual=[rows.filter(r=>r.value.recoverableAt==null).map(r=>r.value),rows.filter(r=>r.value.recoverableAt!=null).map(r=>r.value)],groups=receipts.map(receipt=>{const group=callModel(()=>model.resolve(...actual,receipt.anchorId,{purpose:'followup-write',allow:()=>true}));if(!group||group.anchorId!==receipt.anchorId||group.entity!==receipt.entity||group.members.length!==receipt.before.length||group.members.some(v=>!receipt.before.some(b=>b.id===v.id))||group.members.some(v=>actual[0].includes(v)!==receipt.activeIds.includes(v.id)))throw fail('conflict','The selected Fastmail membership changed');return group});
      for(const item of preparedBefore)if(!same(byId.get(item.value.id)?.value,item.value))throw fail('conflict','The displayed message changed');let remaining=prepared.length;const revisions={};
      const finish=()=>{if(--remaining)return;gate(assertCurrent);for(const item of prepared){const row=byId.get(item.value.id),revision=row.revision+1;revisions[row.id]=revision;ctx.putRecord({...row,revision,value:item.value})}bump(ctx,newHead=>{const durable=receipts.map(r=>({anchorId:r.anchorId,entity:r.entity,activeIds:r.activeIds,members:r.before.map(v=>({id:v.id,before:tuple(v),after:tuple(normalizedAfter.get(v.id)),revision:revisions[v.id]}))})),receipt={id:'last',state:'applied',operationId,receipts:durable,registryRevision:registry.revision};if(new TextEncoder().encode(JSON.stringify(receipt)).length>8000000)throw fail('limit','Shared follow-up receipt exceeds 8 MB');ctx.tx.objectStore('fastmailFollowups').put(receipt);ctx.set({operationId,head:newHead,changed:prepared.length})})};
      for(const item of prepared)writePrepared(ctx,item,finish);
     }catch(error){ctx.fail(error)}};
    });
   });
  }),{requireActivationBinding:true,expectedActivationId});
 }
 async function undoFastmailFollowup({operationId,expectedHead,expectedRegistryRevision,expectedActivationId,assertCurrent}){
  gate(assertCurrent);return transaction(['records','meta','folderRegistry','fastmailFollowups'],'readwrite',ctx=>ctx.get('folderRegistry','active',registry=>{
   if(!registry||registry.revision!==expectedRegistryRevision)throw fail('conflict','Folder registry changed');ctx.get('meta','head',head=>{if(head?.revision!==expectedHead)throw fail('conflict','Mail changed before follow-up Undo');ctx.get('fastmailFollowups','last',last=>{
    if(!last||last.state!=='applied'||last.operationId!==operationId||last.registryRevision!==registry.revision)throw fail('conflict','Shared follow-up Undo changed');const request=ctx.tx.objectStore('records').getAll();request.onsuccess=()=>{try{
     const rows=request.result,byId=new Map(rows.map(r=>[r.id,r])),receipts=last.receipts.map(receipt=>({...receipt,before:receipt.members.map(value=>{const row=byId.get(value.id);if(!row||row.revision!==value.revision||!same(tuple(row.value),value.after))throw fail('conflict','A follow-up member changed');return restoreTuple(row.value,value.before)}),after:receipt.members.map(value=>byId.get(value.id).value)}));
     const restored=callModel(()=>model.undoBatch(rows.filter(r=>r.value.recoverableAt==null).map(r=>r.value),rows.filter(r=>r.value.recoverableAt!=null).map(r=>r.value),receipts,{allow:()=>true})),values=new Map([...restored.active,...restored.retained].map(v=>[v.id,v]));gate(assertCurrent);
     for(const receipt of receipts)for(const value of receipt.before){const row=byId.get(value.id);ctx.putRecord({...row,revision:row.revision+1,value:values.get(row.id)})}ctx.tx.objectStore('fastmailFollowups').put({...last,state:'undone'});bump(ctx,newHead=>ctx.set({operationId,head:newHead,changed:last.receipts.reduce((n,r)=>n+r.members.length,0)}));
    }catch(error){ctx.fail(error)}};
   })});
  }),{requireActivationBinding:true,expectedActivationId});
 }
 return{readFastmailFollowup,changeFastmailFollowup,undoFastmailFollowup};
}
