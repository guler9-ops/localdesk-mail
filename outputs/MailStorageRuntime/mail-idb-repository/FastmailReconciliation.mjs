import {createJmapViewModel,createJmapReconciliationModel} from './JmapReconciliationCore.mjs';
import {canonicalJSON} from './UnifiedSnapshot.mjs';
const fail=(code,message)=>Object.assign(new Error(message),{code}),clone=value=>JSON.parse(JSON.stringify(value)),model=createJmapViewModel(),core=createJmapReconciliationModel(model);
const same=(a,b)=>canonicalJSON(a)===canonicalJSON(b);
export function createFastmailReconciler({transaction,prepare,writePrepared,bump,crypto}){
 const hash=async value=>Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256',new TextEncoder().encode(value))),n=>n.toString(16).padStart(2,'0')).join('');
 const summary=row=>row?.state==='applied'?{version:1,undo:{operationId:row.operationId,anchorId:row.receipt.anchorId,entity:row.receipt.entity,memberIds:row.receipt.after.map(value=>value.id),accountSource:JSON.parse(row.receipt.entity)[0]}}:{version:1,undo:null};
 async function readFastmailReconciliation(){return transaction(['fastmailReconciliations'],'readonly',ctx=>ctx.get('fastmailReconciliations','last',row=>ctx.set(summary(row))))}
 function currentGate(assertCurrent){if(typeof assertCurrent!=='function'||assertCurrent()!==true)throw fail('conflict','The original reconciliation view changed; open it again')}
 async function reconcileFastmailViews({operationId,captured,anchorId,tupleId,expectedHead,expectedRegistryRevision,expectedActivationId,assertCurrent}){
  if(typeof operationId!=='string'||!operationId||operationId.length>200)throw fail('validation','Invalid reconciliation operation');
  const frozen=clone(captured),selection=clone({anchorId,tupleId}),[active,retained]=JSON.parse(frozen.snapshot),plan=core.plan(active,retained,frozen,{...selection,allow:()=>true}),before=[],after=[];
  currentGate(assertCurrent);for(const value of plan.receipt.before)before.push(await prepare(value));for(const value of plan.receipt.after)after.push(await prepare(value));const requestHash=await hash(canonicalJSON({captured:frozen,...selection}));currentGate(assertCurrent);
  return transaction(['records','blobs','meta','folderRegistry','fastmailReconciliations'],'readwrite',ctx=>ctx.get('folderRegistry','active',registry=>{
   if(!registry||registry.revision!==expectedRegistryRevision)throw fail('conflict','Folder registry changed');ctx.get('meta','head',head=>{
    if(head?.revision!==expectedHead)throw fail('conflict','Mail changed before local reconciliation');
    ctx.get('fastmailReconciliations','last',previous=>{if(previous?.operationId===operationId)throw fail('conflict','This reconciliation was already applied; reload its result');
     const request=ctx.tx.objectStore('records').getAll();request.onsuccess=()=>{try{
      const rows=request.result,byId=new Map(rows.map(row=>[row.id,row])),members=rows.filter(row=>model.identity(row.value)===frozen.entity);
      if(members.length!==before.length||members.some(row=>!before.some(p=>p.value.id===row.id)))throw fail('conflict','Fastmail views changed before reconciliation');
      for(const item of before){const row=byId.get(item.value.id);if(!row||!same(row.value,item.value)||plan.receipt.activeIds.includes(row.id)!==(row.value.recoverableAt==null))throw fail('conflict','A captured Fastmail view changed')}
      const replacements=new Map(after.map(item=>[item.value.id,item.value])),next=rows.map(row=>replacements.get(row.id)||row.value),classified=[next.filter(v=>v.recoverableAt==null),next.filter(v=>v.recoverableAt!=null)];
      const group=model.group(...classified,plan.receipt.anchorId);if(!group?.typed||group.members.length!==after.length)throw fail('conflict','Reconciled identity is inconsistent');
      const receipt={anchorId:plan.receipt.anchorId,entity:plan.receipt.entity,before:before.map(p=>p.value),after:after.map(p=>p.value),activeIds:plan.receipt.activeIds},revisions={};let remaining=after.length;
      const finish=()=>{if(--remaining)return;currentGate(assertCurrent);for(const item of after){const row=byId.get(item.value.id),revision=row.revision+1;revisions[row.id]=revision;ctx.putRecord({...row,revision,value:item.value})}bump(ctx,newHead=>{ctx.tx.objectStore('fastmailReconciliations').put({id:'last',state:'applied',operationId,requestHash,receipt,revisions,registryRevision:registry.revision});ctx.set({operationId,head:newHead,changed:after.length,anchorId:receipt.anchorId})})};
      for(const item of after)writePrepared(ctx,item,finish);
     }catch(e){ctx.fail(e)}};
    });
   });
  }),{requireActivationBinding:true,expectedActivationId});
 }
 async function undoFastmailReconciliation({operationId,expectedHead,expectedRegistryRevision,expectedActivationId,assertCurrent}){
  currentGate(assertCurrent);return transaction(['records','folderRegistry','meta','fastmailReconciliations'],'readwrite',ctx=>ctx.get('folderRegistry','active',registry=>{
   if(!registry||registry.revision!==expectedRegistryRevision)throw fail('conflict','Folder registry changed');ctx.get('meta','head',head=>{
    if(head?.revision!==expectedHead)throw fail('conflict','Mail changed before reconciliation Undo');ctx.get('fastmailReconciliations','last',stored=>{
     if(!stored||stored.state!=='applied'||stored.operationId!==operationId||stored.registryRevision!==registry.revision)throw fail('conflict','Local reconciliation Undo is no longer available');const request=ctx.tx.objectStore('records').getAll();request.onsuccess=()=>{try{
      const rows=request.result,byId=new Map(rows.map(row=>[row.id,row]));for(const value of stored.receipt.after){const row=byId.get(value.id);if(!row||row.revision!==stored.revisions[value.id]||!same(row.value,value))throw fail('conflict','A reconciled view changed after confirmation')}
      const restored=core.undo(rows.filter(r=>r.value.recoverableAt==null).map(r=>r.value),rows.filter(r=>r.value.recoverableAt!=null).map(r=>r.value),stored.receipt,{allow:()=>true});const values=new Map([...restored.active,...restored.retained].map(v=>[v.id,v]));
      currentGate(assertCurrent);for(const original of stored.receipt.before){const row=byId.get(original.id);ctx.putRecord({...row,revision:row.revision+1,value:values.get(row.id)})}ctx.tx.objectStore('fastmailReconciliations').put({...stored,state:'undone'});bump(ctx,newHead=>ctx.set({head:newHead,changed:stored.receipt.before.length}));
     }catch(e){ctx.fail(e)}};
    });
   });
  }),{requireActivationBinding:true,expectedActivationId});
 }
 return {readFastmailReconciliation,reconcileFastmailViews,undoFastmailReconciliation};
}
