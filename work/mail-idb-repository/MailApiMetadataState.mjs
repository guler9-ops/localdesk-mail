// Explicit local category and snooze commands. No network or generic record replacement.
const fail=(code,message)=>Object.assign(Error(message),{code}),clone=v=>JSON.parse(JSON.stringify(v));
export function createMailApiMetadataState({transaction,bump}){
 const gate=fn=>{if(typeof fn!=='function'||fn()!==true)throw fail('conflict','Original API or schedule context changed')};
 function patchMailCategories({operationId,changes,allowedNames,expectedHead,expectedActivationId,assertCurrent}){
  if(typeof operationId!=='string'||!operationId||operationId.length>200||!Array.isArray(allowedNames)||allowedNames.length>1000||new Set(allowedNames).size!==allowedNames.length||allowedNames.some(n=>typeof n!=='string'||!n||n.length>60||/[\x00-\x1f\x7f]/.test(n))||!Array.isArray(changes)||!changes.length||changes.length>100||new Set(changes.map(c=>c?.id)).size!==changes.length)throw fail('validation','Invalid category command');
  const frozen=clone(changes),allowed=new Set(allowedNames);for(const c of frozen)if(!c||typeof c.id!=='string'||!c.id||!Number.isSafeInteger(c.expectedRevision)||c.expectedRevision<1||!Array.isArray(c.categories)||c.categories.length>100||new Set(c.categories).size!==c.categories.length||c.categories.some(n=>!allowed.has(n)))throw fail('validation','Invalid category values');gate(assertCurrent);
  return transaction(['records','attempts','meta','metadataOps'],'readwrite',ctx=>ctx.get('meta','head',head=>{
   if(head?.revision!==expectedHead)throw fail('conflict','Mail changed');ctx.get('metadataOps',operationId,prior=>{if(prior)throw fail('conflict','Category operation already exists');let remaining=frozen.length;const writes=[];
    const finish=()=>{if(--remaining)return;gate(assertCurrent);for(const w of writes)ctx.putRecord(w.after);ctx.tx.objectStore('metadataOps').put({id:operationId,state:'applied',rows:writes.map(w=>({id:w.after.id,revision:w.after.revision,before:w.before}))});bump(ctx,head=>ctx.set({operationId,head}))};
    for(const c of frozen)ctx.get('records',c.id,row=>{if(!row||row.revision!==c.expectedRevision||row.value.recoverableAt!=null)throw fail('conflict','Category target changed');const proceed=()=>{writes.push({after:{...row,revision:row.revision+1,value:{...row.value,categories:c.categories}},before:{categories:Object.hasOwn(row.value,'categories')?{present:true,value:row.value.categories}:{present:false}}});finish()};if(row.attemptId)ctx.get('attempts',row.attemptId,a=>{if(a?.state==='unconfirmed')throw fail('unconfirmed','Delivery unresolved');proceed()});else proceed()});
   });
  }),{requireActivationBinding:true,expectedActivationId});
 }
 function changeMailSnooze({id,expectedRevision,expectedHead,expectedActivationId,until,assertCurrent}){
  const snoozing=until!==null;if(typeof id!=='string'||!id||!Number.isSafeInteger(expectedRevision)||expectedRevision<1||snoozing&&(!Number.isSafeInteger(until)||until<=Date.now()||until>8640000000000000))throw fail('validation','Invalid snooze command');gate(assertCurrent);
  return transaction(['records','attempts','meta'],'readwrite',ctx=>ctx.get('meta','head',head=>{
   if(head?.revision!==expectedHead)throw fail('conflict','Mail changed');ctx.get('records',id,row=>{
    if(!row||row.revision!==expectedRevision||row.value.recoverableAt!=null||row.value.folder!==(snoozing?'Posteingang':'Zurückgestellt'))throw fail('conflict','Snooze target changed');
    if(snoozing&&['remoteAccount','sentAccount','draftAccount','scheduledAccount'].some(k=>row.value[k]))throw fail('unsupported','API snooze requires local mail');
    const proceed=()=>{gate(assertCurrent);if(snoozing&&until<=Date.now())throw fail('validation','Snooze time has passed');const revision=row.revision+1,value={...row.value,folder:snoozing?'Zurückgestellt':'Posteingang',snoozedUntil:until,...(!snoozing?{unread:true}:{})};ctx.putRecord({...row,revision,value});bump(ctx,head=>ctx.set({head,revision}))};if(row.attemptId)ctx.get('attempts',row.attemptId,a=>{if(a?.state==='unconfirmed')throw fail('unconfirmed','Delivery unresolved');proceed()});else proceed();
   });
  }),{requireActivationBinding:true,expectedActivationId});
 }
 return{patchMailCategories,changeMailSnooze};
}
