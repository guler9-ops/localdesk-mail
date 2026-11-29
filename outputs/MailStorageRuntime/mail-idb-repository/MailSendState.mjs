const fail=(code,message)=>Object.assign(new Error(message),{code}),clone=v=>structuredClone(v);
export function createMailSendState({transaction,prepare,writePrepared,bump,retireIn,assertMailFolders}){
 const current=fn=>{if(typeof fn!=='function'||fn()!==true)throw fail('conflict','Original send editor or account changed')};
 async function commitMailSendRecords({updates,expectedHead,expectedActivationId,recovery,assertCurrent}){
  if(!Array.isArray(updates)||!updates.length||updates.length>2||new Set(updates.map(r=>r.message?.id)).size!==updates.length)throw fail('validation','Invalid send batch');current(assertCurrent);const prepared=[];for(const update of updates)prepared.push({...update,prepared:await prepare(update.message)});current(assertCurrent);
  return transaction(['records','blobs','attempts','folderRegistry','recovery','meta'],'readwrite',ctx=>ctx.get('meta','head',head=>{
   if((head?.revision||0)!==expectedHead)throw fail('conflict','Send snapshot changed');ctx.get('folderRegistry','active',registry=>{let remaining=prepared.length;const rows=[];
    for(const update of prepared)ctx.get('records',update.message.id,row=>{
     if((row?.revision||0)!==update.expectedRevision)throw fail('conflict','Send record changed');
     const value=update.prepared.value;if(value.recoverableAt!=null||value.composeSmimeSign||value.composeSmimeEncrypt)throw fail('unsupported','Protected delivery requires its explicit immediate send path');
     if(update.copy){if(row||!value.localTest||!value.id.startsWith('received-'))throw fail('unsupported','Invalid local delivery copy')}
     else if(!['Entwürfe','Postausgang','Gesendete Elemente'].includes(value.folder)||row&&!['Entwürfe','Postausgang'].includes(row.value.folder)||value.folder==='Gesendete Elemente'&&!value.localTest)throw fail('unsupported','Invalid outbox transition');
     if(value.folder==='Postausgang'&&(!Number.isFinite(value.sendAt)||value.sendAt<0||value.scheduledError&&!value.scheduledRejected))throw fail('validation','An outbox record requires a definite schedule');
     if(registry)assertMailFolders(value,registry.config);
     const ready=()=>{rows.push({update,row});if(--remaining)return;current(assertCurrent);let blobs=rows.length;for(const {update}of rows)writePrepared(ctx,update.prepared,()=>{if(--blobs)return;current(assertCurrent);const done=()=>{current(assertCurrent);for(const {update,row}of rows)ctx.putRecord({id:update.message.id,revision:(row?.revision||0)+1,value:update.prepared.value});bump(ctx,head=>ctx.set({head,ids:rows.map(r=>r.update.message.id)}))};if(recovery)retireIn(ctx,recovery,done);else done()})};
     if(row?.attemptId)ctx.get('attempts',row.attemptId,a=>{if(a?.state==='unconfirmed')throw fail('unconfirmed','Resolve original delivery before editing');ready()});else ready();
    });
   });
  }),{requireActivationBinding:true,expectedActivationId});
 }
 async function resolveMailSendAttempt({attemptId,expectedRevision,state,record,reason='',expectedActivationId,assertCurrent}){
  if(!['accepted','rejected'].includes(state))throw fail('validation','Invalid delivery resolution');current(assertCurrent);const prepared=state==='accepted'?await prepare(record):null;current(assertCurrent);
  return transaction(['records','blobs','attempts','folderRegistry','meta'],'readwrite',ctx=>ctx.get('attempts',attemptId,attempt=>{
   if(!attempt)throw fail('missing','Delivery attempt not found');if(attempt.state!=='unconfirmed'){if(attempt.state!==state)throw fail('conflict','Delivery already resolved');ctx.set({...attempt,replayed:true});return}
   ctx.get('records',attempt.messageId,row=>{if(!row||row.revision!==expectedRevision||row.attemptId!==attemptId)throw fail('conflict','Delivery claim changed');
    const value=prepared?prepared.value:{...clone(row.value),folder:'Postausgang',sendAt:null,undoSend:false,scheduledRejected:true,scheduledError:String(reason).slice(0,2000)};
    if(prepared&&(value.id!==attempt.messageId||value.folder!=='Gesendete Elemente'||value.sendAt!=null))throw fail('validation','Invalid accepted delivery record');
    if(prepared)for(const key of ['to','cc','bcc','subject','body','mailHtml','attachments','composeFormat','composeSmimeSign','composeSmimeEncrypt','inReplyTo','references','importance','sensitivity','requestReadReceipt','requestDeliveryReceipt'])if(JSON.stringify(value[key])!==JSON.stringify(row.value[key]))throw fail('conflict','Accepted delivery content differs from the durable claim');
    ctx.get('folderRegistry','active',registry=>{if(registry)assertMailFolders(value,registry.config);const done=()=>{current(assertCurrent);const revision=row.revision+1;ctx.putRecord({...row,revision,value});const receipt={...attempt,state,revision};ctx.tx.objectStore('attempts').put(receipt);bump(ctx,head=>ctx.set({...receipt,head}))};if(prepared)writePrepared(ctx,prepared,done);else done()});
   });
  }),{requireActivationBinding:true,expectedActivationId});
 }
 return {commitMailSendRecords,resolveMailSendAttempt};
}
