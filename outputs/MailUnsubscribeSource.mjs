import {createHash} from 'node:crypto';
const hash=value=>createHash('sha256').update(JSON.stringify(value)).digest('hex');
// Paired manual app policy, not an account/API grant. The original byte hash and
// browser reader revision are separately bound by the service and original UI.
export function mailUnsubscribeSourceBinding(mailbox){
 return async(context,ref,signal)=>{
  signal.throwIfAborted();
  if(context.source.kind==='archive')return Object.freeze({sourceDigest:hash(['imported-archive',context.messageId,ref.provenance]),assertCurrent:()=>true});
  await mailbox.restore();signal.throwIfAborted();const expected={...context.source};
  const current=()=>{try{const rows=mailbox.list().filter(row=>row.id===expected.accountId);return rows.length===1&&rows[0].source===expected.accountSource&&rows[0].connectionRevision===expected.connectionRevision}catch{return false}};
  if(!current())throw Object.assign(Error('Die ursprüngliche Postfachverbindung wurde geändert oder entfernt. Laden Sie die Kontenübersicht erneut.'),{status:409,code:'unsubscribe-source'});
  return Object.freeze({sourceDigest:hash(['mailbox',expected.accountId,expected.accountSource,context.messageSource]),assertCurrent:current});
 };
}
