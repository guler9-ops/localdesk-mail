// Local filing of already parsed and matched meeting replies. No provider write.
const fail=(code,message)=>Object.assign(Error(message),{code});
export function createCalendarMailFiling({transaction,bump}){
 const gate=fn=>{if(typeof fn!=='function'||fn()!==true)throw fail('conflict','Original calendar processing changed')};
 function fileCalendarReplies({changes,expectedHead,expectedActivationId,assertCurrent}){
  if(!Array.isArray(changes)||!changes.length||changes.length>500||new Set(changes.map(v=>v?.id)).size!==changes.length)throw fail('validation','Invalid calendar filing batch');
  const frozen=JSON.parse(JSON.stringify(changes));for(const c of frozen){let receipt;try{receipt=JSON.parse(c.receipt)}catch{}if(typeof c.id!=='string'||!c.id||!Number.isSafeInteger(c.expectedRevision)||c.expectedRevision<1||typeof c.receipt!=='string'||c.receipt.length>4000||!Array.isArray(receipt)||receipt.length!==6||typeof receipt[0]!=='string'||!receipt[0]||typeof receipt[1]!=='string'||!receipt[1]||!Number.isSafeInteger(receipt[2])||receipt[2]<0||receipt[2]>2147483647||!['ACCEPTED','TENTATIVE','DECLINED'].includes(receipt[3])||!/^\d{8}T\d{6}Z$/.test(receipt[4])||typeof receipt[5]!=='string')throw fail('validation','Invalid original reply receipt')}
  gate(assertCurrent);return transaction(['records','attempts','meta'],'readwrite',ctx=>ctx.get('meta','head',head=>{
   if(head?.revision!==expectedHead)throw fail('conflict','Mail changed before filing');let remaining=frozen.length;const rows=[];
   const finish=()=>{if(--remaining)return;gate(assertCurrent);for(const row of rows)ctx.putRecord(row);bump(ctx,head=>ctx.set({head,ids:rows.map(row=>row.id)}))};
   for(const c of frozen)ctx.get('records',c.id,row=>{if(!row||row.revision!==c.expectedRevision||row.value.folder!=='Posteingang'||row.value.recoverableAt!=null||!row.value.remoteAccount||!row.value.email||row.value.calendarResponseFiled===c.receipt)throw fail('conflict','Original inbox reply changed');
    // Original parser/organizer/attendee/sequence proof remains in the caller.
    // These storage-side predicates additionally preserve human mail content.
    if((String(row.value.body||'').trim()&&!(row.value.bodyMissing===true&&row.value.body==='(Kein lesbarer Nachrichtentext.)'))||String(row.value.mailHtml||'').trim()||row.value.attachments?.length!==1)throw fail('unsupported','A reply with human content must stay in the inbox');
    const proceed=()=>{rows.push({...row,revision:row.revision+1,value:{...row.value,folder:'Gelöschte Elemente',deletedFrom:row.value.folder,calendarResponseFiled:c.receipt}});finish()};if(row.attemptId)ctx.get('attempts',row.attemptId,a=>{if(a?.state==='unconfirmed')throw fail('unconfirmed','Delivery unresolved');proceed()});else proceed();
   });
  }),{requireActivationBinding:true,expectedActivationId});
 }
 return{fileCalendarReplies};
}
