import {typedEdit} from './CalDavSingleEditProof.mjs';
import {createHash} from 'node:crypto';
import {davEdits,davCreates,davRemovals} from './Outlook-DAV-Edit.mjs';
import {createDavWriteContext,davCreateIntentDigest,davWriteContextDigest,validDavWriteAssociation,davWriteTargetDigest,davUnconfirmedCreates,davMatchingCreateIntents,davNewCreateContext,validDavNewCreateAuthorization} from './DavWriteContext.mjs';
const hash=value=>createHash('sha256').update(value).digest('hex');
const digest=x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x);
const sourceFailure=()=>({status:409,result:{kind:'source',error:'Die DAV-Quelle wurde geändert oder ist nicht bestätigt. Öffnen Sie die bestätigte Serveransicht erneut.'}});
const uncertain=(id,source,extra={})=>({status:200,result:{state:'dispatching',dispatched:true,providerAccepted:null,verificationRequired:true,recoveryId:id,sourceIdentityDigest:source,...extra}});
const noReceipt=()=>({status:409,result:{kind:'receipt',error:'Der private DAV-Änderungsverlauf ist nicht verfügbar. Es wurde kein weiterer Sendeversuch begonnen.'}});
// Shared across cooperating factories in this process, including separately opened
// handles to the same private journal. This is not an OS process lock.
const activeCounts=new Map();
const active={has:id=>(activeCounts.get(id)||0)>0,add:id=>activeCounts.set(id,(activeCounts.get(id)||0)+1),delete:id=>{const count=activeCounts.get(id)||0;if(count<=1)activeCounts.delete(id);else activeCounts.set(id,count-1)}};
export function createDavSourceWrites({accounts,run,journal,owner,now=Date.now,createIdentity}){
 if(!accounts||!run||!journal||!digest(owner))throw Error('DAV source write configuration');
 const staged=new Map();
 const prune=()=>{for(const [id,row] of staged)if(row.expiresAt<=now())staged.delete(id);while(staged.size>=32)staged.delete(staged.keys().next().value)};
 const publicRow=row=>{if(typedEdit(row))throw Error('Typed edit requires bound recovery');return row?{recoveryId:row.recoveryId,accountId:row.accountId,sourceIdentityDigest:row.sourceIdentityDigest,kind:row.kind,operation:row.operation,createdAt:row.createdAt,state:row.state,providerAccepted:row.providerAccepted,sourceChanged:row.sourceChanged,verificationRequired:row.state==='dispatching',targetDigest:row.targetDigest,details:row.details||null,contextDigest:davWriteContextDigest(row),active:active.has(row.recoveryId),manuallyReviewed:row.state==='reviewed'}:null;};
 function engineFor(input,operation,kind){
  const expected=input.sourceIdentityDigest,context={binding:null,dispatched:false,response:null};
  const proxy={withAccount(id,operation){return accounts.withAccount(id,async(config,binding)=>{
   context.binding=binding;
   const result=await operation(config);
   return context.dispatched?{...result,result:{...result.result,dispatched:true,sourceIdentityDigest:expected}}:result;
  },{sourceIdentityDigest:expected,preserveDispatchReceipt:true})}};
  const transport=async(request,signal)=>{
   if(!context.binding?.isCurrent())return {ok:false,kind:'source'};
   signal?.throwIfAborted?.();
   if(['update','create','delete'].includes(request.action))context.dispatched=true;
   const response=await run(request,signal);
   if(request.action==='multiget'&&response?.records?.length===1)context.data=response.records[0]?.data;
   if(context.dispatched)context.response=response;
   return response;
  };
  const engine=operation==='create'?davCreates(proxy,transport,now,createIdentity):operation==='delete'?davRemovals(proxy,transport,now):davEdits(proxy,transport,now,kind);
  return {engine,context};
 }
 async function prepare(operation,kind,input,signal,fields=false){
  if(!digest(input?.sourceIdentityDigest))return sourceFailure();
  const targetDigest=hash(JSON.stringify([input.id,input.sourceIdentityDigest,operation==='create'?'create':'resource',operation==='create'?input.uid:input.href]));
  try{return await accounts.withAccount(input.id,async(config,binding)=>{
   if(kind&&config.kind!==kind)return sourceFailure();
   const source={owner,accountId:input.id,sourceIdentityDigest:binding.sourceIdentityDigest,kind:config.kind,operation,targetDigest};
   if(await journal.blocked(source))return {status:409,result:{kind:'uncertain',error:'Für genau diesen DAV-Eintrag ist eine frühere Anbieterantwort ungeklärt. Es wird nicht erneut gesendet.'}};
   if(!binding.isCurrent())return sourceFailure();
   const listing=await accounts.list(),account=listing.result?.accounts?.find(row=>row.id===input.id&&row.stableIdentityDigest===binding.sourceIdentityDigest);
   if(!account||!binding.isCurrent())return sourceFailure();
   const intentDigest=operation==='create'?davCreateIntentDigest(input,config.kind):null;
   if(operation==='create'){
    const history=await journal.history(owner),earlier=history.filter(row=>row.owner===source.owner&&row.sourceIdentityDigest===source.sourceIdentityDigest&&row.kind===source.kind&&row.operation==='create'&&row.providerAccepted!==false);
    const sameUid=earlier.find(row=>davWriteTargetDigest(row,{type:'uid',value:input.uid})===row.targetDigest);
    if(sameUid)return {status:409,result:{kind:'previous-create-uid',error:'Die UID eines unbestätigten früheren Vorgangs wird nicht erneut gesendet. Beginnen Sie bei Bedarf ausdrücklich einen neuen Vorgang.',previous:[publicRow(sameUid)]}};
    const matching=davMatchingCreateIntents(history,source,intentDigest),newIntentContext=davNewCreateContext(source,input.uid,intentDigest,matching);
    const acknowledged=validDavNewCreateAuthorization(source,input.uid,intentDigest,matching,input);
    if(matching.some(row=>active.has(row.recoveryId)))return {status:409,result:{kind:'active-write',error:'Der frühere lokale Sendeversuch läuft noch. Warten Sie auf seine Quittung; es wird kein zweiter Vorgang begonnen.'}};
    if(matching.length&&!acknowledged)return {status:409,result:{kind:'new-intent-required',error:'Eine frühere Erstellung dieser Quelle ist ungeklärt oder ein gleichartiger Vorgang hat bereits eine Annahmequittung. Mit einer neuen UID könnte ein weiterer Eintrag entstehen.',previous:matching.map(publicRow),newIntentContext,legacyUidUnavailable:matching.some(row=>!row.details)}};
    if(!matching.length&&(input.acknowledgeNewIntent!==undefined||input.previousRecoveries!==undefined||input.newIntentContext!==undefined))return {status:409,result:{kind:'review-changed',error:'Die frühere Quittung wurde geändert. Lesen Sie den Verlauf neu, bevor Sie einen neuen Vorgang beginnen.'}};
   }
   if(!binding.isCurrent())return sourceFailure();
   const {engine,context}=engineFor(input,operation,config.kind),result=await engine[fields?'fields':'prepare'](input,signal);
   if(result.status===200&&!fields){source.details=createDavWriteContext(source,{input,config,account,data:context.data});source.intentDigest=intentDigest;}

   if(result.status===200&&!fields){prune();const confirmation=result.result.confirmation,recoveryId=hash(confirmation);staged.set(confirmation,{engine,context,source,recoveryId,creationAuthorization:operation==='create'?{acknowledgeNewIntent:input.acknowledgeNewIntent,previousRecoveries:input.previousRecoveries,newIntentContext:input.newIntentContext}:undefined,expiresAt:now()+120000});return {...result,result:{...result.result,recoveryId,sourceIdentityDigest:binding.sourceIdentityDigest,details:structuredClone(source.details),operation:source.operation,kind:source.kind,targetDigest:source.targetDigest}}}
   return result;
  },{sourceIdentityDigest:input.sourceIdentityDigest})}catch{return noReceipt()}
 }
 async function confirm(operation,input,signal){
  const nonce=input?.confirmation,row=typeof nonce==='string'&&staged.get(nonce);
  if(row)staged.delete(nonce);
  if(!row||row.source.operation!==operation||row.expiresAt<=now())return {status:409,result:{kind:'expired',error:'Diese Bestätigung ist abgelaufen oder wurde bereits verwendet.'}};
  const {recoveryId,source,engine,context}=row;
  active.add(recoveryId);
  try{
  try{await journal.begin({...source,recoveryId,createdAt:now(),state:'dispatching',providerAccepted:null,sourceChanged:false},row.creationAuthorization)}catch(error){return error.code==='dav-new-intent-changed'?{status:409,result:{kind:'new-intent-changed',dispatched:false,providerAccepted:false,recoveryId,error:'Vor dem Senden ist ein anderer ungeklärter Anlagevorgang derselben Quelle hinzugekommen. Es wurde kein zweiter Sendeversuch begonnen. Prüfen Sie einen neuen Kontext.'}}:noReceipt()}
  let result;
  try{result=await engine.confirm({confirmation:nonce},signal)}catch{
   // Transport may already have accepted the request; never retry this nonce.
   const changed=context.binding?!context.binding.isCurrent():false;
   try{await journal.finish(recoveryId,owner,{state:context.dispatched?'dispatching':'rejected',providerAccepted:context.dispatched?null:false,sourceChanged:changed})}catch{}
   return context.dispatched?uncertain(recoveryId,source.sourceIdentityDigest,{sourceChanged:changed}):{...sourceFailure(),result:{...sourceFailure().result,recoveryId}};
  }
  const accepted=context.dispatched&&context.response?.ok===true&&(operation!=='delete'||context.response.removed===true);
  const unknown=context.dispatched&&!accepted&&(!context.response||['connection','uncertain','cancelled'].includes(context.response.kind)||result.result?.kind==='uncertain');
  const sourceChanged=result.result?.sourceChanged===true||!!context.binding&&!context.binding.isCurrent();
  const state=accepted?'confirmed':unknown?'dispatching':'rejected',providerAccepted=accepted?true:unknown?null:false;
  const receipt={state,providerAccepted,sourceChanged};
  let receiptPersisted=true;try{await journal.finish(recoveryId,owner,receipt)}catch{receiptPersisted=false}
  if(unknown)return uncertain(recoveryId,source.sourceIdentityDigest,{sourceChanged,receiptPersisted});
  // A current 404 is an observation, never historical provider acceptance of DELETE.
  const alreadyRemoved=operation==='delete'&&context.response?.alreadyRemoved===true&&context.response?.removed!==true;
  return {...result,status:accepted||alreadyRemoved?200:result.status,result:{...result.result,...receipt,recoveryId,sourceIdentityDigest:source.sourceIdentityDigest,receiptPersisted,...(alreadyRemoved?{removed:false,alreadyRemoved:true,currentStateObserved:true}:{})}};  }finally{active.delete(recoveryId)}
 }
 const endpoint=(operation,kind)=>Object.freeze({prepare:(input,signal)=>prepare(operation,kind,input,signal),confirm:(input,signal)=>confirm(operation,input,signal),...(operation==='edit'&&['carddav','caldav'].includes(kind)?{fields:(input,signal)=>prepare(operation,kind,input,signal,true)}:{})});
 return Object.freeze({contact:endpoint('edit','carddav'),calendar:endpoint('edit','caldav'),create:endpoint('create'),delete:endpoint('delete'),
  async status(input){if(!input||typeof input!=='object'||Array.isArray(input)||Object.keys(input).length!==1||!['recoveryId','confirmation'].includes(Object.keys(input)[0]))return {status:400,result:{error:'Ungültige DAV-Quittung.'}};const id=input?.recoveryId||(typeof input?.confirmation==='string'?hash(input.confirmation):'');if(!digest(id))return {status:400,result:{error:'Ungültige DAV-Quittung.'}};try{const row=publicRow(await journal.get(id,owner));return row?{status:200,result:row}:{status:404,result:{error:'Diese DAV-Quittung ist nicht verfügbar.'}}}catch{return noReceipt()}},
  async history(){try{return {status:200,result:{items:(await journal.history(owner)).map(publicRow)}}}catch{return noReceipt()}},
  async associate(input){
   if(!input||Object.keys(input).sort().join()!=='association,recoveryId'||!digest(input.recoveryId))return {status:400,result:{error:'Die ursprüngliche Ressourcenadresse oder UID fehlt.'}};
   try{const row=await journal.get(input.recoveryId,owner);if(!row||typedEdit(row)||row.details||row.state!=='dispatching'||!validDavWriteAssociation(input.association,row))return {status:409,result:{kind:'association',error:'Diese Adresse oder UID gehört nicht exakt zu der ungeklärten Quittung.'}};
    const listing=await accounts.list(),account=listing.result?.accounts?.find(account=>account.kind===row.kind&&account.stableIdentityDigest===row.sourceIdentityDigest);if(!account)return {status:409,result:{kind:'association-source',error:'Die ursprüngliche Kontoidentität ist nicht aktiv verbunden. Es wird keine unbekannte Quelle angenommen.'}};
    const details=createDavWriteContext(row,{input:row.operation==='create'?{uid:input.association.value}:{href:input.association.value},config:{url:account.url},account,association:true});
    return {status:200,result:{...publicRow(row),proposedDetails:details,association:input.association}};
   }catch{return noReceipt()}
  },
  async review(input){
   const allowed=['recoveryId','contextDigest','acknowledgeUnconfirmed','acknowledgeNoRetry',...(input?.association!==undefined?['association']:[])];
   if(!input||typeof input!=='object'||Array.isArray(input)||Object.keys(input).sort().join()!==allowed.sort().join()||!digest(input.recoveryId)||!digest(input.contextDigest)||input.acknowledgeUnconfirmed!==true||input.acknowledgeNoRetry!==true)return {status:400,result:{error:'Bestätigen Sie die weiterhin unbekannte Anbieterannahme und den Verzicht auf Wiederholung ausdrücklich.'}};
   if(active.has(input.recoveryId))return {status:409,result:{kind:'active-write',error:'Der lokale Sendeversuch läuft noch und kann nicht manuell abgeschlossen werden.'}};
   try{
    const row=await journal.get(input.recoveryId,owner);
    if(!row||typedEdit(row)||row.state!=='dispatching'||row.providerAccepted!==null||davWriteContextDigest(row)!==input.contextDigest)return {status:409,result:{kind:'review-changed',error:'Diese Quittung ist nicht mehr genau der angezeigte ungeklärte Vorgang. Lesen Sie sie erneut.'}};
    let details;
    if(!row.details){
     if(!validDavWriteAssociation(input.association,row))return {status:409,result:{kind:'association',error:'Dieser ältere Vorgang hat keinen gespeicherten Ressourcennamen. Eine exakt passende ursprüngliche Adresse oder UID ist erforderlich.'}};
     const listing=await accounts.list(),account=listing.result?.accounts?.find(account=>account.kind===row.kind&&account.stableIdentityDigest===row.sourceIdentityDigest);
     if(!account)return {status:409,result:{kind:'association-source',error:'Für die Zuordnung dieser älteren Quittung muss eine aktiv verbundene Quelle mit exakt derselben ursprünglichen Kontoidentität vorhanden sein. Es wird nichts an den Anbieter gesendet.'}};
     details=createDavWriteContext(row,{input:row.operation==='create'?{uid:input.association.value}:{href:input.association.value},config:{url:account.url},account,association:true});
    }else if(input.association!==undefined)return {status:400,result:{error:'Die gespeicherte Ressourcenreferenz darf beim Abschluss nicht ersetzt werden.'}};
    if(active.has(input.recoveryId))return {status:409,result:{kind:'active-write',error:'Der lokale Sendeversuch läuft noch.'}};
    return {status:200,result:publicRow(await journal.review(row.recoveryId,owner,input.contextDigest,details))};
   }catch{return {status:409,result:{error:'Der manuelle Abschluss konnte nicht sicher gespeichert werden. Es wurde weder erneut gesendet noch zurückgerollt.'}}}
  },
  async closeCreateUnknown(input){
   const keys=['recoveryId','accountId','sourceIdentityDigest','uid','targetDigest','contextDigest','acknowledgeUnconfirmed','acknowledgeNoRetry'];
   if(!input||typeof input!=='object'||Array.isArray(input)||Object.keys(input).sort().join()!==keys.sort().join()||!digest(input.recoveryId)||!digest(input.sourceIdentityDigest)||!digest(input.targetDigest)||input.contextDigest!==null&&!digest(input.contextDigest)||input.acknowledgeUnconfirmed!==true||input.acknowledgeNoRetry!==true)return {status:400,result:{error:'Bestätigen Sie den unbekannten Ausgang und den Verzicht auf Wiederholung ausdrücklich.'}};
   const source={owner,accountId:input.accountId,sourceIdentityDigest:input.sourceIdentityDigest,kind:'caldav',operation:'create',targetDigest:input.targetDigest};
   if(!validDavWriteAssociation({type:'uid',value:input.uid},source)||active.has(input.recoveryId))return {status:409,result:{error:'Der ursprüngliche Vorgang fehlt oder ist noch aktiv.'}};
   try{const existing=await journal.get(input.recoveryId,owner);
    if(existing){if(existing.accountId!==source.accountId||existing.sourceIdentityDigest!==source.sourceIdentityDigest||existing.kind!=='caldav'||existing.operation!=='create'||existing.targetDigest!==source.targetDigest||existing.details?.reference?.value!==input.uid||existing.state!=='dispatching'||existing.providerAccepted!==null||davWriteContextDigest(existing)!==input.contextDigest)return {status:409,result:{error:'Die gespeicherte Quittung passt nicht exakt zum unbekannten Vorgang.'}};return {status:200,result:publicRow(await journal.review(existing.recoveryId,owner,input.contextDigest))}}
    if(input.contextDigest!==null)return {status:409,result:{error:'Der ursprüngliche Quittungskontext wurde geändert.'}};
    return accounts.withAccount(input.accountId,async(config,binding)=>{if(config.kind!=='caldav'||binding.sourceIdentityDigest!==input.sourceIdentityDigest||!binding.isCurrent())return sourceFailure();const details=createDavWriteContext(source,{input:{uid:input.uid},config,association:true});details.label='Historische Notiz: Versand nicht belegt';const note={...source,recoveryId:input.recoveryId,createdAt:now(),state:'reviewed',providerAccepted:null,sourceChanged:false,details,intentDigest:null};if(!binding.isCurrent()||active.has(input.recoveryId))return sourceFailure();const saved=await journal.noteUnconfirmedCreate(note);return {status:200,result:publicRow(saved)}},{sourceIdentityDigest:input.sourceIdentityDigest});
   }catch{return {status:409,result:{error:'Der unbekannte Ausgang konnte nicht dauerhaft notiert werden. Der Clientbeleg bleibt erhalten; nichts wurde gesendet.'}}}
  },
  async pending(){try{return {status:200,result:{items:(await journal.pending(owner)).map(publicRow)}}}catch{return noReceipt()}},
  async recover(input){if(!input||Object.keys(input).length!==1||!digest(input.recoveryId))return {status:400,result:{error:'Ungültige DAV-Quittung.'}};return this.status(input)}
 });
}
