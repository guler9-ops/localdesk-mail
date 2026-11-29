import {createHash,randomBytes} from 'node:crypto';
import {createMailOneClickVerifier,inspectOneClickOriginal} from './MailOneClickVerifier.mjs';
import {postOneClick} from './MailOneClickHttp.mjs';
const hash=value=>createHash('sha256').update(value).digest('hex'),object=value=>value&&typeof value==='object'&&!Array.isArray(value),exact=(value,keys)=>object(value)&&Object.keys(value).sort().join(',')===[...keys].sort().join(',');
const digest=value=>typeof value==='string'&&/^[a-f0-9]{64}$/.test(value),sourceId=value=>typeof value==='string'&&/^[a-f0-9]{32}$/.test(value),uuid=value=>typeof value==='string'&&/^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/.test(value);
const text=(value,max)=>typeof value==='string'&&Buffer.byteLength(value)<=max&&!/[\x00-\x1f\x7f]/.test(value);
const provenance=new Set(['eml-file','eml-zip-member','mbox-extracted','server-full','server-download']),localProvenance=new Set(['eml-file','eml-zip-member','mbox-extracted']);
const canonical=value=>JSON.stringify(value,(_key,item)=>object(item)?Object.fromEntries(Object.keys(item).sort().map(key=>[key,item[key]])):item);
const fail=(status,message,code='unsubscribe-input')=>Object.assign(Error(message),{status,code});
export function validateOneClickContext(context,ref){
 if(!exact(ref,['version','digest','size','provenance'])||ref.version!==1||!digest(ref.digest)||!Number.isSafeInteger(ref.size)||ref.size<1||ref.size>20_000_000||!provenance.has(ref.provenance))throw fail(400,'Ein vollständiger, gültiger Originalverweis bis20MB ist erforderlich.');
 if(!exact(context,['readerId','messageId','revision','messageSource','folder','source'])||!uuid(context.readerId)||!text(context.messageId,600)||!context.messageId||!digest(context.revision)||!text(context.folder,600)||['Entwürfe','Postausgang','Gesendete Elemente'].includes(context.folder))throw fail(400,'Wählen Sie die empfangene Originalnachricht erneut aus.');
 if(context.source?.kind==='archive'){
  if(!exact(context.source,['kind'])||context.messageSource!==null||!localProvenance.has(ref.provenance))throw fail(409,'Eine entfernte oder geänderte Postfachquelle wird nicht still als lokales Archiv übernommen.');
 }else if(!exact(context.source,['kind','accountId','accountSource','connectionRevision'])||context.source.kind!=='account'||!text(context.source.accountId,600)||!context.source.accountId||!sourceId(context.source.accountSource)||!uuid(context.source.connectionRevision)||!sourceId(context.messageSource))throw fail(400,'Die tatsächliche Postfachquelle oder Verbindungsrevision fehlt.');
 return true;
}
function publicReceipt(row,extra={}){return {id:row.id,state:row.state,host:row.host,created:row.created,httpStatus:row.httpStatus,receiverAccepted:row.state==='response'?row.httpStatus>=200&&row.httpStatus<300:row.state==='not-dispatched'?false:null,responseObserved:row.state==='response',...extra}}
export function createMailUnsubscribeOneClick({journal,bindSource,verifier=createMailOneClickVerifier(),post=postOneClick,clock=Date.now,administrativeStatus=false}={}){
 if(!journal||typeof bindSource!=='function'||typeof administrativeStatus!=='boolean')throw Error('Die private Abmeldeverbindung ist nicht vollständig eingerichtet.');
 const tickets=new Map(),active=new Map(),operations=new Set(),shutdown=new AbortController();let retired=false,bytesHeld=0,workingBytes=0;
 const ownerKey=owner=>{if(typeof owner!=='string'||owner.length<32||owner.length>256)throw fail(403,'Die private Browserzuständigkeit fehlt.');return hash(owner)};
 const drop=(token,retain=false)=>{const record=tickets.get(token);if(record){tickets.delete(token);if(!retain)bytesHeld-=record.bytes.length;clearTimeout(record.timer)}return record};
 const live=()=>{if(retired)throw fail(503,'Die lokale Abmeldeverbindung ist angehalten.');journal.assertAdmission()};
 const track=task=>{if(operations.size>=4)return Promise.reject(fail(429,'Zu viele gleichzeitige Abmeldeprüfungen.'));const result=Promise.resolve().then(task);operations.add(result);result.finally(()=>operations.delete(result)).catch(()=>{});return result};
 const signalFor=signal=>signal?AbortSignal.any([signal,shutdown.signal]):shutdown.signal;
 async function original(input,owner,signal){
  live();ownerKey(owner);if(!exact(input,['context','originalRef','bytes']))throw fail(400,'Für diese Prüfung sind nur Originalbytes und die gebundene Leserquelle erlaubt.');validateOneClickContext(input.context,input.originalRef);
  if(!(input.bytes instanceof Uint8Array)||input.bytes.byteLength!==input.originalRef.size)throw fail(409,'Das vollständige Original stimmt nicht mit dem gespeicherten Verweis überein.');
  const length=input.bytes.byteLength;if(bytesHeld+workingBytes+length>40_000_000)throw fail(429,'Die Originalprüfungen überschreiten die sichere Speichergrenze.');workingBytes+=length;let held=true;const release=()=>{if(held){held=false;workingBytes-=length}};
  try{
   const bytes=Buffer.from(input.bytes);if(hash(bytes)!==input.originalRef.digest)throw fail(409,'Die Prüfsumme des vollständigen Originals stimmt nicht.');
   const context=structuredClone(input.context),ref=Object.freeze(structuredClone(input.originalRef));Object.freeze(context.source);Object.freeze(context);const snapshot=hash(canonical([context,ref])),binding=await bindSource(context,ref,signal);
   const current=()=>{live();signal.throwIfAborted();if(!binding||!digest(binding.sourceDigest)||binding.assertCurrent?.()!==true)throw fail(409,'Die ursprüngliche Nachricht oder Postfachquelle wurde geändert.');return true};current();
   return {context,ref,snapshot,binding,current,bytes,release};
  }catch(error){release();throw error}
 }
 async function prepare(input,owner,signal){
  signal=signalFor(signal);const bound=await original(input,owner,signal);try{const bytes=bound.bytes,inspected=inspectOneClickOriginal(bytes),uriHash=hash(inspected.uri),existing=await journal.find(uriHash);bound.current();
  if(existing){const error=fail(409,'Zu diesem Abmeldeziel gibt es bereits eine übergebene Anfrage. Prüfen Sie die Quittung; nicht automatisch wiederholen.','unsubscribe-already-dispatched');if(existing.ownerDigest===ownerKey(owner)||administrativeStatus)error.receipt=publicReceipt(existing);throw error}
  if(tickets.size+active.size>=4)throw fail(429,'Zu viele offene Originalprüfungen. Schließen Sie eine andere Abmeldevorschau.');
  const proof=await verifier.verify(bytes,{assertCurrent:bound.current,signal});bound.current();
  const issued=clock(),expiresAt=Math.min(issued+120000,proof.expiresAt??Infinity);if(!Number.isSafeInteger(issued)||expiresAt<=issued)throw fail(409,'Der Signaturnachweis ist abgelaufen.');
  if(tickets.size+active.size>=4)throw fail(429,'Zu viele offene Originalprüfungen.');
  const token=randomBytes(32).toString('base64url'),record={...bound,bytes,proof,owner:ownerKey(owner),uriHash,issued,expiresAt};record.timer=setTimeout(()=>drop(token),expiresAt-issued);record.timer.unref?.();tickets.set(token,record);bound.release();bytesHeld+=bytes.length;
  return {ticket:token,expiresAt,preview:{uri:proof.uri,host:proof.host,signerDomain:proof.signerDomain,algorithm:proof.algorithm,canonicalization:proof.canonicalization,originalDigest:proof.originalDigest}};
  }finally{bound.release()}
 }
 async function confirm(input,owner,signal){
  live();const ownerDigest=ownerKey(owner);if(!exact(input,['ticket','context','consent'])||typeof input.ticket!=='string'||input.consent!=='List-Unsubscribe=One-Click')throw fail(400,'Bestätigen Sie die angezeigte ursprüngliche Ein-Klick-Anfrage ausdrücklich.');
  const record=tickets.get(input.ticket);if(!record||record.owner!==ownerDigest)throw fail(409,'Diese Abmeldevorbereitung ist nicht mehr für diesen Browser verfügbar.');
  if(canonical(input.context)!==canonical(record.context))throw fail(409,'Die ursprüngliche Leserquelle wurde geändert.');
  drop(input.ticket,true);const controller=new AbortController(),combined=signalFor(signal?AbortSignal.any([signal,controller.signal]):controller.signal);active.set(input.ticket,{owner:ownerDigest,controller});
  const check=()=>{combined.throwIfAborted();record.current();const now=clock();if(now<record.issued||now>=record.expiresAt)throw fail(409,'Die ursprüngliche Abmeldevorbereitung ist abgelaufen.');return true};
  let row,observed,postEntered=false;
  try{return await journal.claim(async()=>{
   check();const proof=await verifier.verify(record.bytes,{assertCurrent:check,signal:combined});check();
   if(proof.originalDigest!==record.proof.originalDigest||proof.uri!==record.proof.uri||proof.signatureDigest!==record.proof.signatureDigest)throw fail(409,'Der ursprüngliche Signaturnachweis ist nicht mehr gleich.');
   try{row=await journal.reserve({uriHash:record.uriHash,originalDigest:proof.originalDigest,sourceDigest:record.binding.sourceDigest,ownerDigest,host:proof.host,created:clock()})}catch(error){if(error.code==='unsubscribe-already-dispatched'){error.status=409;error.receipt=error.receipt&&(error.receipt.ownerDigest===ownerDigest||administrativeStatus)?publicReceipt(error.receipt):undefined}throw error}
   try{
    check();postEntered=true;observed=await post(proof.uri,{assertCurrent:check,signal:combined});
    if(!observed?.responseObserved||!Number.isInteger(observed.httpStatus)||observed.httpStatus<200||observed.httpStatus>599)throw Error('Unconfirmed HTTP result');
    const known={...publicReceipt({...row,state:'response',httpStatus:observed.httpStatus}),redirectRefused:observed.redirectRefused===true};
    try{await journal.finish(row.id,{httpStatus:observed.httpStatus},clock());return known}catch{return {...known,journalUnconfirmed:true}}
   }catch(error){
    const notDispatched=!postEntered||error.dispatched===false;let journalUnconfirmed=false;try{await journal.finish(row.id,{httpStatus:null,notDispatched},clock())}catch{journalUnconfirmed=true}
    return {...publicReceipt({...row,state:notDispatched?'not-dispatched':'unknown',httpStatus:null}),...(journalUnconfirmed?{journalUnconfirmed:true}:{})};
   }
  })}finally{active.delete(input.ticket);bytesHeld-=record.bytes.length}
 }
 return Object.freeze({
  prepare:(...args)=>track(()=>prepare(...args)),confirm:(...args)=>track(()=>confirm(...args)),
  status:(input,owner,signal)=>track(async()=>{signal=signalFor(signal);const bound=await original(input,owner,signal);try{const inspected=inspectOneClickOriginal(bound.bytes),row=await journal.find(hash(inspected.uri));bound.current();if(!row)return {receipt:null};if(row.ownerDigest!==ownerKey(owner)&&!administrativeStatus)throw fail(403,'Diese Quittung gehört zu einer anderen Browserzuständigkeit.');return {receipt:publicReceipt(row,{fromOtherOriginal:row.originalDigest!==inspected.digest,fromOtherSource:row.sourceDigest!==bound.binding.sourceDigest})}}finally{bound.release()}}),
  cancel(token,owner){const key=ownerKey(owner),record=tickets.get(token),running=active.get(token);if(record&&record.owner!==key||running&&running.owner!==key)throw fail(403,'Diese Vorbereitung gehört zu einem anderen Browser.');drop(token);running?.controller.abort();return {cancelled:true}},
  retire(){if(retired)return;retired=true;shutdown.abort();for(const token of tickets.keys())drop(token);for(const record of active.values())record.controller.abort();journal.retire()},
  async drain(){if(!retired)throw Error('Die Abmeldeverbindung zuerst anhalten.');while(operations.size)await Promise.allSettled([...operations]);await journal.drain()},
 });
}
