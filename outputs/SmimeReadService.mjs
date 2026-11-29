// Isolated paired manual signature service. Not yet registered in the app.
import {access,stat} from 'node:fs/promises';
import {constants} from 'node:fs';
import {createHash} from 'node:crypto';
import {createSmimeVerifier} from './SmimeVerify.mjs';
import {createSmimeConfiguredVerifier} from './SmimeConfiguredVerifier.mjs';
const fail=(code,status=400)=>Object.assign(new Error('Die manuelle Originalprüfung konnte nicht abgeschlossen werden.'),{code,status});
const hex=value=>typeof value==='string'&&/^[a-f0-9]{64}$/.test(value);
const text=(value,max)=>typeof value==='string'&&value.length>0&&value.length<=max&&value.trim()===value&&!/[\x00-\x1f\x7f]/.test(value);
const exact=(value,keys)=>value&&typeof value==='object'&&!Array.isArray(value)&&Object.keys(value).length===keys.length&&keys.every(key=>Object.hasOwn(value,key));
const provenances=new Set(['eml-file','eml-zip-member','mbox-extracted','server-full','server-download']);
async function systemEngineAvailable(){try{const path='/usr/bin/openssl';await access(path,constants.X_OK);return (await stat(path)).isFile()}catch{return false}}
function archiveSource(value,digest,size){
 if(!exact(value,['kind','messageId','originalDigest','revision','claimedSender'])||value.kind!=='archive'||!text(value.messageId,2048)||value.originalDigest!==digest||!text(value.revision,2048)||!text(value.claimedSender,254)||value.claimedSender!==value.claimedSender.toLowerCase()||!/^[-A-Za-z0-9.!#$%&'*+/=?^_`{|}~]+@[A-Za-z0-9.-]+\.[A-Za-z0-9-]+$/.test(value.claimedSender))throw fail('source',409);
 let ref;try{ref=JSON.parse(value.revision)}catch{throw fail('source',409)}
 if(!Array.isArray(ref)||ref.length!==4||ref[0]!==1||ref[1]!==digest||ref[2]!==size||!provenances.has(ref[3])||JSON.stringify(ref)!==value.revision)throw fail('source',409);
 return {kind:'archive',messageId:value.messageId,originalDigest:digest,revision:value.revision,claimedSender:value.claimedSender};
}
export function createSmimeReadService({store,envelopeTools,parseJson,bodyErrorStatus=()=>400,respond,browserAuthorized,verifier=createSmimeVerifier(),engineAvailable=systemEngineAvailable,timeoutMs=45000}={}){
 if(typeof store?.read!=='function'||![parseJson,bodyErrorStatus,respond,browserAuthorized,engineAvailable].every(fn=>typeof fn==='function')||!envelopeTools||!Number.isInteger(timeoutMs)||timeoutMs<1||timeoutMs>45000)throw fail('configuration',500);
 const configured=createSmimeConfiguredVerifier({store,verifier,envelopeTools});let active=0;
 return Object.freeze({async route(req,res){
  const url=req.url;if(typeof url!=='string'||!url.startsWith('/bridge/mail/smime/'))return false;
  const allowed=()=>{const result=browserAuthorized(req);if(result!==true){result?.catch?.(()=>{});throw fail('permission',403)}};
  try{allowed()}catch{respond(res,403,{error:'Diese Prüfung benötigt die ausdrücklich gepaarte App.',code:'smime-permission'});return true}
  if(url.includes('?')||url.includes('#')){respond(res,400,{error:'Ungültiger Prüfpfad.',code:'smime-path'});return true}
  const status=url==='/bridge/mail/smime/status',verify=url==='/bridge/mail/smime/verify';
  if(!status&&!verify){respond(res,404,{error:'Prüfpfad nicht gefunden.',code:'smime-path'});return true}
  if(req.method!==(status?'GET':'POST')){respond(res,405,{error:'Ungültige Prüfmethode.',code:'smime-method'});return true}
  if(status&&(req.headers?.['transfer-encoding']||Number(req.headers?.['content-length']||0)!==0)){respond(res,400,{error:'Die Statusprüfung hat keinen Anfrageinhalt.',code:'smime-input'});return true}
  if(verify&&active>=2){respond(res,429,{error:'Es laufen bereits zwei Originalprüfungen. Versuchen Sie es danach erneut.',code:'smime-busy'});return true}
  const controller=new AbortController(),abort=()=>controller.abort(),closed=()=>{if(!res.writableFinished)abort()},check=()=>{controller.signal.throwIfAborted();allowed()};
  req.once?.('aborted',abort);res.once?.('close',closed);if(req.aborted||res.destroyed)abort();
  const timer=setTimeout(()=>{try{if(!res.writableEnded&&!res.destroyed)respond(res,408,{error:'Die Originalprüfung hat zu lange gedauert.',code:'smime-timeout'})}catch{}abort();if(!req.complete)req.destroy?.()},timeoutMs);timer.unref?.();if(verify)active++;
  try{
   check();const available=await engineAvailable();check();
   if(status){const snapshot=await store.read();check();if(snapshot.revision!==null&&!hex(snapshot.revision))throw fail('trust-revision',503);respond(res,200,{engineAvailable:available===true,trustRevision:snapshot.revision||'unconfigured',trustAnchorsConfigured:snapshot.anchors.length>0,maximumOriginalBytes:20_000_000,maximumConcurrentChecks:2,privateKeyOperations:false,revocation:'not-checked',algorithmPolicy:'not-evaluated'});return true}
   if(available!==true)throw fail('engine-unavailable',503);
   const input=await parseJson(req,26_680_000);check();
   if(!exact(input,['requestId','source','inputDigest','trustRevision','originalBase64'])||typeof input.requestId!=='string'||!/^[A-Za-z0-9_-]{16,128}$/.test(input.requestId)||!hex(input.inputDigest)||!(input.trustRevision==='unconfigured'||hex(input.trustRevision))||typeof input.originalBase64!=='string'||!input.originalBase64.length||input.originalBase64.length>26_666_668||input.originalBase64.length%4!==0||!/^[A-Za-z0-9+/]*={0,2}$/.test(input.originalBase64))throw fail('input');
   const bytes=Buffer.from(input.originalBase64,'base64');if(!bytes.length||bytes.length>20_000_000||bytes.toString('base64')!==input.originalBase64)throw fail('input');const digest=createHash('sha256').update(bytes).digest('hex');if(digest!==input.inputDigest)throw fail('digest',409);
   const source=archiveSource(input.source,digest,bytes.length);check();const result=await configured.verify({message:bytes,expectedSender:source.claimedSender,trustRevision:input.trustRevision,signal:controller.signal});check();
   if(result.inputDigest!==digest||result.claimedSender!==source.claimedSender||result.trustRevision!==input.trustRevision||!['verified','unverified'].includes(result.integrity)||result.integrity==='unverified'&&result.content!==null||result.integrity==='verified'&&!(result.content instanceof Uint8Array)||result.content?.length>20_000_000||!['single','missing','ambiguous','unsupported'].includes(result.originalFromStatus))throw fail('verifier-response',503);
   const {content,...metadata}=result;respond(res,200,{requestId:input.requestId,source,...metadata,contentBase64:content===null?null:Buffer.from(content).toString('base64')});return true;
  }catch(error){
   if(!controller.signal.aborted&&!res.writableEnded&&!res.destroyed){const status=error.status||(['permission'].includes(error.code)?403:['trust-revision'].includes(error.code)?409:bodyErrorStatus(error));respond(res,Number.isInteger(status)&&status>=400&&status<=599?status:400,{error:'Die manuelle Originalprüfung ist fehlgeschlagen oder ihre Freigabe wurde geändert.',code:'smime-'+(typeof error.code==='string'&&/^[a-z-]{1,40}$/.test(error.code)?error.code:'unavailable')})}return true;
  }finally{clearTimeout(timer);req.removeListener?.('aborted',abort);res.removeListener?.('close',closed);if(verify)active--}
 }});
}
