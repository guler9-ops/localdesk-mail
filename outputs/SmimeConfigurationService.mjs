// Isolated paired public-certificate setup service. No private-key operations.
import {randomBytes,createHash} from 'node:crypto';
import {createSmimeCertificateSetup} from './SmimeCertificateSetup.mjs';
import {describeSmimePublicConfiguration} from './SmimeCertificates.mjs';
const fail=(code,status=400)=>Object.assign(new Error('Die Zertifikatseinrichtung ist nicht mehr aktuell oder nicht verfügbar.'),{code,status});
const hex=value=>typeof value==='string'&&/^[a-f0-9]{64}$/.test(value);
const uuid=value=>typeof value==='string'&&/^[A-Za-z0-9_-]{16,128}$/.test(value);
const exact=(value,keys)=>value&&typeof value==='object'&&!Array.isArray(value)&&Object.keys(value).length===keys.length&&keys.every(key=>Object.hasOwn(value,key));
export function createSmimeConfigurationService({store,parseJson,bodyErrorStatus=()=>400,respond,browserAuthorized,now=Date.now,timeoutMs=45000}={}){
 if(typeof store?.read!=='function'||typeof store?.compareAndSwap!=='function'||![parseJson,bodyErrorStatus,respond,browserAuthorized,now].every(fn=>typeof fn==='function')||!Number.isInteger(timeoutMs)||timeoutMs<1||timeoutMs>45000)throw fail('configuration',500);
 const session=randomBytes(32).toString('hex'),policyRevision=randomBytes(32).toString('hex'),owners=new Map();let active=0;
 const authorized=req=>{const value=browserAuthorized(req);if(value!==true){value?.catch?.(()=>{});throw fail('permission',403)}};
 const ownerOf=req=>createHash('sha256').update('outlook-local-smime-browser-setup-v1\0'+String(req.headers?.['x-outlook-bridge']||'')).digest('hex');
 function ownerEntry(req,owner){
  let entry=owners.get(owner);if(entry)return entry;if(owners.size>=4)throw fail('busy',429);
  // Retain only the credential probe, never IncomingMessage/body/private PEM input.
  const probe={headers:{'x-outlook-bridge':req.headers?.['x-outlook-bridge']}},principal={owner,session,policyRevision,certificateSetup:true};
  const coordinator=createSmimeCertificateSetup({store,now,context:()=>{try{authorized(probe);return {...principal}}catch{return {...principal,certificateSetup:false}}}});
  entry={coordinator,bindings:new Map(),requests:new Map()};owners.set(owner,entry);return entry;
 }
 return Object.freeze({async route(req,res){
  const url=req.url;if(typeof url!=='string'||!url.startsWith('/bridge/mail/smime/'))return false;
  const base=url.split(/[?#]/,1)[0],configuration=base==='/bridge/mail/smime/configuration',action=base.startsWith('/bridge/mail/smime/setup/')?base.slice('/bridge/mail/smime/setup/'.length):null;
  if(!configuration&&action===null)return false;
  try{authorized(req)}catch{respond(res,403,{error:'Diese Einrichtung benötigt die ausdrücklich gepaarte App.',code:'smime-permission'});return true}
  if(url!==base){respond(res,400,{error:'Ungültiger Einrichtungspfad.',code:'smime-path'});return true}
  if(!configuration&&!['prepare','confirm','status','cancel'].includes(action)){respond(res,404,{error:'Einrichtungspfad nicht gefunden.',code:'smime-path'});return true}
  if(req.method!==(configuration?'GET':'POST')){respond(res,405,{error:'Ungültige Einrichtungsmethode.',code:'smime-method'});return true}
  if(configuration&&(req.headers?.['transfer-encoding']||Number(req.headers?.['content-length']||0)!==0)){respond(res,400,{error:'Die Konfigurationsabfrage hat keinen Anfrageinhalt.',code:'smime-input'});return true}
  if(active>=2){respond(res,429,{error:'Es laufen bereits zwei Einrichtungsaufrufe.',code:'smime-busy'});return true}
  const owner=ownerOf(req),controller=new AbortController(),abort=()=>controller.abort(),closed=()=>{if(!res.writableFinished)abort()},current=()=>{controller.signal.throwIfAborted();authorized(req);if(ownerOf(req)!==owner)throw fail('context',403);return true};
  req.once?.('aborted',abort);res.once?.('close',closed);if(req.aborted||res.destroyed)abort();active++;
  const timer=setTimeout(()=>{try{if(!res.writableEnded&&!res.destroyed)respond(res,408,{error:'Die Zertifikatseinrichtung hat zu lange gedauert.',code:'smime-timeout'})}catch{}abort();if(!req.complete)req.destroy?.()},timeoutMs);timer.unref?.();
  try{
   current();
   if(configuration){const snapshot=await store.read();current();const metadata=describeSmimePublicConfiguration(snapshot,{now:now()});respond(res,200,{revision:snapshot.revision,configuration:{anchors:[...snapshot.anchors],recipients:snapshot.recipients.map(row=>({...row}))},metadata});return true}
   const input=await parseJson(req,action==='prepare'?360000:4096);current();
   if(!uuid(input?.requestId))throw fail('input');const entry=ownerEntry(req,owner),core=entry.coordinator;
   if(action==='prepare'){
    if(!exact(input,['requestId','expectedRevision','configuration'])||input.expectedRevision!==null&&!hex(input.expectedRevision))throw fail('input');
    for(const [id,binding]of entry.bindings){try{core.status(id)}catch{entry.bindings.delete(id);entry.requests.delete(binding.requestId)}}
    if(entry.requests.has(input.requestId))throw fail('request-reused',409);if(entry.requests.size>=120)throw fail('busy',429);entry.requests.set(input.requestId,null);
    let preview;try{preview=await core.prepare(input.configuration,{expectedRevision:input.expectedRevision});current()}catch(error){if(preview)try{core.cancel(preview.intentId)}catch{}entry.requests.delete(input.requestId);throw error}
    for(const [id,binding]of entry.bindings){try{core.status(id)}catch{entry.bindings.delete(id);entry.requests.delete(binding.requestId)}}
    if(entry.bindings.size>=100){try{core.cancel(preview.intentId)}catch{}entry.requests.delete(input.requestId);throw fail('busy',429)}
    entry.bindings.set(preview.intentId,{requestId:input.requestId,planDigest:preview.planDigest});entry.requests.set(input.requestId,preview.intentId);respond(res,200,{requestId:input.requestId,...preview});return true;
   }
   const keys=action==='confirm'?['requestId','intentId','planDigest','confirmSelection']:['requestId','intentId','planDigest'];
   if(!exact(input,keys)||!hex(input.intentId)||!hex(input.planDigest)||action==='confirm'&&input.confirmSelection!==true)throw fail('input');
   const binding=entry.bindings.get(input.intentId);if(!binding||binding.requestId!==input.requestId||binding.planDigest!==input.planDigest)throw fail('intent',409);
   let result;if(action==='confirm'){
    try{result=await core.confirm({intentId:input.intentId,planDigest:input.planDigest,confirmSelection:true},{signal:controller.signal,isCurrent:current})}
    catch(error){current();if(error.code==='intent')throw error;const status=core.status(input.intentId);if(status.accepted===true||status.accepted===null&&status.state==='unknown'){respond(res,200,{requestId:input.requestId,...status,requiresStatusReview:true});return true}throw error}
   }else result=action==='status'?core.status(input.intentId):core.cancel(input.intentId);
   current();respond(res,200,{requestId:input.requestId,...result});return true;
  }catch(error){if(!controller.signal.aborted&&!res.writableEnded&&!res.destroyed){const status=error.status||(['permission','context'].includes(error.code)?403:['conflict','intent','expired','trust-revision'].includes(error.code)?409:bodyErrorStatus(error));respond(res,Number.isInteger(status)&&status>=400&&status<=599?status:400,{error:'Die Zertifikatseinrichtung ist fehlgeschlagen oder inzwischen geändert worden. Laden Sie den aktuellen Stand neu.',code:'smime-'+(typeof error.code==='string'&&/^[a-z-]{1,40}$/.test(error.code)?error.code:'unavailable')})}return true}
  finally{clearTimeout(timer);req.removeListener?.('aborted',abort);res.removeListener?.('close',closed);active--}
 }});
}
