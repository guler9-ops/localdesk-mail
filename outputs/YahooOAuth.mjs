import {createHash,randomBytes,randomUUID,createPublicKey,verify as verifySignature,timingSafeEqual} from 'node:crypto';

export const yahooCallback='de.outlook-lokal.yahoo:/oauth/callback';
export const yahooEndpoints=Object.freeze({issuer:'https://api.login.yahoo.com',authorize:'https://api.login.yahoo.com/oauth2/request_auth',token:'https://api.login.yahoo.com/oauth2/get_token',userinfo:'https://api.login.yahoo.com/openid/v1/userinfo',jwks:'https://api.login.yahoo.com/openid/v1/certs'});
const fixedScopes=['openid','email','mail-r','mail-w'];
const hex=/^[a-f0-9]{64}$/,uuid=/^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/i;
const hash=value=>createHash('sha256').update(value).digest('hex');
const opaque=()=>randomBytes(32).toString('base64url');
const fail=(code,message)=>Object.assign(new Error(message),{code});
const aborted=()=>Object.assign(new Error('Anmeldung abgebrochen.'),{name:'AbortError',code:'aborted'});
const scalar=(value,max=8192)=>typeof value==='string'&&value.length>0&&value.length<=max&&/^[\x21-\x7e]+$/.test(value);
const email=value=>typeof value==='string'&&value.length<=254&&/^[^\s@<>\x00-\x1f\x7f]+@[^\s@<>.]+(?:\.[^\s@<>.]+)+$/.test(value)?value.toLowerCase():null;
const exact=(obj,keys)=>!!obj&&typeof obj==='object'&&!Array.isArray(obj)&&Object.keys(obj).every(key=>keys.includes(key));
const canonical=value=>JSON.stringify(value,(_key,item)=>item&&typeof item==='object'&&!Array.isArray(item)?Object.fromEntries(Object.keys(item).sort().map(key=>[key,item[key]])):item);
const eq=(a,b)=>typeof a==='string'&&typeof b==='string'&&Buffer.byteLength(a)===Buffer.byteLength(b)&&timingSafeEqual(Buffer.from(a),Buffer.from(b));
const sourceOf=row=>Object.freeze({id:row.id,provider:'yahoo',generation:row.generation,identity:row.identity});
const sameSource=(row,source)=>exact(source,['id','provider','generation','identity'])&&source?.provider==='yahoo'&&row?.id===source.id&&row.generation===source.generation&&row.identity===source.identity;
const publicRow=row=>({...sourceOf(row),email:row.email,readable:row.scopes.includes('mail-r'),sendAuthorized:row.sendRequested===true&&row.scopes.includes('mail-w'),needsReconnect:!!row.refreshState});

export function yahooOAuth({clientId,approvedScopes,mailApproved=false,redirectUri=yahooCallback}={}, {vault,http=fetch,now=Date.now}={}){
 if(!scalar(clientId,1000)||mailApproved!==true||redirectUri!==yahooCallback||!Array.isArray(approvedScopes)||approvedScopes.some(scope=>!fixedScopes.includes(scope))||!['openid','email','mail-r'].every(scope=>approvedScopes.includes(scope)))return null;
 if(typeof vault?.read!=='function'||typeof vault?.compareAndSwap!=='function')throw new TypeError('A dedicated CAS vault is required.');
 const clientBinding=hash(JSON.stringify(['yahoo-public-client-v1',yahooEndpoints.issuer,clientId,redirectUri]));
 const identityOf=sub=>hash(JSON.stringify(['yahoo-sub-v1',clientBinding,sub]));
 const pending=new Map();let tail=Promise.resolve();
 const exclusive=fn=>{const task=tail.then(fn);tail=task.catch(()=>{});return task};
 const checkSignal=signal=>{if(signal?.aborted)throw aborted()};
 function validateRow(row){
  if(!exact(row,['format','version','id','generation','revision','clientBinding','identity','email','access','refresh','until','scopes','sendRequested','scopeEvidence','refreshState','refreshClaim','staging'])||row.format!=='outlook-yahoo-oauth'||row.version!==1||!uuid.test(row.id)||!uuid.test(row.revision)||!hex.test(row.generation)||row.clientBinding!==clientBinding||!hex.test(row.identity)||!email(row.email)||!scalar(row.access)||!scalar(row.refresh)||!Number.isSafeInteger(row.until)||row.until<0||!Array.isArray(row.scopes)||new Set(row.scopes).size!==row.scopes.length||row.scopes.some(scope=>!fixedScopes.includes(scope))||!['openid','email','mail-r'].every(scope=>row.scopes.includes(scope))||typeof row.sendRequested!=='boolean'||!['explicit','rfc6749-requested','rfc6749-preserved'].includes(row.scopeEvidence)||row.scopes.includes('mail-w')&&!row.sendRequested||row.refreshState!==undefined&&!['dispatching','uncertain','reauth'].includes(row.refreshState)||row.refreshState!==undefined&&!uuid.test(row.refreshClaim||'')||row.refreshState===undefined&&row.refreshClaim!==undefined)throw fail('vault-invalid','Die gespeicherte Yahoo-Anmeldung ist ungültig. Melden Sie sich erneut an.');
  if(row.staging!==undefined&&(!exact(row.staging,['version','state','createdAt','owner','claim'])||row.staging.version!==1||!['staged','installing','installed'].includes(row.staging.state)||!Number.isSafeInteger(row.staging.createdAt)||row.staging.createdAt<0||!scalar(row.staging.owner,200)||(row.staging.state==='installing'?!uuid.test(row.staging.claim||''):row.staging.claim!==undefined)))throw fail('vault-invalid','Die lokale Yahoo-Einrichtungsmarkierung ist ungültig.');
  return row;
 }
 async function read(){const rows=await vault.read();if(!Array.isArray(rows)||rows.length>20)throw fail('vault-invalid','Die Yahoo-Kontospeicherung kann nicht gelesen werden.');rows.forEach(validateRow);if(new Set(rows.map(row=>row.id)).size!==rows.length)throw fail('vault-invalid','Die Yahoo-Kontospeicherung ist mehrdeutig.');return rows}
 async function replace(expected,id,next){const rows=next?expected.map(row=>row.id===id?next:row):expected.filter(row=>row.id!==id);if(next&&!expected.some(row=>row.id===id))rows.push(next);if(rows.length>20||Buffer.byteLength(JSON.stringify(rows))>250_000)throw fail('capacity','Die Yahoo-Kontospeicherung ist voll. Entfernen Sie zuerst eine nicht mehr benötigte Anmeldung.');try{await vault.compareAndSwap(expected,rows)}catch(error){let fresh;try{fresh=await read()}catch{}if(!fresh||canonical(fresh)!==canonical(rows))throw error}return rows}
 async function current(source){const rows=await read(),row=rows.find(row=>row.id===source?.id);if(!sameSource(row,source))throw fail('source-stale','Die Yahoo-Verbindung wurde inzwischen geändert. Öffnen Sie das Konto erneut.');return {rows,row}}
 async function requestJson(url,options={},signal,onDispatch){
  checkSignal(signal);const timeout=AbortSignal.timeout(10_000),combined=signal?AbortSignal.any([signal,timeout]):timeout;
  onDispatch?.();const response=await http(url,{...options,redirect:'error',signal:combined});
  const reader=response.body?.getReader();if(!reader)throw fail('provider-response','Yahoo hat keine lesbare Antwort geliefert.');
  const chunks=[];let length=0;
  try{for(;;){const {done,value}=await reader.read();if(done)break;length+=value.byteLength;if(length>65_536)throw fail('provider-response','Yahoo hat eine zu große Antwort geliefert.');chunks.push(value)}}finally{try{await reader.cancel()}catch{}reader.releaseLock()}
  let raw;try{raw=new TextDecoder('utf-8',{fatal:true}).decode(Buffer.concat(chunks))}catch{throw fail('provider-response','Yahoo hat keine gültige Textantwort geliefert.');}
  let data;try{data=JSON.parse(raw)}catch{throw fail('provider-response','Yahoo hat keine gültige Antwort geliefert.');}
  if(!response.ok)throw fail(data?.error==='invalid_grant'?'reauth':'provider-error',data?.error==='invalid_grant'?'Yahoo verlangt eine neue Anmeldung.':'Yahoo konnte die Anmeldung nicht bestätigen.');
  if(!data||typeof data!=='object'||Array.isArray(data))throw fail('provider-response','Yahoo hat keine gültige Antwort geliefert.');return data;
 }
 async function token(parameters,requested,signal,onDispatch){
  const data=await requestJson(yahooEndpoints.token,{method:'POST',headers:{'Content-Type':'application/x-www-form-urlencoded'},body:new URLSearchParams({client_id:clientId,...parameters})},signal,onDispatch);
  if(!scalar(data.access_token)||!scalar(data.refresh_token??parameters.refresh_token)||typeof data.token_type!=='string'||data.token_type.toLowerCase()!=='bearer'||!Number.isSafeInteger(data.expires_in)||data.expires_in<1||data.expires_in>31_536_000)throw fail('provider-response','Yahoo hat keine gültige Zugriffsfreigabe geliefert.');
  if(data.scope!==undefined&&(typeof data.scope!=='string'||data.scope.length>2000||/[^\x20-\x7e]/.test(data.scope)))throw fail('scope-denied','Yahoo hat ungültige Zugriffsrechte geliefert.');
  const granted=data.scope===undefined?[...requested]:data.scope.split(/\s+/).filter(Boolean);
  if(!requested.every(scope=>granted.includes(scope)))throw fail('scope-denied','Die angeforderten Yahoo-Mailrechte wurden nicht vollständig freigegeben.');
  return {access:data.access_token,refresh:data.refresh_token??parameters.refresh_token,until:now()+data.expires_in*1000,scopes:requested.filter(scope=>granted.includes(scope)),scopeEvidence:data.scope===undefined?parameters.grant_type==='refresh_token'?'rfc6749-preserved':'rfc6749-requested':'explicit',idToken:data.id_token};
 }
 async function userinfo(access,signal){
  const data=await requestJson(yahooEndpoints.userinfo,{headers:{Authorization:'Bearer '+access}},signal);
  if(!scalar(data.sub,255)||data.email_verified!==true||!email(data.email))throw fail('identity-denied','Yahoo konnte die bestätigte E-Mail-Adresse nicht nachweisen.');
  return {sub:data.sub,email:email(data.email)};
 }
 async function verifyIdToken(encoded,access,session,signal){
  if(!scalar(encoded,32_768))throw fail('identity-denied','Yahoo hat keinen gültigen Identitätsnachweis geliefert.');
  const parts=encoded.split('.');if(parts.length!==3||parts.some(part=>!part||!/^[a-zA-Z0-9_-]+$/.test(part)))throw fail('identity-denied','Yahoo hat keinen gültigen Identitätsnachweis geliefert.');
  let header,payload;try{header=JSON.parse(Buffer.from(parts[0],'base64url'));payload=JSON.parse(Buffer.from(parts[1],'base64url'))}catch{throw fail('identity-denied','Yahoo hat keinen gültigen Identitätsnachweis geliefert.');}
  if(!header||!['RS256','ES256'].includes(header.alg)||!scalar(header.kid,200)||header.jku||header.jwk||header.x5u||header.crit||!payload||payload.iss!==yahooEndpoints.issuer||payload.aud!==clientId||payload.azp!==undefined&&payload.azp!==clientId||payload.nbf!==undefined&&(!Number.isSafeInteger(payload.nbf)||payload.nbf*1000>now()+30_000)||!eq(payload.nonce,session.nonce)||!scalar(payload.sub,255)||!Number.isSafeInteger(payload.exp)||payload.exp*1000<=now()||!Number.isSafeInteger(payload.iat)||payload.iat*1000>now()+30_000||payload.iat*1000<now()-900_000||payload.exp<payload.iat)throw fail('identity-denied','Der Yahoo-Identitätsnachweis passt nicht zu dieser Anmeldung.');
  const keys=await requestJson(yahooEndpoints.jwks,{},signal);if(!Array.isArray(keys.keys)||keys.keys.length>20)throw fail('identity-denied','Yahoo konnte die Signatur nicht bestätigen.');
  const matches=keys.keys.filter(key=>key.kid===header.kid&&(!key.use||key.use==='sig')&&(!key.alg||key.alg===header.alg)&&(!key.key_ops||Array.isArray(key.key_ops)&&key.key_ops.includes('verify')));if(matches.length!==1)throw fail('identity-denied','Yahoo konnte die Signatur nicht bestätigen.');
  const jwk=matches[0];if(header.alg==='RS256'&&(jwk.kty!=='RSA'||!scalar(jwk.n,1000)||Buffer.from(jwk.n,'base64url').length<256)||header.alg==='ES256'&&(jwk.kty!=='EC'||jwk.crv!=='P-256'))throw fail('identity-denied','Yahoo hat einen nicht unterstützten Signaturschlüssel geliefert.');
  let valid=false;try{const key=createPublicKey({key:jwk,format:'jwk'});valid=verifySignature('sha256',Buffer.from(parts[0]+'.'+parts[1]),header.alg==='ES256'?{key,dsaEncoding:'ieee-p1363'}:key,Buffer.from(parts[2],'base64url'))}catch{}
  if(!valid)throw fail('identity-denied','Die Yahoo-Signatur ist ungültig.');
  if(payload.at_hash!==undefined&&!eq(payload.at_hash,createHash('sha256').update(access).digest().subarray(0,16).toString('base64url')))throw fail('identity-denied','Der Yahoo-Zugriffstoken passt nicht zur Anmeldung.');
  return payload.sub;
 }
 function sessionFor(state,owner){const session=pending.get(state);if(!session||!eq(session.owner,owner)||session.expires<now())throw fail('state-invalid','Diese Yahoo-Anmeldung ist abgelaufen oder gehört zu einem anderen Fenster.');return session}
 return {
  referenceOwner(){return hash(JSON.stringify(['yahoo-mail-reference-owner-v1',clientBinding]))},
  availability(){return {available:true,provider:'yahoo',callback:redirectUri,sendAvailable:approvedScopes.includes('mail-w')}},
  async list(){return (await read()).map(publicRow)},
  async start(address,{owner,send=false,source,expectedIdentity}={}){
   if(!email(address)||!scalar(owner,200)||typeof send!=='boolean'||expectedIdentity!==undefined&&!hex.test(expectedIdentity))throw fail('input','Prüfen Sie die E-Mail-Adresse und die Anmeldung.');
   const requested=['openid','email','mail-r',...(send?['mail-w']:[])];if(!requested.every(scope=>approvedScopes.includes(scope)))throw fail('scope-unavailable','Diese App hat noch keine Freigabe für die gewünschten Yahoo-Mailrechte.');
   if(source)await current(source);else if((await read()).length>=20)throw fail('capacity','Es sind bereits 20 Yahoo-Anmeldungen gespeichert. Entfernen Sie zuerst eine nicht mehr benötigte Anmeldung.');
   for(const [key,value] of pending)if(value.expires<now())pending.delete(key);
   if(pending.size>=20)throw fail('capacity','Schließen Sie zuerst eine andere Yahoo-Anmeldung.');
   const state=opaque(),verifier=opaque(),nonce=opaque();
   const session={owner,address:email(address),requested,send,expectedIdentity:expectedIdentity||source?.identity,source:source?Object.freeze({...source}):null,verifier,nonce,expires:now()+300_000,phase:'pending',controller:new AbortController()};pending.set(state,session);
   const url=new URL(yahooEndpoints.authorize);for(const [key,value]of Object.entries({client_id:clientId,redirect_uri:redirectUri,response_type:'code',scope:requested.join(' '),state,nonce,code_challenge:createHash('sha256').update(verifier).digest('base64url'),code_challenge_method:'S256'}))url.searchParams.set(key,value);
   return {url:url.href,state,expires:session.expires};
  },
  async callback(callbackUrl,{signal}={}){
   const url=new URL(callbackUrl);if(url.protocol+url.pathname!==redirectUri||url.host||url.hash||url.username||url.password||url.href.length>8192)throw fail('callback-invalid','Der Yahoo-Rücksprung ist ungültig.');
   if([...url.searchParams.keys()].some(key=>!['code','state','error','error_description'].includes(key)||url.searchParams.getAll(key).length!==1))throw fail('callback-invalid','Der Yahoo-Rücksprung ist mehrdeutig.');
   if(!/^[A-Za-z0-9_-]{43}$/.test(url.searchParams.get('state')||'')||url.searchParams.has('code')===url.searchParams.has('error'))throw fail('callback-invalid','Der Yahoo-Rücksprung ist ungültig.');
   const state=url.searchParams.get('state'),session=pending.get(state);if(!session||session.expires<now()||session.phase!=='pending')throw fail('state-invalid','Diese Yahoo-Anmeldung ist nicht mehr offen.');
   if(url.searchParams.has('error')){session.phase='denied';return {outcome:'denied'}}
   const code=url.searchParams.get('code');if(!scalar(code,4096))throw fail('callback-invalid','Yahoo hat keinen gültigen Anmeldecode geliefert.');
   checkSignal(signal);session.phase='exchanging';const abort=()=>session.controller.abort();signal?.addEventListener('abort',abort,{once:true});
   try{return await exclusive(async()=>{
    checkSignal(session.controller.signal);if(session.source)await current(session.source);
    const tokens=await token({grant_type:'authorization_code',code,redirect_uri:redirectUri,code_verifier:session.verifier},session.requested,session.controller.signal);
    const sub=await verifyIdToken(tokens.idToken,tokens.access,session,session.controller.signal),identity=await userinfo(tokens.access,session.controller.signal);
    checkSignal(session.controller.signal);if(session.expectedIdentity&&identityOf(sub)!==session.expectedIdentity)throw fail('identity-denied','Die neue Yahoo-Anmeldung gehört nicht zur bisherigen Kontoinhaberin oder Appkonfiguration. Die bestehende Verbindung bleibt erhalten.');if(identity.sub!==sub||identity.email!==session.address)throw fail('identity-denied','Die angemeldete Yahoo-Adresse entspricht nicht der gewählten Adresse.');
    const rows=await read(),previous=session.source?rows.find(row=>row.id===session.source.id):null;
    if(session.source&&(!sameSource(previous,session.source)||identityOf(sub)!==previous.identity))throw fail('source-stale','Die Yahoo-Verbindung oder die Kontoinhaberin wurde inzwischen geändert.');
    checkSignal(session.controller.signal);
    const row={format:'outlook-yahoo-oauth',version:1,id:randomUUID(),generation:randomBytes(32).toString('hex'),revision:randomUUID(),clientBinding,identity:identityOf(sub),email:identity.email,access:tokens.access,refresh:tokens.refresh,until:tokens.until,scopes:tokens.scopes,sendRequested:session.send,scopeEvidence:tokens.scopeEvidence,staging:{version:1,state:'staged',createdAt:now(),owner:session.owner}};
    validateRow(row);await replace(rows,row.id,row);session.phase='completed';session.receipt=publicRow(row);return {outcome:'completed',account:session.receipt};
   })}catch(error){session.phase=session.controller.signal.aborted?'cancelled':error.code==='source-stale'||error.code==='identity-denied'||error.code==='scope-denied'?'rejected':'uncertain';throw error}
   finally{signal?.removeEventListener('abort',abort);delete session.verifier;delete session.nonce}
  },
  async status(state,{owner}={}){const session=sessionFor(state,owner);const receipt=session.receipt;return {outcome:session.phase,...(receipt?{account:{...receipt},current:(await read()).some(row=>sameSource(row,sourceOf(receipt)))}:{})}},
  cancel(state,{owner}={}){const session=sessionFor(state,owner);session.abandoned=true;if(['pending','exchanging'].includes(session.phase)){session.controller.abort();session.phase='cancelled'}return {outcome:session.phase,...(session.receipt?{account:{...session.receipt}}:{})}},
  async resolve(source,{send=false,signal}={}){
   checkSignal(signal);if(typeof send!=='boolean')throw fail('input','Ungültiger Yahoo-Zugriff.');
   return exclusive(async()=>{
    let {rows,row}=await current(source);checkSignal(signal);
    if(!row.scopes.includes('mail-r')||send&&(!row.sendRequested||!row.scopes.includes('mail-w')))throw fail('scope-denied','Für dieses Yahoo-Konto fehlt die gewünschte Freigabe.');
    if(row.refreshState)throw fail('refresh-unconfirmed','Der letzte Yahoo-Tokenwechsel ist nicht bestätigt. Melden Sie das Konto ausdrücklich erneut an.');
    if(row.until<=now()+30_000){
     const claim=randomUUID();row={...row,revision:randomUUID(),refreshState:'dispatching',refreshClaim:claim};await replace(rows,row.id,row);
     let dispatched=false;
     try{
      checkSignal(signal);({rows,row}=await current(source));if(row.refreshClaim!==claim)throw fail('source-stale','Die Yahoo-Anmeldung wurde inzwischen geändert.');
      const tokens=await token({grant_type:'refresh_token',refresh_token:row.refresh},row.scopes,signal,()=>{dispatched=true});
      // Settle valid rotation even after caller cancellation; publishing credentials still checks signal.
      const identity=await userinfo(tokens.access,undefined);if(identityOf(identity.sub)!==row.identity||identity.email!==row.email)throw fail('identity-denied','Yahoo hat beim Tokenwechsel ein anderes Konto geliefert.');
      const fresh=await current(source);if(fresh.row.refreshClaim!==claim)throw fail('source-stale','Die Yahoo-Anmeldung wurde inzwischen geändert.');
      const next={...fresh.row,revision:randomUUID(),access:tokens.access,refresh:tokens.refresh,until:tokens.until,scopes:tokens.scopes,scopeEvidence:tokens.scopeEvidence};delete next.refreshState;delete next.refreshClaim;validateRow(next);await replace(fresh.rows,next.id,next);row=next;
     }catch(error){
      try{const fresh=await current(source);if(fresh.row.refreshClaim===claim){const next={...fresh.row,revision:randomUUID()};if(dispatched)next.refreshState=error.code==='reauth'?'reauth':'uncertain';else{delete next.refreshState;delete next.refreshClaim}await replace(fresh.rows,row.id,next)}}catch{}
      throw error;
     }
    }
    checkSignal(signal);const confirmed=await current(source);if(confirmed.row.revision!==row.revision||confirmed.row.refreshState)throw fail('source-stale','Die Yahoo-Anmeldung wurde inzwischen geändert.');
    const revision=row.revision,access=row.access;
    return Object.freeze({source:sourceOf(row),email:row.email,scopes:Object.freeze([...row.scopes]),accessToken:access,sendAuthorized:row.sendRequested&&row.scopes.includes('mail-w'),imapHost:'imap.mail.yahoo.com',imapPort:993,smtpHost:'smtp.mail.yahoo.com',smtpPort:465,async assertCurrent(){checkSignal(signal);const fresh=await current(source);if(fresh.row.revision!==revision||fresh.row.refreshState)throw fail('source-stale','Die Yahoo-Anmeldung wurde inzwischen geändert.');return true}});
   });
  },
  async beginInstall(source){return exclusive(async()=>{
   const {rows,row}=await current(source);if(!row.staging)return null;
   if(row.staging.state!=='staged'||row.refreshState)throw fail('install-conflict','Diese Yahoo-Freigabe wird bereits verwendet oder muss erneut geprüft werden.');
   const claim=randomUUID(),next={...row,revision:randomUUID(),staging:{...row.staging,state:'installing',claim}};
   await replace(rows,row.id,next);return {claim,source:sourceOf(row)};
  })},
  async settleInstall(ticket,{installed=false,uncertain=false}={}){if(!ticket)return;return exclusive(async()=>{
   const {rows,row}=await current(ticket.source);if(row.staging?.state!=='installing'||row.staging.claim!==ticket.claim)throw fail('install-conflict','Die Yahoo-Kontoeinrichtung wurde inzwischen geändert.');
   if(uncertain)return;
   const staging={...row.staging,state:installed?'installed':'staged'};delete staging.claim;
   await replace(rows,row.id,{...row,revision:randomUUID(),staging});
  })},
  async cleanupPreview({owner,protectedSources=[]}={}){return exclusive(async()=>{
   if(!scalar(owner,200)||!Array.isArray(protectedSources))throw fail('input','Ungültige lokale Prüfung.');
   const rows=await read();return rows.filter(row=>row.staging?.state==='staged'&&row.staging.owner===owner&&!row.refreshState&&!protectedSources.some(source=>sameSource(row,source))&&![...pending.values()].some(session=>session.receipt?.id===row.id&&!session.abandoned&&session.expires>=now())).map(row=>({source:sourceOf(row),revision:row.revision,email:row.email,createdAt:row.staging.createdAt}));
  })},
  async cleanupRemove(selected,{owner,protectedSources=[],signal}={}){return exclusive(async()=>{
   checkSignal(signal);if(!scalar(owner,200)||!Array.isArray(selected)||!selected.length||selected.length>20||new Set(selected.map(item=>item?.source?.id)).size!==selected.length)throw fail('input','Wählen Sie die Freigaben erneut aus.');
   const rows=await read();
   for(const item of selected){const row=rows.find(row=>sameSource(row,item?.source));if(!row||row.revision!==item.revision||row.staging?.state!=='staged'||row.staging.owner!==owner||row.refreshState||protectedSources.some(source=>sameSource(row,source))||[...pending.values()].some(session=>session.receipt?.id===row.id&&!session.abandoned&&session.expires>=now()))throw fail('cleanup-stale','Eine Freigabe wird inzwischen verwendet oder wurde geändert. Prüfen Sie die Liste erneut.');}
   checkSignal(signal);const ids=new Set(selected.map(item=>item.source.id)),next=rows.filter(row=>!ids.has(row.id));
   // One CAS removes exactly the previewed rows, never a read/modify/write loop.
   try{await vault.compareAndSwap(rows,next)}catch(error){let fresh;try{fresh=await read()}catch{}if(!fresh||canonical(fresh)!==canonical(next))throw error}
   return {removed:ids.size};
  })},
  async forget(source){return exclusive(async()=>{const {rows,row}=await current(source);await replace(rows,row.id,null);return {removed:true}})}
 };
}
