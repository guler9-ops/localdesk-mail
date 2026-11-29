import {createHash,randomBytes} from 'node:crypto';
import {digest,exact,fail,readJson,requestSignal} from './FreeBusyWire.mjs';
export const freeBusyScope='https://www.googleapis.com/auth/calendar.events.freebusy';
const purpose='outlook-google-freebusy-v1',emailPattern=/^[^\s@<>]+@[^\s@<>]+\.[^\s@<>]+$/;
const hash=value=>createHash('sha256').update(value).digest('hex');
export function googleFreeBusyOAuth(origin,env=process.env,http=fetch){
 const clientId=env.OUTLOOK_GOOGLE_CLIENT_ID||'',clientSecret=env.OUTLOOK_GOOGLE_CLIENT_SECRET||'';
 if(!/^[\w.-]{1,200}\.apps\.googleusercontent\.com$/.test(clientId)||!/^[!-~]{1,512}$/.test(clientSecret))return null;
 const address=new URL(origin);if(address.origin!==origin||address.protocol!=='https:'&&(address.protocol!=='http:'||!['127.0.0.1','localhost','[::1]'].includes(address.hostname)))throw fail('Verwenden Sie den gekoppelten lokalen Server.');
 const callback=origin+'/oauth/google/callback',clientBinding=hash(purpose+':'+clientId),pending=new Map(),finishing=new Map(),accounts=new Map(),proposals=new WeakMap();let refreshPersistence=null;
 const accountId=email=>hash(purpose+':'+email.toLowerCase());
 const identity=value=>typeof value?.sub==='string'&&/^[!-~]{1,255}$/.test(value.sub)?hash(JSON.stringify([purpose,clientBinding,value.sub])):null;
 const providerIdentity=value=>typeof value?.sub==='string'&&/^[!-~]{1,255}$/.test(value.sub)?hash(JSON.stringify(['google-openid-provider-v1','https://accounts.google.com',value.sub])):null;
 const source=entry=>Object.freeze({accountId:entry.id,identity:entry.identity,generation:entry.generation});
 const validEmail=value=>typeof value==='string'&&value.length<=254&&emailPattern.test(value);
 async function token(parameters,priorScope=false){
  const request=requestSignal(undefined,10000);
  try{
   const response=await http('https://oauth2.googleapis.com/token',{method:'POST',body:new URLSearchParams({client_id:clientId,client_secret:clientSecret,...parameters}),redirect:'error',signal:request.signal});
   const data=await readJson(response,64000);
   if(!response.ok)throw Object.assign(fail('Google verlangt eine erneute Freigabe der Verfügbarkeitsabfrage.','freebusy-auth'),{reauthRequired:response.status===400&&data.error==='invalid_grant'});
   const scopes=typeof data.scope==='string'&&data.scope.length<=20000?data.scope.split(/\s+/):null;
   if(!scopes?.includes(freeBusyScope)&&!(parameters.grant_type==='refresh_token'&&data.scope===undefined&&priorScope))throw Object.assign(fail('Google hat die Verfügbarkeitsabfrage nicht freigegeben.','freebusy-scope'),{reauthRequired:true});
   if(typeof data.access_token!=='string'||!/^[!-~]{1,5000}$/.test(data.access_token)||!Number.isFinite(Number(data.expires_in))||Number(data.expires_in)<=0||
    data.refresh_token!==undefined&&(typeof data.refresh_token!=='string'||!/^[!-~]{1,5000}$/.test(data.refresh_token)))throw fail('Google hat keine gültige Freigabe geliefert.','freebusy-auth');
   return {access:data.access_token,refresh:data.refresh_token||'',until:Date.now()+Number(data.expires_in)*1000};
  }finally{request.close()}
 }
 async function userinfo(access){const request=requestSignal(undefined,10000);try{const response=await http('https://openidconnect.googleapis.com/v1/userinfo',{headers:{Authorization:'Bearer '+access},redirect:'error',signal:request.signal});if(!response.ok){await response.body?.cancel?.().catch(()=>{});throw fail('Google konnte das Konto nicht bestätigen.','freebusy-auth')}return await readJson(response,64000)}finally{request.close()}}
 const validIdentity=(value,email)=>value?.email_verified===true&&typeof value.email==='string'&&value.email.toLowerCase()===email.toLowerCase()&&identity(value);
 function entry(email,credentials,identityDigest,authorized,provider){return {id:accountId(email),email,identity:identityDigest,providerIdentity:provider,generation:randomBytes(32).toString('hex'),...credentials,authorized,eligible:true,refreshing:null}}
 async function access(account){
  if(!account.eligible)throw fail('Verbinden Sie die Verfügbarkeitsabfrage erneut mit Google.','freebusy-auth');
  if(account.authorized&&Date.now()+60000<account.until)return account.access;
  if(!account.refreshing)account.refreshing=(async()=>{
   if(!account.pendingRefresh){
    const next=await token({grant_type:'refresh_token',refresh_token:account.refresh},true);
    if(accounts.get(account.id)!==account)throw fail('Die Google-Verbindung wurde geändert.','freebusy-source');
    account.pendingRefresh={next,identityVerified:false};account.authorized=false;
   }
   if(!account.pendingRefresh.identityVerified){const user=await userinfo(account.pendingRefresh.next.access);if(!validIdentity(user,account.email)||identity(user)!==account.identity||providerIdentity(user)!==account.providerIdentity)throw Object.assign(fail('Die Google-Kontoidentität wurde geändert.','freebusy-auth'),{reauthRequired:true});if(accounts.get(account.id)!==account)throw fail('Die Google-Verbindung wurde geändert.','freebusy-source');account.pendingRefresh.identityVerified=true}
   const next=account.pendingRefresh.next,previousGrant=grant(account),nextGrant={...previousGrant,refresh:next.refresh||account.refresh};
   const assertCurrent=()=>{if(accounts.get(account.id)!==account||!account.eligible)throw fail('Die Google-Verbindung wurde geändert.','freebusy-source');return true};assertCurrent();
   if(nextGrant.refresh!==previousGrant.refresh){
    if(!refreshPersistence)throw fail('Die sichere Erneuerung der Google-Freigabe ist nicht verbunden.','freebusy-config');
    try{await refreshPersistence({source:source(account),previousGrant,nextGrant,assertCurrent})}catch(error){if(error.code==='freebusy-source')throw error;throw fail('Der erneuerte Google-Zugang konnte noch nicht sicher gespeichert werden. Lassen Sie die App geöffnet, prüfen Sie den Schlüsselbund und versuchen Sie die Abfrage erneut. Bei Änderungen in einem anderen Fenster laden Sie die Freigaben bewusst neu und geben das Konto bei Bedarf erneut frei. Es wurden keine Verfügbarkeiten abgefragt.','freebusy-refresh-persistence')}
   }
   assertCurrent();Object.assign(account,next,{refresh:nextGrant.refresh,authorized:true,pendingRefresh:null});
   if(account.until<=Date.now())throw fail('Die erneuerte Freigabe ist gesichert, der kurzlebige Zugang aber schon abgelaufen. Starten Sie die Abfrage erneut.','freebusy-auth');return account.access;
  })().catch(error=>{if(error.reauthRequired){account.authorized=false;account.eligible=false;account.access='';account.pendingRefresh=null}throw error}).finally(()=>{account.refreshing=null});
  return account.refreshing;
 }
 function proposal(value){const data=proposals.get(value);if(!data||data.used||data.item.cancelled||finishing.get(data.state)!==data.item||!data.item.committing&&data.item.expires<Date.now())throw fail('Diese Google-Anmeldung wurde geändert oder abgebrochen.','freebusy-auth');return data}
 function grant(account){return {purpose,clientBinding,email:account.email,identity:account.identity,providerIdentity:account.providerIdentity,scope:freeBusyScope,scopeConfirmed:true,refresh:account.refresh}}
 function adopt(value){const data=proposal(value);if(accounts.get(data.account.id)!==data.previous)throw fail('Die Verfügbarkeitsverbindung wurde inzwischen geändert.','freebusy-source');if(!data.previous&&accounts.size>=20)throw fail('Es sind zu viele Verfügbarkeitskonten verbunden.');accounts.set(data.account.id,data.account);data.used=true;finishing.delete(data.state);return {email:data.account.email,source:source(data.account),authorized:true}}
 return Object.freeze({
  bindRefreshPersistence(handler){if(refreshPersistence||typeof handler!=='function')throw fail('Die sichere Google-Erneuerung wurde bereits gebunden.','freebusy-config');refreshPersistence=handler},
  start(email,{allowFreeBusy=false}={}){
   if(allowFreeBusy!==true)throw fail('Bestätigen Sie die separate Freigabe für Verfügbarkeitsabfragen.','freebusy-consent');
   if(!validEmail(email))throw fail('Prüfen Sie die E-Mail-Adresse.','freebusy-settings');
   for(const [key,item]of pending)if(item.expires<Date.now())pending.delete(key);
   for(const [key,item]of pending)if(item.email.toLowerCase()===email.toLowerCase()){item.cancelled=true;pending.delete(key)}
   for(const item of finishing.values())if(item.email.toLowerCase()===email.toLowerCase()){if(item.committing)throw fail('Die vorherige Google-Anmeldung wird noch gespeichert.','freebusy-busy');item.cancelled=true}
   if(pending.size+finishing.size>=20)throw fail('Es sind zu viele Google-Anmeldungen offen.');
   const state=randomBytes(32).toString('base64url'),verifier=randomBytes(48).toString('base64url');pending.set(state,{email,verifier,expires:Date.now()+300000,cancelled:false});
   const url=new URL('https://accounts.google.com/o/oauth2/v2/auth');url.search=new URLSearchParams({client_id:clientId,redirect_uri:callback,response_type:'code',scope:[freeBusyScope,'openid','email'].join(' '),state,code_challenge: createHash('sha256').update(verifier).digest('base64url'),code_challenge_method:'S256',login_hint:email,access_type:'offline',prompt:'consent'});return url.href;
  },
  ownsState:state=>pending.has(state),
  cancel(state){const item=pending.get(state)||finishing.get(state);if(!item||item.committing)return false;item.cancelled=true;pending.delete(state);return true},
  async finish(query,{deferActivation=false}={}){
   const state=query.get('state'),item=pending.get(state);if(!item||item.expires<Date.now())throw fail('Diese Google-Anmeldung ist abgelaufen.','freebusy-auth');pending.delete(state);finishing.set(state,item);
   const current=()=>{if(item.cancelled||item.expires<Date.now()||finishing.get(state)!==item)throw fail('Die Google-Anmeldung wurde abgebrochen.','freebusy-auth')};
   try{
    const code=query.get('code');if(query.has('error')||!code||code.length>4096)throw fail('Die Google-Anmeldung wurde abgebrochen.','freebusy-auth');
    const credentials=await token({grant_type:'authorization_code',code,code_verifier:item.verifier,redirect_uri:callback});current();const user=await userinfo(credentials.access);current();
    if(!validIdentity(user,item.email)||!credentials.refresh)throw fail('Google konnte die angegebene Kontoidentität nicht dauerhaft bestätigen.','freebusy-auth');
    const account=entry(user.email,credentials,identity(user),true,providerIdentity(user));if(!accounts.has(account.id)&&accounts.size>=20)throw fail('Es sind zu viele Verfügbarkeitskonten verbunden.');
    const value=Object.freeze({});proposals.set(value,{account,previous:accounts.get(account.id),state,item,used:false});if(deferActivation)return value;return adopt(value);
   }catch(error){finishing.delete(state);throw error}
  },
  provisional(value){const data=proposal(value);return {email:data.account.email,source:source(data.account),grant:grant(data.account)}},
  beginCommit(value){const data=proposal(value);data.item.committing=true;return true},
  commit(value){return adopt(value)},
  discard(value){const data=proposals.get(value);if(!data||data.used)return;data.used=true;data.item.cancelled=true;finishing.delete(data.state)},
  list:()=>[...accounts.values()].map(account=>({email:account.email,source:source(account),authorized:account.authorized&&account.eligible,needsReconnect:!account.eligible})),
  exportGrant(id){const account=accounts.get(id);if(!account?.authorized||!account.eligible)throw fail('Die Google-Freigabe ist nicht bestätigt.','freebusy-auth');return grant(account)},
  resume(grant){
   if(!exact(grant,['purpose','clientBinding','email','identity','providerIdentity','scope','scopeConfirmed','refresh'])||grant.purpose!==purpose||grant.clientBinding!==clientBinding||!validEmail(grant.email)||!digest(grant.identity)||!digest(grant.providerIdentity)||grant.scope!==freeBusyScope||grant.scopeConfirmed!==true||typeof grant.refresh!=='string'||!/^[!-~]{1,5000}$/.test(grant.refresh))return null;
   const account=entry(grant.email,{access:'',refresh:grant.refresh,until:0},grant.identity,false,grant.providerIdentity);if(!accounts.has(account.id)&&accounts.size>=20)return null;accounts.set(account.id,account);return {email:account.email,source:source(account),authorized:false};
  },
  forget(id){return accounts.delete(id)},
  async resolveSource(input,{signal}={}){
   if(!exact(input,['accountId','identity','generation'])||!digest(input.accountId)||!digest(input.identity)||!digest(input.generation))throw fail('Öffnen Sie die Verfügbarkeitsabfrage erneut.','freebusy-source');
   const expected=Object.freeze({...input}),account=accounts.get(expected.accountId);
   const current=(fresh=true)=>{
    if(signal?.aborted)throw Object.assign(fail('Prüfung abgebrochen.'),{name:'AbortError'});
    if(!account||accounts.get(expected.accountId)!==account||account.identity!==expected.identity||account.generation!==expected.generation||!account.eligible||fresh&&!account.authorized)throw fail('Die Verfügbarkeitsverbindung wurde geändert.','freebusy-source');return true;
   };
   current(false);const accessToken=await access(account);current();const generation=account.generation;
   return Object.freeze({source:source(account),providerIdentity:account.providerIdentity,accessToken,assertCurrent(){current();if(account.generation!==generation)throw fail('Die Verbindung wurde geändert.','freebusy-source');return true}});
  }
 });
}
