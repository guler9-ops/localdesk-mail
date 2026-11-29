import {randomBytes} from 'node:crypto';
import {fastmailOAuth} from './FastmailOAuth.mjs';
import {fastmailSessionVault} from './FastmailSessionVault.mjs';

const fields=['id','provider','generation','identity'];
const hex=/^[a-f0-9]{64}$/;
const sourceOf=account=>Object.fromEntries(fields.map(key=>[key,account[key]]));
const error=(code,message)=>Object.assign(new Error(message),{code});
export function fastmailProvider(config,{vault,http,now=Date.now}={}){
 const memory=fastmailSessionVault(),temporary=fastmailOAuth(config,{vault:memory,http,now});if(!temporary)return null;
 const persistent=vault?fastmailOAuth(config,{vault,http,now}):null;
 const instance=randomBytes(32).toString('hex'),pending=new Map();let disposed=false;
 const active=()=>{if(disposed)throw error('session-ended','Diese Fastmail-Sitzung ist beendet. Melden Sie sich erneut an.')};
 function target(source){
  active();
  if(source?.storage==='session'){
   if(Object.keys(source).some(key=>![...fields,'storage','instance'].includes(key))||source.instance!==instance||!hex.test(source.instance))throw error('source-stale','Diese vorübergehende Fastmail-Verbindung ist nicht mehr verfügbar. Wählen Sie ein neu angemeldetes Konto ausdrücklich aus.');
   return {core:temporary,source:sourceOf(source),session:true};
  }
  if(!source||Object.keys(source).some(key=>!fields.includes(key))||!persistent)throw error('source-stale','Diese gespeicherte Fastmail-Verbindung ist nicht verfügbar.');
  return {core:persistent,source:sourceOf(source),session:false};
 }
 const external=(value,session)=>value?{...value,...(session?{storage:'session',instance}:{})}:value;
 const recordFor=(state,owner)=>{active();const record=pending.get(state);if(!record||record.expires<now()||owner!==undefined&&record.owner!==owner)throw error('state-invalid','Diese Fastmail-Anmeldung ist nicht mehr offen.');return record};
 return Object.freeze({
  availability(){return {...temporary.availability(),persistentAvailable:!!persistent,sessionAvailable:true}},
  referenceOwner(){return temporary.referenceOwner()},
  async start(address,{owner,send=false,remember=true,source}={}){
   active();if(typeof remember!=='boolean')throw error('input','Wählen Sie die Speicherdauer ausdrücklich aus.');
   const core=remember?persistent:temporary;if(!core)throw error('scope-unavailable','Die gespeicherte Fastmail-Anmeldung benötigt den macOS-Schlüsselbund. Wählen Sie die Nutzung nur für diese Sitzung.');
   let previous;if(source)previous=target(source);
   const started=await core.start(address,{owner,send,...(source?{expectedIdentity:source.identity}:{}),...(previous?.core===core?{source:previous.source}:{})});
   if(disposed){core.cancel(started.state,{owner});throw error('session-ended','Diese Fastmail-Sitzung ist beendet.')}
   for(const [state,item]of pending)if(item.expires<now())pending.delete(state);
   pending.set(started.state,{core,session:!remember,owner,expires:started.expires,expectedIdentity:source?.identity});return started;
  },
  async callback(callback,{signal}={}){
   active();let url;try{url=new URL(callback)}catch{throw error('callback-invalid','Der Fastmail-Rücksprung ist ungültig.')}
   if(url.origin+url.pathname!==new URL(config.callbackUrl).origin+new URL(config.callbackUrl).pathname||url.searchParams.getAll('state').length!==1)throw error('callback-invalid','Der Fastmail-Rücksprung ist ungültig.');
   const record=recordFor(url.searchParams.get('state'));
   const result=await record.core.callback(callback,{signal});active();
   if(result.outcome==='completed'&&record.expectedIdentity&&record.expectedIdentity!==result.account.identity){
    record.rejected=true;try{await record.core.forget(sourceOf(result.account))}catch{}
    throw error('identity-denied','Die neue Fastmail-Anmeldung gehört nicht zur bisherigen Kontoinhaberin oder Appkonfiguration. Die bestehende Verbindung bleibt erhalten.');
   }
   return {...result,...(result.account?{account:external(result.account,record.session)}:{})};
  },
  async status(state,{owner}={}){const record=recordFor(state,owner);if(record.rejected)return {outcome:'rejected'};const result=await record.core.status(state,{owner});active();return {...result,...(result.account?{account:external(result.account,record.session)}:{})}},
  cancel(state,{owner}={}){const record=recordFor(state,owner);const result=record.core.cancel(state,{owner});return {...result,...(result.account?{account:external(result.account,record.session)}:{})}},
  async resolve(source,options){
   const selected=target(source),context=await selected.core.resolve(selected.source,options);active();
   return Object.freeze({...context,source:Object.freeze(external(context.source,selected.session)),async assertCurrent(){target(source);await context.assertCurrent();active();return true}});
  },
  async beginInstall(source){const selected=target(source);return selected.session?null:selected.core.beginInstall(selected.source)},
  async settleInstall(ticket,options){if(ticket)return persistent.settleInstall(ticket,options)},
  async cleanupPreview(options){active();if(!persistent)throw error('vault-unavailable','Die gespeicherten Fastmail-Freigaben sind hier nicht verfügbar.');return persistent.cleanupPreview(options)},
  async cleanupRemove(selected,options){active();if(!persistent)throw error('vault-unavailable','Die gespeicherten Fastmail-Freigaben sind hier nicht verfügbar.');return persistent.cleanupRemove(selected,options)},
  async retire(source,options){const selected=target(source);return selected.core.retire(selected.source,{...options,volatile:selected.session})},
  async describe(source){const selected=target(source);return external(await selected.core.describe(selected.source),selected.session)},
  async forget(source){const selected=target(source);return selected.core.forget(selected.source)},
  async list(){
   active();const session=(await temporary.list()).map(account=>external(account,true));
   if(!persistent)return session;
   try{return [...await persistent.list(),...session]}catch{return session}
  },
  dispose(){
   if(disposed)return;disposed=true;
   for(const [state,record]of pending)if(record.session)try{record.core.cancel(state,{owner:record.owner})}catch{}
   pending.clear();memory.dispose();
  }
 });
}
