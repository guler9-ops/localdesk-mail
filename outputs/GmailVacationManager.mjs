import {createHash,randomBytes} from 'node:crypto';
import {digest,exact,fail} from './VacationWire.mjs';
import {createGmailVacation} from './GmailVacation.mjs';
const clone=value=>structuredClone(value),hash=value=>createHash('sha256').update(value).digest('hex');
const purpose='outlook-gmail-vacation-v1',idFor=email=>hash(purpose+':'+email.toLowerCase());
const same=(a,b)=>JSON.stringify(a)===JSON.stringify(b);
function validGrant(grant){return exact(grant,['purpose','clientBinding','email','identity','providerIdentity','scopeConfirmed','refresh'])&&grant.purpose===purpose&&digest(grant.clientBinding)&&typeof grant.email==='string'&&grant.email.length<=254&&/^[^\s@<>]+@[^\s@<>]+\.[^\s@<>]+$/.test(grant.email)&&digest(grant.identity)&&digest(grant.providerIdentity)&&grant.scopeConfirmed===true&&typeof grant.refresh==='string'&&/^[!-~]{1,5000}$/.test(grant.refresh)}
function validate(rows){if(!Array.isArray(rows)||rows.length>20)throw fail('Die gespeicherten Abwesenheitskonten sind beschädigt.','vacation-vault');const ids=new Set();for(const row of rows){if(!exact(row,['id','email','grant'])||!validGrant(row.grant)||row.email!==row.grant.email||row.id!==idFor(row.email)||ids.has(row.id))throw fail('Die gespeicherten Abwesenheitskonten sind beschädigt.','vacation-vault');ids.add(row.id)}return clone(rows)}
export function gmailVacationManager({oauth,vault,journal,http=fetch,owner,now=Date.now}){
 if(!digest(owner))throw fail('Die lokale App ist nicht bestätigt.','vacation-owner');
 let loaded=false,raw=[],tail=Promise.resolve();const revisions=new Map(),sessions=new Map();
 const serial=action=>{const result=tail.then(action);tail=result.catch(()=>{});return result};
 const rotate=id=>revisions.set(id,randomBytes(32).toString('hex'));
 const account=id=>oauth?.list().find(row=>row.source.accountId===id);
 function rows(){const live=oauth?.list()||[],ids=new Set([...raw.map(row=>row.id),...live.map(row=>row.source.accountId)]);return [...ids].map(id=>{const current=account(id),saved=raw.find(row=>row.id===id);if(!revisions.has(id))rotate(id);return {id,email:current?.email||saved.email,source:current?.source||null,authorized:current?.authorized===true,needsReconnect:!current||current.needsReconnect===true,remembered:!!saved,revision:revisions.get(id)}})}
 async function restore(){if(loaded)return;if(vault){const value=await vault.read();raw=validate(value??[]);for(const row of raw)oauth?.resume(row.grant)}loaded=true}
 async function persist(next){if(same(raw,next))return;if(!vault?.compareAndSwap)throw fail('Der Schlüsselbund ist nicht verfügbar. Verbinden Sie das Konto nur für diese Sitzung.','vacation-vault');const result=await vault.compareAndSwap(clone(raw),clone(next));if(result!==undefined&&result!==true&&result?.ok!==true)throw fail('Die gespeicherten Konten wurden in einem anderen Fenster geändert. Laden Sie sie neu.','vacation-vault-conflict');raw=clone(next)}
 function binding(input){if(!exact(input,['id','revision'])||!digest(input.id)||!digest(input.revision)||!rows().some(row=>row.id===input.id&&row.revision===input.revision))throw fail('Diese Kontoverbindung wurde geändert. Öffnen Sie die Kontoliste erneut.','vacation-source');return input.id}
 function session(state){if(typeof state!=='string'||!/^[A-Za-z0-9_-]{43}$/.test(state)||!sessions.has(state))throw fail('Diese Google-Anmeldung ist nicht verfügbar.','vacation-auth');return sessions.get(state)}
 const core=oauth?createGmailVacation({resolveSource:oauth.resolveSource,journal,http,now}):null;
 const available=()=>{if(!oauth)throw fail('Richten Sie zuerst die Google-Anmeldung in der lokalen App ein.','vacation-config')};
 function publicSession(item){return {state:item.phase,...(item.receipt?{receipt:clone(item.receipt)}:{}),...(item.error?{error:item.error}: {})}}
 return Object.freeze({
  async accounts(){return serial(async()=>{await restore();return {accounts:rows(),available:!!oauth,vault:!!vault?.compareAndSwap}})},
  async start(input){return serial(async()=>{await restore();available();if(!exact(input,['email','allowVacationManagement','remember'])||typeof input.remember!=='boolean')throw fail('Prüfen Sie die separate Google-Freigabe.','vacation-settings');if(input.remember&&!vault?.compareAndSwap)throw fail('Der Schlüsselbund ist nicht verfügbar.','vacation-vault');const id=idFor(String(input.email));if(!rows().some(row=>row.id===id)&&rows().length>=20)throw fail('Es sind bereits 20 Abwesenheitskonten eingerichtet.');for(const item of sessions.values())if(item.email.toLowerCase()===String(input.email).toLowerCase()&&['saving','finishing'].includes(item.phase))throw fail('Die vorige Anmeldung wird noch abgeschlossen.','vacation-busy');for(const [state,item]of sessions)if(item.createdAt+900000<now()&&!['saving','finishing'].includes(item.phase))sessions.delete(state);if(sessions.size>=50)throw fail('Schließen Sie zuerst eine offene Google-Anmeldung ab.');const url=oauth.start(input.email,input),state=new URL(url).searchParams.get('state');for(const item of sessions.values())if(item.email.toLowerCase()===input.email.toLowerCase()&&item.phase==='pending')item.phase='cancelled';sessions.set(state,{email:input.email,remember:input.remember,revision:revisions.get(id),createdAt:now(),phase:'pending'});return {url,state}})},
  ownsState:state=>sessions.has(state),
  async finish(query){const state=query.get('state'),item=session(state);if(item.promise)return item.promise;if(item.phase!=='pending')throw fail('Diese Google-Anmeldung ist abgeschlossen.','vacation-auth');item.phase='finishing';item.promise=(async()=>{let proposal;try{proposal=await oauth.finish(query,{deferActivation:true});return await serial(async()=>{const info=oauth.provisional(proposal),id=info.source.accountId;if(revisions.get(id)!==item.revision)throw fail('Das Abwesenheitskonto wurde inzwischen geändert.','vacation-source');const next=raw.filter(row=>row.id!==id);if(item.remember)next.push({id,email:info.email,grant:info.grant});if(next.length>20)throw fail('Es sind zu viele gespeicherte Abwesenheitskonten eingerichtet.');oauth.beginCommit(proposal);item.phase='saving';await persist(next);const result=oauth.commit(proposal);rotate(id);item.receipt={...result,id,remembered:item.remember,revision:revisions.get(id)};item.phase='completed';return clone(item.receipt)})}catch(error){if(proposal)oauth.discard(proposal);item.phase=item.phase==='cancelled'?'cancelled':'failed';item.error=error.message;throw error}})();return item.promise},
  async authStatus({state}){return publicSession(session(state))},
  async cancelAuth({state}){const item=session(state);if(item.phase==='pending'||item.phase==='finishing'){if(oauth.cancel(state)){item.phase='cancelled';if(item.promise)await item.promise.catch(()=>{})}}return publicSession(item)},
  async forget(input){return serial(async()=>{await restore();const id=binding(input);await persist(raw.filter(row=>row.id!==id));oauth?.forget(id);revisions.delete(id);return {forgotten:true}})},
  async unremember(input){return serial(async()=>{await restore();const id=binding(input);await persist(raw.filter(row=>row.id!==id));rotate(id);return {accounts:rows()}})},
  async reload(){return serial(async()=>{const value=validate(vault?await vault.read()??[]:[]);for(const row of raw){oauth?.forget(row.id);rotate(row.id)}raw=value;for(const row of raw){oauth?.resume(row.grant);rotate(row.id)}loaded=true;return {accounts:rows(),available:!!oauth,vault:!!vault?.compareAndSwap}})},
  async read(source,signal){await serial(restore);available();return core.read(source,owner,signal)},
  async prepare(input,signal){await serial(restore);available();return core.prepare(input,owner,signal)},
  async confirm(input,signal){await serial(restore);available();return core.confirm(input,owner,signal)},
  async status(input,signal){await serial(restore);available();return core.status(input,owner,signal)},
  async pending(){await serial(restore);return core?core.pending(owner):{items:[]}},
  async recover(input,signal){await serial(restore);available();return core.recover(input,owner,signal)},
  async clarify(input,signal){await serial(restore);available();return core.clarify(input,owner,signal)},
  async cancel(input){await serial(restore);available();return core.cancel(input,owner)}
 });
}
