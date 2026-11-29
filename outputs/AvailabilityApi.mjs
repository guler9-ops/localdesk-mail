import {createHash} from 'node:crypto';
import {canonicalGoogleAttendeeEmail} from './GoogleOperationJournal.mjs';
export const availabilityApiNames=['google_availability_sources','google_availability_query','caldav_availability_sources','caldav_availability_query'];
const object=value=>!!value&&typeof value==='object'&&!Array.isArray(value)&&Object.getPrototypeOf(value)===Object.prototype;
const exact=(value,keys)=>object(value)&&Object.keys(value).every(key=>keys.includes(key));
const hex=value=>typeof value==='string'&&/^[a-f0-9]{64}$/.test(value);
const uuid=value=>typeof value==='string'&&/^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/.test(value);
const error=(message='Dieser Verfügbarkeitszugriff ist nicht aktuell freigegeben.',status=403)=>Object.assign(new Error(message),{status});
const key=(source,provider)=>JSON.stringify([source.accountId,source.identity,...(provider==='caldav'?[source.organizer]:[])]);
const sourceKey=source=>JSON.stringify([source.accountId,source.identity]);
export function validAvailabilitySources(value,provider){
 return ['google','caldav'].includes(provider)&&Array.isArray(value)&&value.length<=50&&value.every(source=>exact(source,provider==='google'?['accountId','identity']:['accountId','identity','organizer'])&&
  (provider==='google'?hex(source.accountId):uuid(source.accountId))&&hex(source.identity)&&(provider==='google'||canonicalGoogleAttendeeEmail(source.organizer)===source.organizer))&&new Set(value.map(sourceKey)).size===value.length;
}
export const validAvailabilityClientFields=value=>(value.availabilityGoogleSources===undefined||validAvailabilitySources(value.availabilityGoogleSources,'google'))&&(value.availabilityDavSources===undefined||validAvailabilitySources(value.availabilityDavSources,'caldav'));
export const availabilityApiPrincipal=id=>{if(!uuid(id))throw error('Verfügbarkeit benötigt einen verwalteten API-Zugang.');return createHash('sha256').update(JSON.stringify(['availability-api-owner-v1','managed',id])).digest('hex')};
const fields={google:'availabilityGoogleSources',caldav:'availabilityDavSources'};
const validSource=(value,provider)=>exact(value,['accountId','identity','generation'])&&(provider==='google'?hex(value.accountId):uuid(value.accountId))&&hex(value.identity)&&hex(value.generation);
const publicSource=value=>Object.fromEntries(['accountId','identity','generation'].map(key=>[key,value[key]]));
export function validateAvailabilityQuery(input,provider){
 if(!exact(input,['source','timeMin','timeMax','timeZone','attendees'])||!validSource(input.source,provider))throw error('Wählen Sie eine aktuelle ausdrücklich freigegebene Verfügbarkeitsquelle.',400);
 const instant=value=>{
  if(typeof value!=='string'||value.length>40||!/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.000)?(?:Z|[+-]\d\d:\d\d)$/.test(value))throw error('Wählen Sie einen gültigen Zeitraum mit Zeitzone.',400);
  const stamp=Date.parse(value);if(!Number.isFinite(stamp))throw error('Wählen Sie einen gültigen Zeitraum.',400);
  const offset=value.endsWith('Z')?0:(value.at(-6)==='-'?-1:1)*(Number(value.slice(-5,-3))*60+Number(value.slice(-2)));
  if(Math.abs(offset)>14*60||Number(value.slice(-2))>59&&!value.endsWith('Z'))throw error('Die Zeitabweichung ist ungültig.',400);
  const wall=new Date(stamp+offset*60000).toISOString().slice(0,19);if(wall!==value.slice(0,19))throw error('Der angegebene Zeitpunkt existiert nicht.',400);
  return new Date(stamp).toISOString();
 };
 const timeMin=instant(input.timeMin),timeMax=instant(input.timeMax);
 if(Date.parse(timeMax)<=Date.parse(timeMin)||Date.parse(timeMax)-Date.parse(timeMin)>31*86400000)throw error('Wählen Sie einen Zeitraum größer null und höchstens 31 Tage.',400);
 try{if(typeof input.timeZone!=='string'||input.timeZone.length>100)throw Error();new Intl.DateTimeFormat('de-DE',{timeZone:input.timeZone}).format()}catch{throw error('Wählen Sie eine gültige IANA-Zeitzone.',400)}
 if(!Array.isArray(input.attendees)||input.attendees.length<1||input.attendees.length>50)throw error('Wählen Sie 1 bis 50 einzelne Teilnehmeradressen.',400);
 const attendees=input.attendees.map(canonicalGoogleAttendeeEmail);if(attendees.some(value=>!value)||new Set(attendees.map(value=>value.toLowerCase())).size!==attendees.length)throw error('Teilnehmeradressen müssen gültig und eindeutig sein. Gruppen werden nicht aufgelöst.',400);
 return {...structuredClone(input),timeMin,timeMax,attendees};
}
function publicResult(value,input){
 if(!object(value)||!validSource(value.source,input.source.accountId.includes('-')?'caldav':'google')||JSON.stringify(publicSource(value.source))!==JSON.stringify(publicSource(input.source))||Date.parse(value.timeMin)!==Date.parse(input.timeMin)||Date.parse(value.timeMax)!==Date.parse(input.timeMax)||value.timeZone!==input.timeZone||!Number.isFinite(value.queriedAt)||!Array.isArray(value.attendees)||value.attendees.length!==input.attendees.length)throw error('Keine vollständig gebundene Verfügbarkeitsantwort erhalten.',502);
 let count=0;const attendees=value.attendees.map((row,index)=>{
  if(!object(row)||row.id!==input.attendees[index]||!['known','unknown'].includes(row.status))throw error('Keine gültige Teilnehmerantwort erhalten.',502);
  if(row.status==='unknown')return {id:row.id,status:'unknown'};
  if(!Array.isArray(row.busy)||row.busy.length>2000)throw error('Ungültige Belegungszeiten erhalten.',502);
  const busy=row.busy.map(period=>{if(!object(period)||typeof period.start!=='string'||typeof period.end!=='string'||!Number.isFinite(Date.parse(period.start))||!Number.isFinite(Date.parse(period.end))||Date.parse(period.start)<Date.parse(input.timeMin)||Date.parse(period.end)>Date.parse(input.timeMax)||Date.parse(period.end)<=Date.parse(period.start)||++count>4000)throw error('Ungültige Belegungszeiten erhalten.',502);return {start:new Date(period.start).toISOString(),end:new Date(period.end).toISOString()}});
  return {id:row.id,status:'known',busy};
 });
 const result={source:publicSource(input.source),timeMin:input.timeMin,timeMax:input.timeMax,timeZone:input.timeZone,attendees,complete:attendees.every(row=>row.status==='known'),queriedAt:value.queriedAt};
 if(Buffer.byteLength(JSON.stringify(result))>450000)throw error('Die Verfügbarkeitsantwort ist zu groß. Wählen Sie weniger Personen oder einen kürzeren Zeitraum.',413);return result;
}

// All context comes from server-owned job/client services; never trust caller
// owner, session, clientScope, discovery receipts or provider URLs.
export function createAvailabilityApiOwner({lookupJob,currentClient,clientSession,google,dav,now=Date.now}={}){
 if(![lookupJob,currentClient,clientSession].every(fn=>typeof fn==='function')||!google?.accounts||!google?.queryForApi||!dav?.list||!dav?.discover||!dav?.query||typeof dav.releaseReceipt!=='function')throw error('Die Verfügbarkeits-API ist nicht vollständig eingerichtet.',503);
 const active=new Map();
 const validDecision=decision=>!(!exact(decision,['v','enabled','revision','actions','googleSources','davSources'])||decision.v!==1||decision.enabled!==true||!uuid(decision.revision)||!validAvailabilitySources(decision.googleSources,'google')||!validAvailabilitySources(decision.davSources,'caldav')||!Array.isArray(decision.actions)||decision.actions.some(action=>!availabilityApiNames.includes(action))||new Set(decision.actions).size!==decision.actions.length);
 function actor(id){
  const job=lookupJob(id),client=job&&currentClient(job.client?.id);
  if(!/^[a-f0-9]{32}$/.test(id||'')||!job||job.id!==id||!job.claimed||!availabilityApiNames.includes(job.action)||!client||client!==job.client||client.paused||!client.actions?.includes(job.action)||!hex(job.availabilityClaimSession)||clientSession(client)!==job.availabilityClaimSession||!job.response?.once||job.response.destroyed||job.response.writableEnded||!validAvailabilityClientFields(client))throw error();
  return {job,client,session:job.availabilityClaimSession,principal:availabilityApiPrincipal(client.id)};
 }
 const original=Object.freeze({
  invalidate(){for(const row of active.values())row.controller.abort();active.clear()},
  async execute(jobId,decision,signal){
   const initial=actor(jobId);
   if(!validDecision(decision))throw error('Speichern Sie die Verfügbarkeitsfreigaben erneut.');
   const approval=structuredClone(decision),stamp=JSON.stringify(approval),input=structuredClone(initial.job.input??{}),original=JSON.stringify(input),provider=initial.job.action.startsWith('google_')?'google':'caldav',scopeField=fields[provider];
   if(active.has(jobId)){const prior=active.get(jobId);if(prior.stamp!==stamp||prior.session!==initial.session)throw error();return prior.promise}
   const controller=new AbortController(),abort=()=>controller.abort();if(signal?.aborted)abort();else signal?.addEventListener('abort',abort,{once:true});initial.job.response.once('close',abort);const timer=setTimeout(abort,50000);timer.unref?.();
   const state={controller,stamp,session:initial.session,promise:null};active.set(jobId,state);
   const current=()=>{controller.signal.throwIfAborted();if(active.get(jobId)!==state)throw error();const latest=actor(jobId);if(latest.job!==initial.job||latest.session!==initial.session||latest.principal!==initial.principal||JSON.stringify(latest.job.input??{})!==original||!approval.actions.includes(initial.job.action))throw error();return latest};
   const allowed=()=>{const {client}=current();const global=provider==='google'?approval.googleSources:approval.davSources;return global.filter(source=>(client[scopeField]||[]).some(other=>key(source,provider)===key(other,provider)))};
   const authorize=()=>{current();if(!allowed().length)throw error('Keine gemeinsam freigegebene Verfügbarkeitsquelle.');return true};
   const run=async()=>{
    const scopes=allowed();if(!scopes.length)throw error('Keine gemeinsam freigegebene Verfügbarkeitsquelle.');
    if(initial.job.action.endsWith('_sources')){
     if(!exact(input,[])||Object.keys(input).length)throw error('Die Quellenliste akzeptiert keine Zusatzparameter.',400);
     const rows=provider==='google'?(await google.accounts()).accounts:(await dav.list(initial.principal,controller.signal,authorize)).sources;current();authorize();
     if(!Array.isArray(rows)||rows.length>20)throw error('Keine gültige Quellenliste erhalten.',502);
     const items=[];
     for(const row of rows){
      if(!validSource(row.source,provider)||provider==='google'&&row.needsReconnect)continue;
      const grant=allowed().find(scope=>sourceKey(scope)===sourceKey(row.source));if(!grant)continue;
      const label=provider==='google'?row.email:row.name;
      items.push({source:publicSource(row.source),label:typeof label==='string'?label.slice(0,300):'Verfügbarkeitsquelle',...(provider==='google'?{requiresFreshCheck:row.authorized!==true}:{organizer:grant.organizer,requiresFreshCheck:true})});
     }
     return {items};
    }
    const query=validateAvailabilityQuery(input,provider),grant=scopes.find(scope=>sourceKey(scope)===sourceKey(query.source));if(!grant)throw error('Diese Verfügbarkeitsquelle ist nicht gemeinsam freigegeben.');
    const queryPolicy=()=>{authorize();if(!allowed().some(scope=>key(scope,provider)===key(grant,provider)))throw error();return true};
    let result;
    if(provider==='google')result=await google.queryForApi(query,initial.principal,controller.signal,queryPolicy);
    else{
     const proof=await dav.discover({source:query.source},initial.principal,controller.signal,queryPolicy);
     try{queryPolicy();if(!Array.isArray(proof.organizers)||!proof.organizers.includes(grant.organizer))throw error('Der Anbieter hat die freigegebene eigene Absenderadresse nicht mehr bestätigt.');
      result=await dav.query({...query,receipt:proof.receipt,organizer:grant.organizer},initial.principal,controller.signal,queryPolicy);
     }finally{dav.releaseReceipt(proof.receipt,initial.principal)}
    }
    queryPolicy();if(!Number.isFinite(result.queriedAt)||result.queriedAt>now()+5000||result.queriedAt<now()-300000)throw error('Die Verfügbarkeitsantwort ist veraltet.',502);return publicResult(result,query);
   };
   state.promise=run();try{return await state.promise}finally{clearTimeout(timer);signal?.removeEventListener('abort',abort);initial.job.response.removeListener?.('close',abort);if(active.get(jobId)===state)active.delete(jobId)}
  }
 });

 // A completed provider answer is not authority to publish after client/policy changes.
 const receipts=new Map(),attempted=new WeakSet();let policy=null,epoch=0;
 const grantShape=client=>JSON.stringify({actions:client.actions,google:client.availabilityGoogleSources,dav:client.availabilityDavSources});
 const prune=()=>{const stamp=now();for(const[id,row]of receipts)if(stamp<row.createdAt||stamp>row.expiresAt)receipts.delete(id)};
 function facts(id){const current=actor(id);return {...current,input:JSON.stringify(current.job.input??{}),grants:grantShape(current.client),action:current.job.action,response:current.job.response}}
 function assertFacts(row){const latest=actor(row.id);if(latest.job!==row.job||latest.client!==row.client||latest.session!==row.session||latest.principal!==row.principal||latest.job.action!==row.action||latest.job.response!==row.response||JSON.stringify(latest.job.input??{})!==row.input||grantShape(latest.client)!==row.grants||row.epoch!==epoch||row.policy!==policy)throw error();return latest}
 function remember(row,result){assertFacts(row);if(row.signal?.aborted)throw error();prune();if(!receipts.has(row.id)&&receipts.size>=128)throw error('Zu viele noch nicht abgeschlossene Verfügbarkeitsaufträge.',503);const serialized=JSON.stringify(result);if(Buffer.byteLength(serialized)>500000)throw error('Das Verfügbarkeitsergebnis ist zu groß.',413);const createdAt=now();receipts.set(row.id,{...row,result:serialized,createdAt,expiresAt:createdAt+60000})}
 return Object.freeze({
  invalidate(){epoch++;policy=null;receipts.clear();original.invalidate()},
  async execute(jobId,decision,signal){
   prune();const initial=facts(jobId);if(!receipts.has(jobId)&&receipts.size>=128)throw error('Zu viele noch nicht abgeschlossene Verfügbarkeitsaufträge.',503);
   if(validDecision(decision)){const next=JSON.stringify(decision);if(policy!==null&&policy!==next){epoch++;receipts.clear();original.invalidate()}policy=next}
   const row={...initial,id:jobId,epoch,policy,signal};attempted.add(initial.job);
   try{const result=await original.execute(jobId,decision,signal);remember(row,{id:jobId,ok:true,value:result});return result}
   catch(cause){try{remember(row,{id:jobId,ok:false,error:String(cause.message||'Verfügbarkeitsauftrag abgelehnt.')})}catch{}throw cause}
  },
  consumeCompletion(jobId,result){
   prune();const current=actor(jobId),receipt=receipts.get(jobId);
   if(!receipt){if(attempted.has(current.job)||result?.id!==jobId||result?.ok!==false||active.has(jobId))throw error();attempted.add(current.job);return {id:jobId,ok:false,error:'Der Verfügbarkeitsauftrag wurde vor einem Anbieterabruf abgelehnt.'}}
   assertFacts(receipt);if(result?.id!==jobId||JSON.stringify(result)!==receipt.result)throw error();receipts.delete(jobId);return structuredClone(result);
  }
 });
}
