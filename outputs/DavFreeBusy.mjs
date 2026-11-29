import {randomBytes} from 'node:crypto';
import {execFile} from 'node:child_process';
import {fileURLToPath} from 'node:url';
import {canonicalGoogleAttendeeEmail} from './GoogleOperationJournal.mjs';
const helper=fileURLToPath(new URL('./Outlook-DAV-FreeBusy.py',import.meta.url));
const plain=value=>!!value&&typeof value==='object'&&!Array.isArray(value)&&Object.getPrototypeOf(value)===Object.prototype;
const exact=(value,keys)=>plain(value)&&Object.keys(value).every(key=>keys.includes(key));
const hex=value=>typeof value==='string'&&/^[0-9a-f]{64}$/.test(value);
const id=value=>typeof value==='string'&&/^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i.test(value);
const fail=(message,code='dav-freebusy-source',status=409)=>Object.assign(new Error(message),{code,status});
const sourceValid=value=>exact(value,['accountId','identity','generation'])&&id(value.accountId)&&hex(value.identity)&&hex(value.generation);
const same=(a,b)=>a&&b&&['accountId','identity','generation'].every(key=>a[key]===b[key]);
const messages={unsupported:'Dieser Kalenderanbieter hat keine geeignete Teilnehmer-Verfügbarkeitsabfrage bestätigt. Teilnehmer bleiben unbekannt.',
 privilege:'Der Kalenderanbieter hat kein Recht für Teilnehmer-Verfügbarkeiten bestätigt. Teilnehmer bleiben unbekannt.',
 auth:'Die DAV-Anmeldung wurde abgelehnt. Prüfen Sie die Verbindung und das App-Passwort.',
 certificate:'Das Zertifikat des Kalenderanbieters konnte nicht geprüft werden.',
 redirect:'Der Kalenderanbieter leitet die Anfrage um. Die Verfügbarkeit wurde nicht abgerufen.',
 origin:'Die gemeldete Verfügbarkeitsadresse gehört zu einer anderen Serveradresse. Sie wurde nicht aufgerufen.',
 rate:'Der Kalenderanbieter hat weitere Abfragen vorerst begrenzt. Teilnehmer bleiben unbekannt.',
 limit:'Die Verfügbarkeitsantwort ist zu groß. Wählen Sie weniger Teilnehmer oder einen kürzeren Zeitraum.',
 unknown:'Der Ausgang der Verfügbarkeitsabfrage ist unklar. Es erfolgt keine automatische Wiederholung. Teilnehmer bleiben unbekannt.',
 runtime:'Der DAV-Verfügbarkeitstransport konnte nicht gestartet werden.',
 response:'Der Kalenderanbieter hat keine sicher prüfbare Verfügbarkeit geliefert. Teilnehmer bleiben unbekannt.',
 connection:'Die Verbindung zum Kalenderanbieter ist fehlgeschlagen. Teilnehmer bleiben unbekannt.'};

export function requestDavFreeBusy(request,signal){
 return new Promise((resolve,reject)=>{
  signal?.throwIfAborted();
  const child=execFile(process.env.OUTLOOK_PYTHON||'python3',['-B',helper],{timeout:35000,maxBuffer:1_000_000,encoding:'buffer',signal},(error,stdout)=>{
   if(error){reject(fail(error.code==='ENOENT'?messages.runtime:request.action==='query'?messages.unknown:messages.connection,'dav-freebusy-transport',503));return}
   try{const bytes=Buffer.from(stdout);if(bytes.subarray(0,3).equals(Buffer.from([239,187,191])))throw Error();const data=JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(bytes));if(!plain(data))throw Error();resolve(data)}catch{reject(fail(messages.response,'dav-freebusy-response',422))}
  });
  child.stdin.on('error',()=>{});child.stdin.end(JSON.stringify(request));
 });
}

function unwrap(response){
 if(!plain(response)||response.ok!==true){const code=Object.hasOwn(messages,response?.code)?response.code:'response';throw fail(messages[code],'dav-freebusy-'+code,422)}
 return response;
}
function instant(value){
 if(typeof value!=='string'||!/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.000)?Z$/.test(value))throw fail('Wählen Sie einen gültigen UTC-Zeitraum.','dav-freebusy-range',400);
 const date=new Date(value);if(!Number.isFinite(date.getTime())||date.toISOString().replace('.000Z','Z')!==value.replace('.000Z','Z'))throw fail('Wählen Sie einen gültigen UTC-Zeitraum.','dav-freebusy-range',400);
 return date.toISOString().replace('.000Z','Z');
}
export function createDavFreeBusy({accounts,run=requestDavFreeBusy,now=Date.now}={}){
 if(typeof accounts?.withReadAccount!=='function')throw fail('Die DAV-Leseverbindung fehlt.','dav-freebusy-config',503);
 const generations=new WeakMap(),receipts=new Map();
 const generation=config=>{if(!generations.has(config))generations.set(config,randomBytes(32).toString('hex'));return generations.get(config)};
 const cleanup=()=>{for(const [key,row] of receipts)if(row.expires<=now())receipts.delete(key)};
 const currentError=()=>fail('Diese Kalenderverbindung wurde geändert. Wählen Sie sie erneut und prüfen Sie die Verfügbarkeit.');
 const policy=authorize=>{if(typeof authorize!=='function'||authorize()!==true)throw fail('Der API-Verfügbarkeitszugriff wurde entzogen.','dav-freebusy-policy',403)};
 async function withSource(source,operation,authorize=()=>true){
  policy(authorize);
  if(!sourceValid(source))throw currentError();
  const response=await accounts.withReadAccount(source.accountId,async(config,binding)=>{
   const assertCurrent=()=>{policy(authorize);if(!binding.isCurrent()||generation(config)!==source.generation)throw currentError()};
   assertCurrent();const value=await operation(config,assertCurrent);assertCurrent();return {status:200,result:{value}};
  },{sourceIdentityDigest:source.identity});
  policy(authorize);if(response?.status!==200)throw currentError();return response.result.value;
 }
 function receipt(input,owner){
  cleanup();if(!hex(owner)||!hex(input?.receipt)||!sourceValid(input.source))throw currentError();
  const row=receipts.get(input.receipt);if(!row||row.owner!==owner||!same(row.source,input.source))throw fail('Die Verfügbarkeitsprüfung ist abgelaufen. Prüfen Sie diese Verbindung erneut.');return row;
 }
 return Object.freeze({
  // Server-internal API cleanup, never a paired/public route. Other principals'
  // manual discovery receipts cannot be removed by an API operation.
  releaseReceipt(key,owner){const row=hex(key)&&hex(owner)?receipts.get(key):null;if(row?.owner===owner)receipts.delete(key)},
  async list(owner,signal,authorize=()=>true){
   policy(authorize);
   if(!hex(owner))throw currentError();const response=await accounts.list();signal?.throwIfAborted();policy(authorize);
   if(response?.status!==200||response.result?.vault?.error)throw fail('Die DAV-Verbindungen konnten nicht sicher gelesen werden.','dav-freebusy-config',503);
   const sources=[];
   for(const row of response.result.accounts.filter(row=>row.kind==='caldav')){
    signal?.throwIfAborted();policy(authorize);const resolved=await accounts.withReadAccount(row.id,async(config,binding)=>{
     if(!binding.isCurrent())throw currentError();return {status:200,result:{source:{accountId:row.id,identity:binding.sourceIdentityDigest,generation:generation(config)},name:row.name}};
    },{sourceIdentityDigest:row.stableIdentityDigest});
    signal?.throwIfAborted();policy(authorize);if(resolved.status===200)sources.push(resolved.result);
   }
   return {sources};
  },
  async discover(input,owner,signal,authorize=()=>true){
   if(!hex(owner)||!exact(input,['source']))throw currentError();cleanup();if(receipts.size>=50)throw fail('Es sind bereits viele Verbindungsprüfungen offen. Versuchen Sie es in wenigen Minuten erneut.');
   return withSource(input.source,async(config,assertCurrent)=>{
    signal?.throwIfAborted();assertCurrent();const data=unwrap(await run({action:'discover',config},signal));signal?.throwIfAborted();assertCurrent();
    if(!exact(data,['ok','principal','outbox','organizers'])||!Array.isArray(data.organizers)||!data.organizers.length||data.organizers.length>20||data.organizers.some(value=>canonicalGoogleAttendeeEmail(value)!==value)||new Set(data.organizers).size!==data.organizers.length)throw fail(messages.response,'dav-freebusy-response',422);
    for(const value of [data.principal,data.outbox]){let url,base;try{url=new URL(value);base=new URL(config.url)}catch{throw fail(messages.response)}if(url.protocol!=='https:'||url.origin!==base.origin||url.username||url.password||url.search||url.hash)throw fail(messages.origin)}
    const key=randomBytes(32).toString('hex'),expires=now()+300000;receipts.set(key,{owner,source:structuredClone(input.source),organizers:data.organizers,outbox:data.outbox,expires});
    return {source:input.source,receipt:key,organizers:data.organizers,expiresAt:expires};
   },authorize);
  },
  async verify(input,owner,signal,authorize=()=>true){
   if(!exact(input,['source','receipt']))throw currentError();receipt(input,owner);
   return withSource(input.source,async()=>{signal?.throwIfAborted();return {source:input.source,current:true}},authorize);
  },
  async query(input,owner,signal,authorize=()=>true){
   if(!exact(input,['source','receipt','organizer','timeMin','timeMax','timeZone','attendees']))throw currentError();const row=receipt(input,owner);
   if(!row.organizers.includes(input.organizer))throw currentError();const timeMin=instant(input.timeMin),timeMax=instant(input.timeMax);
   if(Date.parse(timeMax)<=Date.parse(timeMin)||Date.parse(timeMax)-Date.parse(timeMin)>31*86400000)throw fail('Wählen Sie einen Zeitraum von höchstens 31 Tagen.','dav-freebusy-range',400);
   try{if(typeof input.timeZone!=='string'||input.timeZone.length>100)throw Error();new Intl.DateTimeFormat('de-DE',{timeZone:input.timeZone}).format()}catch{throw fail('Wählen Sie eine gültige Zeitzone.','dav-freebusy-range',400)}
   if(!Array.isArray(input.attendees)||input.attendees.length<1||input.attendees.length>50)throw fail('Wählen Sie 1 bis 50 einzelne Teilnehmeradressen.','dav-freebusy-attendees',400);
   const attendees=input.attendees.map(canonicalGoogleAttendeeEmail);if(attendees.some(value=>!value)||new Set(attendees.map(value=>value.toLowerCase())).size!==attendees.length)throw fail('Prüfen Sie die Teilnehmeradressen. Gruppen werden nicht aufgelöst.','dav-freebusy-attendees',400);
   return withSource(input.source,async(config,assertCurrent)=>{
    signal?.throwIfAborted();assertCurrent();receipt(input,owner);
    const data=unwrap(await run({action:'query',config,query:{outbox:row.outbox,organizer:input.organizer,start:timeMin,end:timeMax,attendees}},signal));signal?.throwIfAborted();assertCurrent();receipt(input,owner);
    if(!exact(data,['ok','attendees'])||!Array.isArray(data.attendees)||data.attendees.length!==attendees.length)throw fail(messages.response);
    let intervals=0;const results=attendees.map((address,index)=>{
     const result=data.attendees[index];if(!exact(result,['id','status','busy'])||result.id!==address||!['known','unknown'].includes(result.status)||!Array.isArray(result.busy)||result.busy.length>2000||result.status==='unknown'&&result.busy.length)throw fail(messages.response);
     const busy=result.busy.map(period=>{if(!exact(period,['start','end']))throw fail(messages.response);const start=instant(period.start),end=instant(period.end);if(start<timeMin||end>timeMax||end<=start)throw fail(messages.response);if(++intervals>4000)throw fail(messages.limit);return {start,end}});
     return {id:address,status:result.status,...(result.status==='known'?{busy}:{reason:'providerUnconfirmed'})};
    });
    return {source:input.source,timeMin,timeMax,timeZone:input.timeZone,attendees:results,complete:results.every(row=>row.status==='known'),queriedAt:now()};
   },authorize);
  }
 });
}
