import {timingSafeEqual} from 'node:crypto';
import {whatsappHistoryPage,whatsappHistoryArchive} from './WhatsAppInboxHistory.mjs';
import {verifyWhatsAppEnvelope,whatsappMessageWindow} from './WhatsAppInboxProtocol.mjs';
const fail=(status,message)=>{throw Object.assign(Error(message),{status})};
const same=(a,b)=>typeof a==='string'&&typeof b==='string'&&Buffer.byteLength(a)===Buffer.byteLength(b)&&timingSafeEqual(Buffer.from(a),Buffer.from(b));
const publicSource=entry=>({waba:entry.waba,phone:entry.account,epoch:entry.receiver.epoch});
const validSource=source=>source&&typeof source==='object'&&!Array.isArray(source)&&Object.keys(source).sort().join(',')==='epoch,phone,waba'&&
 ['waba','phone'].every(key=>typeof source[key]==='string'&&/^[1-9]\d{0,27}$/.test(source[key]))&&typeof source.epoch==='string'&&/^[a-f0-9-]{36}$/.test(source.epoch);
const sameSource=(a,b)=>a&&b&&['waba','phone','epoch'].every(key=>a[key]===b[key]);

export function createWhatsAppInbox({resolve,journal,phones,clock=Date.now}){
 async function current(expected){
  if(expected!==undefined&&!validSource(expected))fail(409,'Die ursprüngliche WhatsApp-Empfangsquelle ist ungültig.');
  const binding=await resolve();binding.assertCurrent();
  if(!binding.entry.receiver?.enabled)fail(409,'Der WhatsApp-Empfang ist ausgeschaltet.');
  if(expected&&!sameSource(expected,publicSource(binding.entry)))fail(409,'Die ursprüngliche WhatsApp-Empfangsverbindung wurde geändert.');
  return binding;
 }
 function check(binding,signal){signal?.throwIfAborted();binding.assertCurrent()}
 function published(value,binding,signal,rows){return Object.defineProperty(value,'assertCurrent',{value:()=>{check(binding,signal);rows?.assertCurrent?.()},enumerable:false})}
 async function receive(bytes,signature,signal){
  const binding=await current();check(binding,signal);const entry=binding.entry;
  const normalized=verifyWhatsAppEnvelope(bytes,signature,{secret:entry.receiver.secret,...publicSource(entry)},clock());
  check(binding,signal);
  const receipt=await journal.ingest(normalized.messages,()=>check(binding,signal));check(binding,signal);
  // Status-only callbacks are authenticated but not claimed as delivery proof.
  return published({...receipt,statusesIgnored:normalized.statuses.length},binding,signal);
 }
 return Object.freeze({
  receive,
  async verification(params){
   const binding=await current();binding.assertCurrent();
   if(params.getAll('hub.mode').length!==1||params.getAll('hub.verify_token').length!==1||params.getAll('hub.challenge').length!==1||
    params.get('hub.mode')!=='subscribe'||!same(params.get('hub.verify_token'),binding.entry.receiver.verifyToken)||
    !/^[A-Za-z0-9_-]{1,256}$/.test(params.get('hub.challenge')||''))fail(403,'Die WhatsApp-Empfangsprüfung wurde abgelehnt.');
   return published({challenge:params.get('hub.challenge')},binding);
  },
  async list(expected,signal,options={}){
   const binding=await current(expected);check(binding,signal);const source=publicSource(binding.entry),rows=await journal.list(source);check(binding,signal);
   if(options?.cursor!==undefined||options?.limit!==undefined){
    const paged=whatsappHistoryPage(rows,source,options);return published({source,messages:paged.rows.map(row=>({
     id:row.id,recipient:row.message.recipient,timestamp:row.message.timestamp,type:row.message.type,text:row.message.text,
     conflicted:row.conflicts.length>0,readonlyReason:row.conflicts.length?'Für diese Nachrichten-ID liegen widersprüchliche Originaldaten vor.':row.message.readonlyReason,
     window:row.conflicts.length?{allowed:false}:whatsappMessageWindow(row.message,source,clock()),
    })),total:paged.page.total,limit:paged.page.limit,page:paged.page,usage:paged.usage},binding,signal,rows);
   }
   return published({source,messages:rows.slice().sort((a,b)=>b.message.timestamp-a.message.timestamp||a.id.localeCompare(b.id)).slice(0,100).map(row=>({
    id:row.id,recipient:row.message.recipient,timestamp:row.message.timestamp,type:row.message.type,text:row.message.text,
    conflicted:row.conflicts.length>0,readonlyReason:row.conflicts.length?'Für diese Nachrichten-ID liegen widersprüchliche Originaldaten vor.':row.message.readonlyReason,
    window:row.conflicts.length?{allowed:false}:whatsappMessageWindow(row.message,source,clock()),
   })),total:rows.length,limit:100},binding,signal,rows);
  },
  async exportHistory(input,signal){
   if(!validSource(input?.source))fail(409,'Wählen Sie den ursprünglichen WhatsApp-Eingang vor dem Export.');
   const binding=await current(input.source);check(binding,signal);const source=publicSource(binding.entry),rows=await journal.list(source);check(binding,signal);
   const result=whatsappHistoryArchive(rows,source,{revision:input.revision,acknowledgeExport:input.acknowledgeExport,now:clock()});
   return published(result,binding,signal,rows);
  },
  async reply(input,signal){
   if(!validSource(input?.source))fail(409,'Wählen Sie die Nachricht ausdrücklich aus ihrem ursprünglichen WhatsApp-Eingang.');
   const binding=await current(input?.source);check(binding,signal);const source=publicSource(binding.entry),rows=await journal.list(source);check(binding,signal);
   const row=rows.find(row=>row.id===input?.messageId);
   if(!row||row.conflicts.length||!row.message.recipient||row.message.recipient!==input?.recipient)fail(409,'Wählen Sie eine eindeutig belegte Nachricht mit Telefonnummer aus diesem Eingang.');
   return published({source,recipient:row.message.recipient,messageId:row.id,window:whatsappMessageWindow(row.message,source,clock())},binding,signal,rows);
  },
  async guard(input,signal,http){
   const reply=await this.reply(input,signal),binding=await current(input.source);check(binding,signal);
   if(!input.template&&!reply.window.allowed)throw Object.assign(Error(reply.window.reason),{status:409,socialAction:'whatsapp_template'});
   let after,found=false;const seen=new Set();
   for(let page=0;page<10&&!found;page++){
    check(binding,signal);const result=await phones({token:binding.entry.token,waba:binding.entry.waba,version:binding.entry.version,...(after?{after}:{})},signal,http);check(binding,signal);
    if(result.status!==200)fail(result.status||502,result.error||'Die WhatsApp-Telefonnummer konnte nicht bestätigt werden.');
    found=result.result.phones.some(row=>row.id===binding.entry.account);after=result.result.after;
    if(!after)break;if(seen.has(after))fail(502,'Die Telefonnummernliste enthält einen wiederholten Seitenzeiger.');seen.add(after);
   }
   if(!found)fail(409,'Die Telefonnummer wurde in der begrenzten Business-Konto-Prüfung nicht bestätigt. Es wurde nichts gesendet.');
   check(binding,signal);
   const fresh=await this.reply(input,signal);check(binding,signal);
   if(!input.template&&!fresh.window.allowed)throw Object.assign(Error(fresh.window.reason),{status:409,socialAction:'whatsapp_template'});
   const isTemplate=!!input.template,until=Date.parse(fresh.window.until);
   return Object.freeze({assertCurrent:()=>{
    check(binding,signal);fresh.assertCurrent();
    if(!isTemplate&&(!Number.isFinite(until)||clock()>=until||clock()<until-86400000))
     throw Object.assign(Error('Das belegte WhatsApp-Nachrichtenfenster ist vor der Übergabe abgelaufen oder nicht mehr eindeutig. Wählen Sie ausdrücklich eine freigegebene Vorlage.'),{status:409,socialAction:'whatsapp_template'});
   }});
  },
 });
}
