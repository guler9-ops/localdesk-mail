import * as fs from 'node:fs/promises';
import {constants} from 'node:fs';
import {dirname,isAbsolute} from 'node:path';
import {createHash,randomUUID} from 'node:crypto';
import {normalizeTelegramInboxUpdates} from './Outlook-Kanaele.mjs';

const maxBytes=16*1024*1024,maxRecords=10000;
const object=value=>!!value&&typeof value==='object'&&!Array.isArray(value);
const exact=(value,keys)=>object(value)&&Object.keys(value).length===keys.length&&keys.every(key=>Object.hasOwn(value,key));
const botId=value=>typeof value==='string'&&/^[1-9]\d{0,27}$/.test(value);
const updateId=value=>Number.isSafeInteger(value)&&value>0&&value<Number.MAX_SAFE_INTEGER;
const stamp=value=>typeof value==='string'&&Number.isFinite(Date.parse(value))&&new Date(value).toISOString()===value;
const clone=value=>JSON.parse(JSON.stringify(value));
const canonical=value=>JSON.stringify(value,(_key,item)=>object(item)?Object.fromEntries(Object.keys(item).sort().map(key=>[key,item[key]])):item);
const digest=value=>createHash('sha256').update(canonical(value)).digest('hex');
const recordKey=record=>JSON.stringify([record.bot,record.id]);
const owned=info=>typeof process.getuid!=='function'||info.uid===process.getuid();
function jsonValue(value,depth=0){
 if(depth>64)return false;
 if(value===null||typeof value==='string'||typeof value==='boolean')return true;
 if(typeof value==='number')return Number.isFinite(value);
 if(Array.isArray(value))return value.every(item=>jsonValue(item,depth+1));
 return object(value)&&Object.values(value).every(item=>jsonValue(item,depth+1));
}
function validRaw(update){return object(update)&&updateId(update.update_id)&&jsonValue(update)&&Buffer.byteLength(JSON.stringify(update))<=1024*1024}
const emptyState=()=>{const revision=randomUUID();return {version:1,revision,configRevision:revision,enabled:false,bot:null,cursor:null,records:[]}};
function validateState(value){
 if(!exact(value,['version','revision','configRevision','enabled','bot','cursor','records'])||value.version!==1||
  !['revision','configRevision'].every(key=>typeof value[key]==='string'&&/^[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}$/.test(value[key]))||typeof value.enabled!=='boolean'||
  value.bot!==null&&!botId(value.bot)||value.enabled&&!value.bot||
  value.cursor!==null&&(!exact(value.cursor,['bot','through','next'])||value.cursor.bot!==value.bot||!updateId(value.cursor.through)||value.cursor.next!==value.cursor.through+1)||
  !Array.isArray(value.records)||value.records.length>maxRecords||!value.records.every(record=>exact(record,['bot','id','receivedAt','update'])&&
   botId(record.bot)&&updateId(record.id)&&stamp(record.receivedAt)&&validRaw(record.update)&&record.update.update_id===record.id)||
  new Set(value.records.map(recordKey)).size!==value.records.length||
  value.cursor&&!value.records.some(record=>record.bot===value.cursor.bot&&record.id===value.cursor.through)||Buffer.byteLength(JSON.stringify(value))>maxBytes)
  throw new Error('Der Telegram-Gerätespeicher enthält ungültige Daten oder überschreitet seine Grenze. Es wird nichts bestätigt.');
 return value;
}
export function telegramPrivateStore(file,{io=fs}={}){
 if(typeof file!=='string'||!isAbsolute(file))throw new Error('Für Telegram fehlt ein privater Gerätespeicher.');
 return {
  async read(){
   let info;try{info=await io.lstat(file)}catch(error){if(error.code==='ENOENT')return null;throw error}
   if(!info.isFile()||info.isSymbolicLink()||!owned(info)||info.mode&0o077||info.size>maxBytes)throw new Error('Ungültiger privater Telegram-Gerätespeicher.');
   const parent=await io.lstat(dirname(file));if(!parent.isDirectory()||parent.isSymbolicLink()||!owned(parent)||parent.mode&0o077)throw new Error('Der Telegram-Gerätespeicher benötigt ein privates Verzeichnis.');
   const handle=await io.open(file,constants.O_RDONLY|constants.O_NOFOLLOW);
   try{
    const opened=await handle.stat();if(opened.ino!==info.ino||opened.dev!==info.dev||opened.size>maxBytes)throw new Error();
    const bytes=await handle.readFile();
    if(bytes.length>maxBytes)throw new Error();
    return validateState(JSON.parse(new TextDecoder('utf-8',{fatal:true,ignoreBOM:true}).decode(bytes)));
   }finally{await handle.close()}
  },
  async remove({previousRevision}={}){
   const previous=await this.read();if((previous?.revision??null)!==previousRevision)throw new Error('Der Telegram-Gerätespeicher wurde inzwischen geändert.');
   if(!previous)return;
   await io.unlink(file);
   const folder=await io.open(dirname(file),constants.O_RDONLY);try{await folder.sync()}finally{await folder.close()}
  },
  async write(state,{previousRevision}={}){
   if(previousRevision!==undefined){const previous=await this.read();if((previous?.revision??null)!==previousRevision)throw new Error('Der Telegram-Gerätespeicher wurde außerhalb dieser Instanz geändert.');}
   validateState(state);const directory=dirname(file),temporary=file+'.'+randomUUID()+'.tmp';
   await io.mkdir(directory,{recursive:true,mode:0o700});
   const parent=await io.lstat(directory);if(!parent.isDirectory()||parent.isSymbolicLink()||!owned(parent)||parent.mode&0o077)throw new Error('Für Telegram wird ein privates Verzeichnis benötigt.');
   let handle;
   try{
    handle=await io.open(temporary,constants.O_CREAT|constants.O_EXCL|constants.O_WRONLY|constants.O_NOFOLLOW,0o600);
    await handle.writeFile(JSON.stringify(state));await handle.sync();await handle.close();handle=null;
    await io.rename(temporary,file);
    const folder=await io.open(directory,constants.O_RDONLY);try{await folder.sync()}finally{await folder.close()}
   }finally{if(handle)await handle.close().catch(()=>{});await io.unlink(temporary).catch(()=>{})}
  }
 };
}

export function telegramSync({file='',reader,store=file?telegramPrivateStore(file):null,clock=Date.now,
 schedule=(callback,delay)=>{const timer=setInterval(callback,delay);timer.unref?.();return ()=>clearInterval(timer)}}={}){
 let state=null,loaded=false,persistedRevision=null,fault='',warning='',tail=Promise.resolve(),running=null,controller=null,generation=0,stopTimer=null,runtimeStopped=false,storagePaused=false,retryAt=0;
 const serial=task=>{const next=tail.then(task);tail=next.catch(()=>{});return next};
 async function load(){
  if(!store)throw new Error('Die Gerätesynchronisation benötigt den privaten Speicher der Mac-App oder eine ausdrücklich konfigurierte Serverdatei.');
  if(fault)throw new Error(fault);
  if(!loaded){
   try{const existing=await store.read();state=validateState(existing||emptyState());persistedRevision=existing?.revision??null;loaded=true}
   catch{fault='Der Telegram-Gerätespeicher konnte nicht sicher gelesen werden. Es wird nichts bestätigt. Prüfen Sie die lokale Datei und starten Sie Outlook Lokal danach erneut.';throw new Error(fault)}
  }
  return state;
 }
 async function save(next){
  validateState(next);
  try{await store.write(next,{previousRevision:persistedRevision});state=next;persistedRevision=next.revision;loaded=true}
  catch{loaded=false;storagePaused=true;warning='Der Telegram-Eingang konnte nicht sicher gespeichert werden. Es wird kein höherer Offset gesendet. Bereits gesicherte Updates bleiben im Gerätespeicher. Nach der Speicherprüfung können Sie „Jetzt abgleichen“ wählen.';throw new Error(warning);}
 }
 function view(current){
  const entries=new Map();
  for(const record of current.records)for(const entry of normalizeTelegramInboxUpdates([record.update],record.bot)){
   const key=JSON.stringify([entry.bot,entry.chatId,entry.messageId]),previous=entries.get(key);
   if(!previous||entry.changedAt>previous.changedAt||entry.changedAt===previous.changedAt&&entry.updateId>previous.updateId)entries.set(key,entry);
  }
  return [...entries.values()].sort((a,b)=>Date.parse(b.changedAt)-Date.parse(a.changedAt)||b.updateId-a.updateId||canonical(a).localeCompare(canonical(b)));
 }
 function summary(current){return {available:!!store,enabled:current.enabled,bot:current.bot,revision:current.revision,configRevision:current.configRevision,running:!!running,
  storedUpdates:current.records.length,storedMessages:view(current).length,bots:[...new Set(current.records.map(record=>record.bot))],storedThroughUpdateId:current.cursor?.through??null,
  ...(runtimeStopped&&current.enabled?{stoppedLocally:true}:{}),...(warning?{paused:true,message:warning}:{})}}
 async function status(){
  try{return summary(await serial(load))}
  catch(error){return {available:!!store,enabled:false,running:!!running,error:true,message:error.message}}
 }
 const fail=(error,status=400)=>({status,error:error.message});
 async function configure(input){
  if(!object(input)||Object.keys(input).some(key=>!['enabled','bot','dedicated','expectedRevision'].includes(key))||typeof input.enabled!=='boolean')return fail(new Error('Wählen Sie ausdrücklich, ob dieser Telegram-Bot hier synchronisiert werden soll.'));
  if(input.enabled&&(!botId(input.bot)||input.dedicated!==true))return fail(new Error('Bestätigen Sie, dass nur diese Outlook-Instanz den angegebenen Bot abruft.'));
  if(!input.enabled&&loaded&&input.expectedRevision===state.configRevision){generation++;runtimeStopped=true;controller?.abort()}
  return serial(async()=>{
   try{
    const current=await load();
    if(input.expectedRevision!==current.configRevision)return fail(new Error('Die Geräteeinstellung wurde inzwischen geändert. Laden Sie den Status neu.'),409);
    if(current.enabled&&input.enabled&&input.bot!==current.bot)return fail(new Error('Beenden Sie zuerst die Synchronisation des bisherigen Bots.'),409);
    generation++;controller?.abort();
    if(!input.enabled)runtimeStopped=true;
    const revision=randomUUID(),next={...current,revision,configRevision:revision,enabled:input.enabled,...(input.enabled?{bot:input.bot,cursor:input.bot===current.bot?current.cursor:null}:{})};
    await save(next);runtimeStopped=!input.enabled;storagePaused=false;retryAt=0;warning='';return {status:200,result:summary(next)};
   }catch(error){
    if(!input.enabled)warning='Die Synchronisation ist in diesem Prozess angehalten, das Speichern des Ausschaltens wurde aber nicht bestätigt. Nach einem Neustart kann die zuletzt gespeicherte Aktivierung erneut gelten. Beenden Sie die App, bis der Speicher wieder funktioniert.';
    return fail(error,503);
   }
  });
 }
 async function tick(){
  if(running)return running;
  let epoch=generation;
  const execute=async()=>{
   const initial=await serial(load);if(!initial.enabled||runtimeStopped||storagePaused||clock()<retryAt)return;
   const owner=initial.bot;epoch=generation;controller=new AbortController();
   let offset,offsetPreparedAt;
   // Always start without offset. Persisted high IDs must not discard a random new sequence after a long idle/restart.
   for(let page=0;page<3;page++){
    if(epoch!==generation||controller.signal.aborted)return;
    if(offset!==undefined&&(clock()<offsetPreparedAt||clock()-offsetPreparedAt>30000)){offset=undefined;offsetPreparedAt=undefined}
    const uncertain=message=>message+(offset===undefined?'':' Die vorherige Update-Gruppe ist auf diesem Gerät gesichert. Ihre Bestätigung bei Telegram kann bereits erfolgt sein; die nächste Runde beginnt ohne Offset.');
    let outcome;
    try{outcome=await reader({bot:owner,...(offset===undefined?{}:{offset,offsetPreparedAt}),signal:controller.signal})}
    catch(error){throw new Error(uncertain(error.message))}
    if(epoch!==generation||controller.signal.aborted)return;
    if(outcome?.status!==200)throw new Error(uncertain(outcome?.error||'Telegram hat den Abruf oder die Bestätigung nicht eindeutig bestätigt.'));
    const batch=outcome.result?.updates;
    const batchReceivedAt=clock();
    if(outcome.result?.bot!==owner||!Array.isArray(batch)||batch.length>100||!batch.every(validRaw)||new Set(batch.map(update=>update.update_id)).size!==batch.length)
     throw new Error('Telegram hat keine eindeutig zuordenbaren Updates geliefert. Es wird kein weiterer höherer Offset gesendet. Bereits gespeicherte Updates bleiben erhalten.');
    if(!batch.length){warning='';return}
    const through=Math.max(...batch.map(update=>update.update_id));
    const committed=await serial(async()=>{
     const current=await load();if(epoch!==generation||!current.enabled||current.bot!==owner)return false;
     const records=new Map(current.records.map(record=>[recordKey(record),record]));
     for(const update of batch){
      const record={bot:owner,id:update.update_id,receivedAt:new Date(clock()).toISOString(),update:clone(update)},key=recordKey(record),old=records.get(key);
      if(old&&digest(old.update)!==digest(update))throw new Error('Dieselbe Telegram-Update-ID enthält abweichende Daten. Die Synchronisation wartet auf eine Prüfung; es wird nichts weiter bestätigt.');
      if(!old)records.set(key,record);
     }
     const next={...current,revision:randomUUID(),cursor:{bot:owner,through,next:through+1},records:[...records.values()]};
     if(next.records.length>maxRecords||Buffer.byteLength(JSON.stringify(next))>maxBytes-4096){
      storagePaused=true;
      throw new Error('Der lokale Telegram-Gerätespeicher ist voll. Beenden Sie die Synchronisation, exportieren Sie den Eingang und löschen Sie alte lokale Daten. Es wird kein höherer Offset gesendet.');
     }
     await save(next);return true;
    });
    if(!committed||epoch!==generation||controller.signal.aborted)return;
    // This acknowledgement may be applied by Telegram even if its HTTP response is lost; the entire older batch is durable already.
    offset=through+1;offsetPreparedAt=batchReceivedAt;
   }
   warning='';
  };
  running=execute().catch(error=>{if(epoch===generation){warning=error.message;retryAt=clock()+30000}}).finally(()=>{running=null;controller=null});
  return running;
 }
 const chatIdValid=value=>typeof value==='string'&&/^-?[1-9]\d*$/.test(value)&&Number.isSafeInteger(Number(value))&&Math.abs(Number(value))<2**52;
 const termsFor=query=>query.toLowerCase().trim().split(/\s+/).filter(Boolean);
 const matches=(entry,terms)=>terms.every(term=>[entry.bot,entry.chatId,entry.chatName,entry.messageId,entry.threadId,entry.text].join(' ').toLowerCase().includes(term));
 async function conversations({bot='',query='',offset=0,limit=50}={}){
  if(bot&&!botId(bot)||typeof query!=='string'||query.length>200||!Number.isSafeInteger(offset)||offset<0||!Number.isSafeInteger(limit)||limit<1||limit>100)return fail(new Error('Ungültige Gesprächsauswahl.'));
  try{
   const current=await serial(load),groups=new Map(),terms=termsFor(query);
   for(const entry of view(current)){
    if(bot&&entry.bot!==bot)continue;
    const threadId=entry.threadId??0,key=JSON.stringify([entry.bot,entry.chatId,threadId]);
    let group=groups.get(key);
    if(!group){group={bot:entry.bot,chatId:entry.chatId,threadId,chatName:entry.chatName,lastChangedAt:entry.changedAt,count:0,matchedCount:0};groups.set(key,group)}
    group.count++;if(matches(entry,terms))group.matchedCount++;
   }
   const rows=[...groups.values()].filter(group=>group.matchedCount).sort((a,b)=>Date.parse(b.lastChangedAt)-Date.parse(a.lastChangedAt)||canonical(a).localeCompare(canonical(b)));
   return {status:200,result:{items:rows.slice(offset,offset+limit),offset,limit,total:rows.length,hasMore:offset+limit<rows.length}};
  }catch(error){return fail(error,503)}
 }
 async function list({bot='',query='',offset=0,limit=50,chatId='',threadId}={}){
  if(bot&&!botId(bot)||chatId&&(!bot||!chatIdValid(chatId))||typeof chatId!=='string'||threadId!==undefined&&(!chatId||!Number.isSafeInteger(threadId)||threadId<0)||typeof query!=='string'||query.length>200||!Number.isSafeInteger(offset)||offset<0||!Number.isSafeInteger(limit)||limit<1||limit>100)
   return fail(new Error('Ungültige Auswahl für den gespeicherten Telegram-Eingang.'));
  try{
   const current=await serial(load),terms=termsFor(query);
   const entries=view(current).filter(entry=>(!bot||entry.bot===bot)&&(!chatId||entry.chatId===chatId)&&(threadId===undefined||(entry.threadId??0)===threadId)&&matches(entry,terms));
   return {status:200,result:{...summary(current),items:entries.slice(offset,offset+limit).map(entry=>({...entry,version:digest(entry)})),offset,limit,total:entries.length,hasMore:offset+limit<entries.length}};
  }catch(error){return fail(error,503)}
 }
 async function entry(input){
  if(!exact(input,['bot','chatId','messageId','version'])||!botId(input.bot)||typeof input.chatId!=='string'||!Number.isSafeInteger(input.messageId)||typeof input.version!=='string')return fail(new Error('Ungültige Telegram-Antwortauswahl.'));
  try{
   const current=await serial(load),found=view(current).find(item=>item.bot===input.bot&&item.chatId===input.chatId&&item.messageId===input.messageId);
   if(!found||digest(found)!==input.version)return fail(new Error('Diese Nachricht wurde inzwischen geändert oder entfernt. Laden Sie den Eingang neu.'),409);
   return {status:200,result:clone(found)};
  }catch(error){return fail(error,503)}
 }
 async function archive(){try{const current=await serial(load);return {status:200,result:{format:'outlook-telegram-archive',version:1,exportedAt:new Date(clock()).toISOString(),records:clone(current.records)}}}catch(error){return fail(error,503)}}
 async function attachmentSource(input){
  const selected=await entry(input);if(selected.status!==200)return selected;
  try{return await serial(async()=>{
   const current=await load(),row=selected.result;
   // Entry identity must still match after the separate serialized lookup above.
   const latest=view(current).find(item=>item.bot===row.bot&&item.chatId===row.chatId&&item.messageId===row.messageId);
   if(!latest||digest(latest)!==input.version)return fail(new Error('Die Nachricht wurde inzwischen geändert. Laden Sie den Eingang neu.'),409);
   const record=current.records.find(item=>item.bot===row.bot&&item.id===row.updateId),update=record?.update;
   const message=update?.message||update?.edited_message||update?.channel_post||update?.edited_channel_post;
   if(!message||message.business_connection_id||message.direct_messages_topic||update.business_message||update.edited_business_message)
    return fail(new Error('Dieser besondere Telegram-Kontext wird nur im Roharchiv aufbewahrt. Verwenden Sie dafür Telegram.'),422);
   const items=[],add=(value,key,kind,fallback)=>{
    if(!value||typeof value!=='object'||typeof value.file_id!=='string'||!/^[-A-Za-z0-9_]{1,1024}$/.test(value.file_id)||typeof value.file_unique_id!=='string'||!/^[-A-Za-z0-9_]{1,256}$/.test(value.file_unique_id)||
     value.file_size!==undefined&&(!Number.isSafeInteger(value.file_size)||value.file_size<0))return;
    const rawName=typeof value.file_name==='string'?value.file_name:fallback;
    const name=rawName.replace(/[\x00-\x1f\x7f/\\<>:"|?*\u202a-\u202e\u2066-\u2069]/g,'_').replace(/^\.+/,'').trim().slice(0,160)||fallback;
    items.push({key,kind,name,...(value.file_size===undefined?{}:{size:value.file_size}),fileId:value.file_id,uniqueId:value.file_unique_id});
   };
   for(const [kind,label,name] of [['document','Dokument','Telegram-Datei.bin'],['video','Video','Telegram-Video.mp4'],['voice','Sprachnachricht','Telegram-Sprachnachricht.ogg'],['audio','Audio','Telegram-Audio.bin'],['sticker','Sticker','Telegram-Sticker.bin']])add(message[kind],kind,label,name);
   if(Array.isArray(message.photo)&&message.photo.length>20)return fail(new Error('Diese überlange Telegram-Fotoliste wird nicht unterstützt.'),422);
   if(Array.isArray(message.photo))message.photo.forEach((photo,index)=>add(photo,'photo:'+index,'Foto · Größe '+(index+1),'Telegram-Foto-'+(index+1)+'.jpg'));
   if(!items.length)return fail(new Error('Für diese Nachricht liegt kein unterstützter Dateianhang vor.'),422);
   return {status:200,result:{bot:row.bot,sourceVersion:digest(record),items}};
  })}catch(error){return fail(error,503)}
 }
 async function importArchive(input){
  return serial(async()=>{
   try{
    if(!exact(input,['archive','expectedRevision','preview','confirmation'])||typeof input.preview!=='boolean'||typeof input.confirmation!=='string')return fail(new Error('Ungültige Archivprüfung.'));
    const archive=input.archive;
    if(!exact(archive,['format','version','exportedAt','records'])||archive.format!=='outlook-telegram-archive'||archive.version!==1||!stamp(archive.exportedAt)||Buffer.byteLength(JSON.stringify(archive))>maxBytes)
     return fail(new Error('Diese Datei ist kein gültiges Telegram-Updatearchiv der Version 1.'));
    try{validateState({...emptyState(),records:archive.records})}catch{return fail(new Error('Das Telegram-Archiv enthält ungültige Updates, doppelte IDs oder zu viele Daten.'))}
    const current=await load();
    if(current.enabled||running)return fail(new Error('Schalten Sie die Synchronisation zuerst dauerhaft aus und warten Sie auf das Ende des Abrufs.'),409);
    if(input.expectedRevision!==current.revision)return fail(new Error('Der Geräteeingang wurde inzwischen geändert. Prüfen Sie das Archiv erneut.'),409);
    const records=new Map(current.records.map(record=>[recordKey(record),record]));let added=0;
    for(const record of archive.records){
     const key=recordKey(record),old=records.get(key);
     if(old&&digest(old.update)!==digest(record.update))return fail(new Error('Eine bereits gespeicherte Bot-/Update-ID enthält andere Daten. Der gesamte Import wurde abgelehnt.'),409);
     if(!old){records.set(key,clone(record));added++}
    }
    const next={...current,revision:randomUUID(),enabled:false,records:[...records.values()]};
    try{validateState(next);if(Buffer.byteLength(JSON.stringify(next))>maxBytes-4096)throw new Error()}catch{return fail(new Error('Das zusammengeführte Archiv überschreitet die Speichergrenze. Es wird nichts abgeschnitten oder importiert.'))}
    const confirmation=digest({revision:current.revision,archive}),details={added,duplicates:archive.records.length-added,total:next.records.length,bots:[...new Set(archive.records.map(record=>record.bot))],confirmation,revision:current.revision};
    if(input.preview)return {status:200,result:details};
    if(input.confirmation!==confirmation)return fail(new Error('Bestätigen Sie zuerst die unveränderte Archivvorschau.'),409);
    const mustSave=added>0||storagePaused;
    try{if(mustSave)await save(next)}catch{return fail(new Error('Der Import wurde nicht sicher bestätigt. Der Speicher kann noch den alten oder bereits den zusammengeführten Stand enthalten. Aktualisieren und prüfen Sie das gleiche Archiv erneut; unveränderte Updates werden nicht doppelt übernommen.'),503)}
    storagePaused=false;warning='';runtimeStopped=true;
    return {status:200,result:{...details,...summary(mustSave?next:current),imported:true}};
   }catch(error){return fail(error,503)}
  });
 }
 async function clear(input){
  return serial(async()=>{
   try{
    const current=await load();if(!exact(input,['expectedRevision'])||input.expectedRevision!==current.revision)return fail(new Error('Der Telegram-Eingang wurde inzwischen geändert. Laden Sie ihn neu.'),409);
    if(current.enabled&&!runtimeStopped||running)return fail(new Error('Beenden Sie zuerst die Synchronisation und warten Sie auf das Ende des laufenden Abrufs.'),409);
    const next=emptyState();
    try{
     if(store.remove)await store.remove({previousRevision:persistedRevision});else await store.write(next,{previousRevision:persistedRevision});
     state=next;loaded=true;persistedRevision=store.remove?null:next.revision;runtimeStopped=true;storagePaused=false;retryAt=0;warning='';
    }catch{loaded=false;storagePaused=true;warning='Das Löschen des Telegram-Geräteeingangs wurde nicht bestätigt. Aktualisieren Sie den Status.';throw new Error(warning);}
    return {status:200,result:summary(state)};
   }catch(error){return fail(error,503)}
  });
 }
 return {status,configure,list,conversations,entry,archive,attachmentSource,importArchive,clear,tick,
  async requestRun(){
   const current=await status();if(current.error||!current.enabled||runtimeStopped)return {status:409,error:current.message||(runtimeStopped?'Die Synchronisation ist lokal angehalten. Prüfen Sie die gespeicherte Einstellung.':'Aktivieren Sie zuerst den dedizierten Telegram-Syncmodus.')};
   try{
    if(storagePaused)await serial(async()=>{const latest=await load();if(!latest.enabled||runtimeStopped)throw new Error('Die Synchronisation wurde inzwischen angehalten.');await save({...latest,revision:randomUUID()})});
    storagePaused=false;retryAt=0;warning='';void tick();return {status:202,result:await status()};
   }catch(error){return fail(error,503)}
  },
  start(){if(!stopTimer)stopTimer=schedule(()=>{void tick()},2000);void tick()},
  stop(){stopTimer?.();stopTimer=null;generation++;controller?.abort()}
 };
}
