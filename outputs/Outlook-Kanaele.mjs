import {createMetaInboxPush} from './MetaInboxPush.mjs';
import {createHash,randomUUID} from 'node:crypto';
import {createMessengerInbox} from './MessengerInbox.mjs';
import {createWhatsAppInbox} from './WhatsAppInbox.mjs';
import {createInstagramInbox} from './InstagramInbox.mjs';

export const channelNames={telegram:'Telegram',whatsapp:'WhatsApp',facebook:'Facebook Messenger',instagram:'Instagram',linkedin:'LinkedIn'};
const validTelegramRecipient=value=>/^(?:-?\d{1,20}|@[A-Za-z0-9_]{5,32})$/.test(value);
const telegramBotAccount=entry=>entry?.url?.match(/\/bot(\d+):/)?.[1];
export function validSocialSenderLock(channel,value){
 if(!value||typeof value!=='object'||Array.isArray(value))return false;
 const numeric=value=>typeof value==='string'&&/^\d{1,28}$/.test(value);
 if(channel==='telegram')return Object.keys(value).join(',')==='bot'&&numeric(value.bot);
 if(!['whatsapp','facebook','instagram'].includes(channel)||Object.keys(value).some(key=>!['account','version','login','page','waba'].includes(key))||
  !numeric(value.account)||typeof value.version!=='string'||!/^v\d{1,2}\.\d+$/.test(value.version))return false;
 if(value.login!==undefined||value.page!==undefined)if(channel!=='instagram'||value.login!=='facebook-page'||!numeric(value.page))return false;
 return value.waba===undefined||channel==='whatsapp'&&numeric(value.waba);
}
const senderLockFor=(channel,entry)=>channel==='telegram'?{bot:telegramBotAccount(entry)}:
 {account:entry.account,version:entry.version,...(entry.login?{login:entry.login,page:entry.page}:{}),...(entry.waba?{waba:entry.waba}:{})};
const sameSenderLock=(channel,a,b)=>validSocialSenderLock(channel,a)&&validSocialSenderLock(channel,b)&&
 ['bot','account','version','login','page','waba'].every(key=>a[key]===b[key]);
function socialAuthFailure(channel,response,result){
 const code=result?.error?.code??result?.error_code;
 if(response.status===401||code===401||channel!=='telegram'&&code===190||channel==='whatsapp'&&code===0)
  return {status:403,unconfirmed:false,needsReconnect:true,error:'Der Anbieter hat den Zugang abgelehnt. Der Zugriffstoken ist abgelaufen, widerrufen oder ungültig. Verbinden Sie denselben Absender erneut; die Nachricht wird nicht automatisch gesendet.'};
 if(channel!=='telegram'&&(code===10||Number.isInteger(code)&&code>=200&&code<=299)||channel==='whatsapp'&&code===3)
  return {status:403,unconfirmed:false,needsReconnect:true,error:'Für diese Nachricht fehlt eine Anbieterberechtigung. Erneuern Sie die Freigabe beim Anbieter und verbinden Sie denselben Absender erneut. Die Identitätsprüfung allein bestätigt keine Sendeberechtigung.'};
 return null;
}

export function socialConfig(env=process.env){
 const metaVersion=env.OUTLOOK_META_GRAPH_VERSION||'';
 const version=/^v\d{1,2}\.\d+$/.test(metaVersion)?metaVersion:null;
 const numeric=value=>typeof value==='string'&&/^\d{1,28}$/.test(value);
 const meta=(id,token,host,waba)=>version&&numeric(id)&&token?
  {url:'https://'+host+'/'+version+'/'+id+'/messages',token,account:id,version,...(numeric(waba)?{waba}:{})}:null;
 const telegram=env.OUTLOOK_TELEGRAM_BOT_TOKEN;
 const linkedin=env.OUTLOOK_LINKEDIN_MEMBER_TOKEN;
 return {
  telegram:/^\d+:[\w-]+$/.test(telegram||'')?{url:'https://api.telegram.org/bot'+telegram+'/sendMessage'}:null,
  whatsapp:meta(env.OUTLOOK_WHATSAPP_PHONE_ID,env.OUTLOOK_WHATSAPP_TOKEN,'graph.facebook.com',env.OUTLOOK_WHATSAPP_WABA_ID),
  facebook:meta(env.OUTLOOK_FACEBOOK_PAGE_ID,env.OUTLOOK_FACEBOOK_PAGE_TOKEN,'graph.facebook.com'),
  instagram:meta(env.OUTLOOK_INSTAGRAM_ACCOUNT_ID,env.OUTLOOK_INSTAGRAM_TOKEN,'graph.instagram.com'),
  linkedin:env.OUTLOOK_LINKEDIN_PARTNER_SEND==='1'&&typeof linkedin==='string'&&/^[!-~]{1,4096}$/.test(linkedin)?
   {token:linkedin}:null
 };
}

export function socialStatus(config){
 return Object.entries(channelNames).map(([id,name])=>{
  const entry=config[id];
  const account=entry?.account,version=entry?.version;
  const senderLock=entry&&id!=='linkedin'?senderLockFor(id,entry):null;
  return {id,name,available:!!entry,...(validSocialSenderLock(id,senderLock)?{senderLock}:{}),...(account&&version?{account,version}:{}),...(id==='instagram'&&entry?.login==='facebook-page'?{instagramSender:instagramSenderFor(entry)}:{}),...(['facebook','instagram'].includes(id)&&entry?.receiver?{pushReceiver:{enabled:entry.receiver.enabled===true,epoch:entry.receiver.epoch}}:{}),...(id==='whatsapp'&&entry?.waba?{waba:entry.waba,receiver:{enabled:entry.receiver?.enabled===true,...(entry.receiver?{epoch:entry.receiver.epoch}:{})}}:{})};
 });
}
function channelCredentials(input){
 if(input?.login!==undefined&&(input.channel!=='instagram'||input.login!=='facebook-page'||!validConversationRecipientId(input.page)))
  throw new Error('Der Instagram-Loginmodus oder die Facebook-Seiten-ID ist ungültig.');
 const channel=input?.channel;
 if(!Object.hasOwn(channelNames,channel)||channel==='linkedin')throw new Error('Dieser Kanal kann hier nicht eingerichtet werden.');
 const token=typeof input.token==='string'?input.token.trim():'';
 if(!/^[!-~]{1,4096}$/.test(token))throw new Error('Geben Sie einen gültigen Zugangsschlüssel ein.');
 if(channel==='telegram'){
  if(!/^\d+:[\w-]+$/.test(token))throw new Error('Geben Sie den Bot-Token von BotFather ein.');
  return {channel,token};
 }
 const account=typeof input.account==='string'?input.account.trim():'';
 const version=typeof input.version==='string'?input.version.trim():'';
 if(!/^\d{1,28}$/.test(account)||!/^v\d{1,2}\.\d+$/.test(version))
  throw new Error('Geben Sie die numerische Konto-ID und die API-Version ein, zum Beispiel v27.0.');
 const waba=typeof input.waba==='string'?input.waba.trim():'';
 if((input.waba!=null&&typeof input.waba!=='string')||waba&&(channel!=='whatsapp'||!/^\d{1,28}$/.test(waba)))
  throw new Error('Geben Sie die numerische WhatsApp Business-Konto-ID ein.');
 let receiver;
 if(input.receiver!==undefined){
  const value=input.receiver;
  if(!['whatsapp','facebook','instagram'].includes(channel)||!value||Object.keys(value).sort().join(',')!=='enabled,epoch,secret,verifyToken'||typeof value.enabled!=='boolean'||
   !['secret','verifyToken'].every(key=>typeof value[key]==='string'&&/^[!-~]{16,4096}$/.test(value[key]))||typeof value.epoch!=='string'||!/^[a-f0-9-]{36}$/.test(value.epoch))throw Error('Die WhatsApp-Empfangseinstellungen sind ungültig.');
  receiver={...value};
 }
 return {channel,token,account,version,...(receiver?{receiver}:{}),...(input.login==='facebook-page'?{login:'facebook-page',page:input.page}:{}),...(waba?{waba}:{})};
}
function configuredChannel({channel,token,account,version,waba,login,page,receiver}){
 if(channel==='telegram')return {url:'https://api.telegram.org/bot'+token+'/sendMessage'};
 const host=channel==='instagram'&&login!=='facebook-page'?'graph.instagram.com':'graph.facebook.com';
 return {url:'https://'+host+'/'+version+'/'+(login==='facebook-page'?page:account)+'/messages',token,account,version,
  ...(login==='facebook-page'?{login,page}:{}),...(receiver?{receiver:{...receiver}}:{}),...(waba?{waba}:{})};
}
export function socialManager(environment=socialConfig(),vault=null,whatsappJournal=null,metaPushJournal=null){
 const entries=new Map(),remembered=new Set();
 const linkedinPreviews=new Map();
 const telegramStarts=new Map();
 const instagramPagePreviews=new Map();
 const telegramSendWaits=new Map();
 const telegramEditRequests=new Set();
 const telegramEditWaits=new Map();
 const recoveries=new Map();
 const credentialRevisions=new Map();
 const signature=entry=>createHash('sha256').update(JSON.stringify(entry)).digest('hex');
 let restored=false,restoreError='',queue=Promise.resolve();
 function run(task){
  const result=queue.then(async()=>{
   if(vault&&!restored){
    try{
     const rows=await vault.read();
     if(!Array.isArray(rows)||rows.length>4)throw new Error();
     const valid=rows.map(channelCredentials);
     for(const row of valid){entries.set(row.channel,row);remembered.add(row.channel);if(['facebook','instagram'].includes(row.channel))credentialRevisions.set(row.channel,randomUUID())}
     restored=true;restoreError='';
    }catch{restoreError='Gespeicherte Kanalzugänge konnten nicht aus dem Schlüsselbund geladen werden.'}
   }
   return task();
  });
  queue=result.catch(()=>{});
  return result;
 }
 const config=()=>({...environment,...Object.fromEntries([...entries].map(([id,entry])=>[id,configuredChannel(entry)]))});
 const list=()=>({channels:socialStatus(config()).map(item=>({...item,local:entries.has(item.id),remembered:remembered.has(item.id),...(['facebook','instagram'].includes(item.id)?{receiverSourceRevision:credentialRevisions.get(item.id)||null}:{})})),
  vault:{available:!!vault,error:restoreError}});
 const storedWithout=channel=>[...remembered].filter(id=>id!==channel).map(id=>entries.get(id));
 async function storeEntry(entry,keep){
  if(restoreError)throw new Error(restoreError);
  const meta=['facebook','instagram'].includes(entry.channel);if(meta)credentialRevisions.set(entry.channel,randomUUID());
  if(keep||remembered.has(entry.channel)){
   if(!vault)throw new Error('Der macOS-Schlüsselbund ist gerade nicht verfügbar.');
   const next=storedWithout(entry.channel);if(keep)next.push(entry);try{await vault.write(next)}catch(error){if(meta)restoreError='Die Meta-Kanaleinstellung ist unklar gespeichert; Empfang bleibt bis zum Neustart und erneuter Prüfung gesperrt.';throw error}
  }
  entries.set(entry.channel,entry);
  credentialRevisions.set(entry.channel,randomUUID());
  for(const [id,proof] of recoveries)if(proof.channel===entry.channel)recoveries.delete(id);
  if(keep)remembered.add(entry.channel);else remembered.delete(entry.channel);
 }
 function recoveryFor(channel,entry,revision){
  const now=Date.now();for(const [id,row] of recoveries)if(row.expiresAt<=now)recoveries.delete(id);
  while(recoveries.size>=16)recoveries.delete(recoveries.keys().next().value);
  const id=randomUUID(),sender=senderLockFor(channel,entry);
  recoveries.set(id,{channel,revision,signature:signature(entry),sender,expiresAt:now+300000});
  return {id,channel,sender:{...sender},remembered:remembered.has(channel),canRemember:!!vault};
 }
 async function editTelegramGuarded(input,http,caption){
  const key=JSON.stringify([input?.telegramBotId,typeof input?.recipient==='string'?input.recipient.trim():null,input?.messageId]);
  const now=Date.now();
  for(const [target,until] of telegramEditWaits)if(until<=now)telegramEditWaits.delete(target);
  if(telegramEditRequests.has(key))return {status:409,unconfirmed:false,error:'Diese Telegram-Nachricht wird gerade geändert. Warten Sie auf das Ergebnis und öffnen Sie den Verlauf erneut.'};
  if(telegramEditRequests.size>=64)return {status:429,unconfirmed:false,error:'Es laufen zu viele Telegram-Änderungsanfragen. Warten Sie auf deren Ergebnis.'};
  telegramEditRequests.add(key);
  try{
   const settings=await run(config);
   const until=telegramEditWaits.get(key),currentTime=Date.now();
   if(until>currentTime&&input?.telegramBotId===telegramBotAccount(settings.telegram)){
    const seconds=Math.ceil((until-currentTime)/1000);
    return {status:429,unconfirmed:false,telegramRetryAfterSeconds:seconds,error:'Telegram begrenzt gerade diese Änderung. Versuchen Sie es frühestens in '+seconds+' Sekunden erneut.'};
   }
   const outcome=await (caption?editTelegramCaption(settings,input,http):editTelegramText(settings,input,http));
   if(outcome.telegramRetryAfterSeconds){
    if(!telegramEditWaits.has(key)&&telegramEditWaits.size>=64)telegramEditWaits.delete(telegramEditWaits.keys().next().value);
    telegramEditWaits.set(key,Date.now()+outcome.telegramRetryAfterSeconds*1000);
   }
   return outcome;
  }
  finally{telegramEditRequests.delete(key)}
 }
 const whatsappInbox=whatsappJournal?createWhatsAppInbox({journal:whatsappJournal,
  phones:(input,signal,http)=>listWhatsAppSetupPhones(input,http||fetch,signal),
  resolve:async()=>run(()=>{
   if(restoreError)throw Object.assign(Error('Der WhatsApp-Empfang ist wegen eines Speicherfehlers angehalten. Starten Sie Outlook Lokal neu und prüfen Sie die Empfangseinrichtung.'),{status:503});
   const entry=config().whatsapp;if(!entry)throw Object.assign(Error('Verbinden Sie zuerst WhatsApp Business.'),{status:409});
   const revision=credentialRevisions.get('whatsapp'),stamp=signature(entry);
   return Object.freeze({entry:structuredClone(entry),assertCurrent:()=>{const next=config().whatsapp;
    if(restoreError)throw Object.assign(Error('Der WhatsApp-Empfang ist wegen eines unklaren Speicherstands angehalten. Starten Sie Outlook Lokal neu und prüfen Sie die Empfangseinrichtung.'),{status:503});
    if(!next||credentialRevisions.get('whatsapp')!==revision||signature(next)!==stamp)throw Object.assign(Error('Der WhatsApp-Zugang wurde geändert. Laden Sie den Eingang neu.'),{status:409})}});
  })}):null;
 const resolveMetaPush=(channel,expected)=>run(()=>{
  if(restoreError)throw Object.assign(Error('Die private Kanalkonfiguration ist unklar; Empfang angehalten.'),{status:503});const entry=config()[channel];if(!entry||expected&&!sameSenderLock(channel,expected,senderLockFor(channel,entry)))throw Object.assign(Error('Die konkrete Meta-Quelle wurde geändert.'),{status:409});
  const revision=credentialRevisions.get(channel),stamp=signature(entry);const assertCurrent=()=>{const next=config()[channel];if(restoreError||!next||credentialRevisions.get(channel)!==revision||signature(next)!==stamp)throw Object.assign(Error('Die Meta-Empfangsquelle wurde geändert oder ist nicht sicher gespeichert.'),{status:409})};return Object.freeze({channel,entry:structuredClone(entry),senderLock:senderLockFor(channel,entry),assertCurrent});
 });
 const metaPush=metaPushJournal?createMetaInboxPush({resolve:resolveMetaPush,journal:metaPushJournal}):null;
 const messengerInbox=createMessengerInbox({resolve:async expected=>run(()=>{
  const entry=config().facebook;if(!entry||!sameSenderLock('facebook',expected,senderLockFor('facebook',entry)))throw Object.assign(Error('Die ursprüngliche Facebook-Seite ist nicht mehr verbunden.'),{status:409});
  const revision=credentialRevisions.get('facebook'),stamp=signature(entry);
  return Object.freeze({entry:Object.freeze({...entry}),senderLock:Object.freeze(senderLockFor('facebook',entry)),assertCurrent:()=>{
   const current=config().facebook;if(!current||credentialRevisions.get('facebook')!==revision||signature(current)!==stamp)throw Object.assign(Error('Der Facebook-Zugang wurde geändert. Laden Sie den Eingang ausdrücklich neu.'),{status:409});
  }});
 })});
 const instagramInbox=createInstagramInbox({resolve:async expected=>run(()=>{
  const entry=config().instagram;if(!entry||!sameSenderLock('instagram',expected,senderLockFor('instagram',entry)))throw Object.assign(Error('Der ursprüngliche Instagram-Loginmodus ist nicht mehr verbunden.'),{status:409});
  const revision=credentialRevisions.get('instagram'),stamp=signature(entry);
  return Object.freeze({entry:Object.freeze({...entry}),senderLock:Object.freeze(senderLockFor('instagram',entry)),assertCurrent:()=>{
   const current=config().instagram;if(!current||credentialRevisions.get('instagram')!==revision||signature(current)!==stamp)throw Object.assign(Error('Der Instagram-Zugang oder Loginmodus wurde geändert. Rufen Sie den Eingang neu ab.'),{status:409});
  }});
 })});
 return {
  async metaPushVerification(channel,params,signal){if(!metaPush)throw Error('Der dauerhafte Meta-Eingang fehlt.');return metaPush.verification(channel,params,signal)},
  async metaPushReceive(channel,bytes,signature,signal){if(!metaPush)throw Error('Der dauerhafte Meta-Eingang fehlt.');return metaPush.receive(channel,bytes,signature,signal)},
  async metaPushInbox(channel,action,input,signal){if(!metaPush||!['list','reply'].includes(action))throw Error('Der Meta-Eingang ist nicht verfügbar.');return metaPush[action](channel,input,signal)},
  setupMetaPushReceiver(channel,input,signal){return run(async()=>{
   if(!['facebook','instagram'].includes(channel)||!input||Object.keys(input).sort().join()!=='enabled,expectedRevision,secret,senderLock,verifyToken'||typeof input.enabled!=='boolean')throw Error('Die Meta-Empfangseingabe ist ungültig.');signal?.throwIfAborted();const current=entries.get(channel);if(!current||input.expectedRevision!==credentialRevisions.get(channel)||!sameSenderLock(channel,input.senderLock,senderLockFor(channel,configuredChannel(current))))throw Error('Wählen Sie die unveränderte Meta-Verbindung.');if(!remembered.has(channel))throw Error('Speichern Sie diesen Kanal zuerst bewusst privat, damit der Eingang Neustarts übersteht.');const receiver=input.enabled?{enabled:true,secret:input.secret,verifyToken:input.verifyToken,epoch:randomUUID()}:current.receiver?{...current.receiver,enabled:false}:null;const entry=channelCredentials({...current,...(receiver?{receiver}:{})});if(input.enabled){if(!metaPushJournal)throw Error('Der private Meta-Eingang fehlt.');await metaPushJournal.list({channel,login:entry.login==='facebook-page'||channel==='facebook'?'facebook-page':'instagram-login',account:entry.account,epoch:entry.receiver.epoch})}signal?.throwIfAborted();if(entries.get(channel)!==current)throw Error('Der Zugang wurde geändert.');try{await storeEntry(entry,true)}catch{restoreError='Die Meta-Empfangseinstellung konnte nicht eindeutig gespeichert werden; Empfang angehalten.';throw Error(restoreError)}return list();
  })},
  async instagramInbox(action,input,http=fetch,signal){
   if(!['conversations','messages','reply'].includes(action))return {status:400,error:'Unbekannte Instagram-Leseaktion.'};
   try{const result=await instagramInbox[action](input,http,signal);instagramInbox.assertCurrent(result);return {status:200,result,assertCurrent:()=>instagramInbox.assertCurrent(result)}}catch(error){return {status:error.status||502,error:error.status?error.message:'Instagram konnte nicht gelesen werden. Es wurde nichts gesendet.'}}
  },
  async facebookInbox(action,input,http=fetch,signal){
   if(!['conversations','messages','reply'].includes(action))return {status:400,error:'Unbekannte Messenger-Leseaktion.'};
   try{const result=await messengerInbox[action](input,http,signal);messengerInbox.assertCurrent(result);return {status:200,result,assertCurrent:()=>messengerInbox.assertCurrent(result)}}catch(error){return {status:error.status||502,error:error.status?error.message:'Messenger konnte nicht gelesen werden. Es wurde nichts gesendet.'}}
  },
  list:()=>run(list),
  async whatsappReceive(bytes,signature,signal){if(!whatsappInbox)throw Object.assign(Error('Der private WhatsApp-Eingang ist nicht verfügbar.'),{status:503});return whatsappInbox.receive(bytes,signature,signal)},
  async whatsappVerification(params){if(!whatsappInbox)throw Object.assign(Error('Der private WhatsApp-Eingang ist nicht verfügbar.'),{status:503});return whatsappInbox.verification(params)},
  async whatsappInbox(action,input,signal){if(!whatsappInbox)throw Object.assign(Error('Der private WhatsApp-Eingang ist nicht verfügbar.'),{status:503});if(!['list','reply','export'].includes(action))throw Object.assign(Error('Unbekannte Eingangsaktion.'),{status:400});return action==='list'?whatsappInbox.list(input?.source,signal,input):action==='export'?whatsappInbox.exportHistory(input,signal):whatsappInbox.reply(input,signal)},
  setupWhatsAppReceiver(input){return run(async()=>{
   if(!input||typeof input!=='object'||Array.isArray(input)||Object.keys(input).some(key=>!['source','enabled','secret','verifyToken'].includes(key))||!input.source||Object.keys(input.source).some(key=>!['waba','phone','epoch'].includes(key)))throw Error('Die WhatsApp-Empfangseingabe ist ungültig.');
   const current=entries.get('whatsapp');if(!current||!current.waba)throw Error('Speichern Sie zuerst einen WhatsApp-Zugang mit Business-Konto-ID.');
   if(input?.source?.waba!==current.waba||input?.source?.phone!==current.account||input?.source?.epoch!==current.receiver?.epoch)throw Error('Die ausgewählte WhatsApp-Verbindung wurde geändert.');
   if(typeof input.enabled!=='boolean')throw Error('Wählen Sie Empfang ein oder aus.');
   const receiver=input.enabled?{enabled:true,secret:input.secret,verifyToken:input.verifyToken,epoch:randomUUID()}:current.receiver?{...current.receiver,enabled:false}:null;
   if(input.enabled&&!remembered.has('whatsapp'))throw Error('Speichern Sie den WhatsApp-Zugang zuerst im Schlüsselbund, damit Empfangsschlüssel und Epoche einen Neustart überstehen.');
   const entry=channelCredentials({...current,...(receiver?{receiver}:{})});if(input.enabled){if(!whatsappJournal)throw Error('Der private WhatsApp-Eingang ist nicht verfügbar.');await whatsappJournal.list({waba:entry.waba,phone:entry.account,epoch:entry.receiver.epoch})}try{await storeEntry(entry,remembered.has('whatsapp'))}catch(error){restoreError='Die Empfangseinstellungen konnten nicht eindeutig gespeichert werden. Der WhatsApp-Empfang bleibt bis zum Neustart und erneuter Prüfung angehalten.';throw Error(restoreError)}return list();
  })},
  save(input){
   return run(async()=>{
    if(Object.hasOwn(input||{},'receiver'))throw Error('Ändern Sie den Empfang ausschließlich über die eigenen Empfangseinstellungen.');
    const entry=channelCredentials(input);
    const previous=entries.get(entry.channel);
    if(entry.channel==='whatsapp'&&previous?.receiver&&previous.account===entry.account&&previous.waba===entry.waba)entry.receiver={...previous.receiver};
    let pageProof;
    if(entry.login==='facebook-page'){
     pageProof=instagramPagePreviews.get(input.confirmation);
     const digest=createHash('sha256').update(entry.token).digest('hex');
     if(!pageProof||pageProof.expiresAt<=Date.now()||pageProof.page!==entry.page||pageProof.account!==entry.account||
      pageProof.version!==entry.version||pageProof.digest!==digest)
      throw new Error('Prüfen Sie zuerst genau diese Seiten-/Instagram-Zuordnung mit den aktuellen Tokens.');
    }
    const keep=input.remember===true;
    await storeEntry(entry,keep);
    if(pageProof)instagramPagePreviews.delete(input.confirmation);
    return list();
   });
  },
  remove(channel){
   return run(async()=>{
    if(restoreError)throw new Error(restoreError);
    const meta=['facebook','instagram'].includes(channel);if(meta)credentialRevisions.set(channel,randomUUID());
    if(remembered.has(channel)){
     try{await vault.write(storedWithout(channel))}catch(error){if(meta)restoreError='Die Meta-Entfernung konnte nicht eindeutig gespeichert werden; Empfang bleibt gesperrt.';throw error}
     remembered.delete(channel);
    }
    entries.delete(channel);
    credentialRevisions.set(channel,randomUUID());
    for(const [id,proof] of recoveries)if(proof.channel===channel)recoveries.delete(id);
    return list();
   });
  },
  async send(input,http,signal){
   const {settings,revision}=await run(()=>({settings:config(),revision:credentialRevisions.get(input?.channel)}));
   const botId=input?.channel==='telegram'?telegramBotAccount(settings.telegram):null;
   const now=Date.now();
   for(const [id,until] of telegramSendWaits)if(until<=now)telegramSendWaits.delete(id);
   const until=botId&&telegramSendWaits.get(botId);
   if(until){
    const seconds=Math.ceil((until-now)/1000);
    return {status:429,telegramRetryAfterSeconds:seconds,
     error:'Telegram begrenzt den Versand für diesen Bot. Versuchen Sie es frühestens in '+seconds+' Sekunden erneut.'};
   }
   let guardedHttp=http,denied;
   if(input?.whatsappReplyContext!==undefined){
    const context=input.whatsappReplyContext;
    if(input.channel!=='whatsapp'||!context||Object.keys(context).sort().join(',')!=='messageId,recipient,source'||context.recipient!==String(input.recipient||'').replace(/^\+/,''))return {status:409,unconfirmed:false,error:'Das WhatsApp-Antwortziel wurde geändert.'};
    if(!whatsappInbox)return {status:503,unconfirmed:false,error:'Der private WhatsApp-Eingang ist nicht verfügbar.'};
    const assertOriginal=()=>{signal?.throwIfAborted();const next=config().whatsapp;if(!next||credentialRevisions.get('whatsapp')!==revision||signature(next)!==signature(settings.whatsapp))throw Object.assign(Error('Der WhatsApp-Zugang wurde während der Antwort geändert.'),{status:409})};
    const check=async()=>{assertOriginal();const guard=await whatsappInbox.guard({...context,template:input.template},signal,http);assertOriginal();return guard};
    try{await check()}catch(error){return {status:error.status||409,unconfirmed:false,error:error.message,...(error.socialAction?{socialAction:error.socialAction}:{})}}
    const transport=http||fetch;
    guardedHttp=async(url,options)=>{
     if(options?.method==='POST'&&/^https:\/\/graph\.facebook\.com\//.test(String(url))){
      try{const guard=await check();guard.assertCurrent()}catch(error){denied=error;throw error}
     }
     return transport(url,options);
    };
   }
   if(input?.channel==='whatsapp'&&input.template&&input.attachment!==undefined){
    const transport=guardedHttp||fetch;
    guardedHttp=async(url,options)=>{
     try{signal?.throwIfAborted();const current=config().whatsapp;if(restoreError||!current||credentialRevisions.get('whatsapp')!==revision||signature(current)!==signature(settings.whatsapp))throw Object.assign(Error('Der WhatsApp-Zugang wurde während des Vorlagenversands geändert. Die Nachricht wurde nicht gesendet.'),{status:409})}
     catch(error){denied=error;throw error}
     return transport(url,{...options,...(signal?{signal:options?.signal?AbortSignal.any([signal,options.signal]):signal}:{})});
    };
   }
   const outcome=await sendSocial(settings,input,guardedHttp);
   if(denied)return {status:denied.status||409,unconfirmed:false,error:denied.message,...(denied.socialAction?{socialAction:denied.socialAction}:{})};
   if(outcome.needsReconnect){
    return run(()=>{
     const channel=input.channel,old=settings[channel],current=config()[channel];
     if(!current||credentialRevisions.get(channel)!==revision||signature(current)!==signature(old))return {status:409,unconfirmed:false,socialSenderLock:senderLockFor(channel,old),error:'Der Kanalzugang wurde inzwischen geändert. Prüfen Sie den aktuellen Zugang. Dieser Versuch wird nicht automatisch wiederholt.'};
     return {...outcome,socialSenderLock:senderLockFor(channel,old),socialRecovery:recoveryFor(channel,old,revision)};
    });
   }
   if(outcome.telegramRetryAfterSeconds){
    if(!telegramSendWaits.has(botId)&&telegramSendWaits.size>=16)telegramSendWaits.delete(telegramSendWaits.keys().next().value);
    const next=Date.now()+outcome.telegramRetryAfterSeconds*1000;
    telegramSendWaits.set(botId,Math.max(telegramSendWaits.get(botId)||0,next));
   }
   return outcome;
  },
  prepareReconnect(input){
   return run(()=>{
    if(!input||Object.keys(input).some(key=>!['channel','senderLock'].includes(key)))return {status:400,error:'Ungültige Wiederverbindungsanfrage.'};
    const entry=config()[input.channel];
    if(!entry||!sameSenderLock(input.channel,input.senderLock,senderLockFor(input.channel,entry)))
     return {status:409,error:'Der ursprüngliche Absender oder Loginmodus ist nicht mehr aktiv. Es wurde nichts geändert.'};
    return {status:200,result:recoveryFor(input.channel,entry,credentialRevisions.get(input.channel))};
   });
  },
  async reconnect(input,http){
   if(!input||Object.keys(input).some(key=>!['id','channel','token','remember'].includes(key))||typeof input.id!=='string')
    return {status:400,error:'Prüfen Sie den ursprünglichen Kanalzugang erneut.'};
   const proof=await run(()=>recoveries.get(input.id));
   const valid=()=>proof&&recoveries.get(input.id)===proof&&proof.channel===input.channel&&proof.expiresAt>Date.now()&&
    credentialRevisions.get(proof.channel)===proof.revision&&config()[proof.channel]&&signature(config()[proof.channel])===proof.signature&&
    sameSenderLock(proof.channel,proof.sender,senderLockFor(proof.channel,config()[proof.channel]));
   if(!await run(valid))return {status:409,error:'Der Zugang oder die Wiederverbindungsanfrage wurde inzwischen geändert. Öffnen Sie den ursprünglichen Entwurf erneut.'};
   const sender=proof.sender;
   const entry=channelCredentials({channel:proof.channel,token:input.token,...sender});
   if(proof.channel==='telegram'&&entry.token.split(':')[0]!==sender.bot)
    return {status:409,error:'Dieser Token gehört zu einem anderen Telegram-Bot. Der ursprüngliche Absender bleibt gebunden.'};
   const checked=await checkSocialAccess(proof.channel,configuredChannel(entry),http);
   if(checked.status!==200)return checked;
   return run(async()=>{
    if(!valid())return {status:409,error:'Der Kanalzugang wurde während der Prüfung geändert. Es wurde nichts ersetzt.'};
    await storeEntry(entry,input.remember===true);recoveries.delete(input.id);
    return {status:200,result:{reconnected:true,channel:proof.channel,sender}};
   });
  },
  editTelegram:(input,http)=>editTelegramGuarded(input,http,false),
  editTelegramCaption:(input,http)=>editTelegramGuarded(input,http,true),
  prepareLinkedIn(input,now=Date.now()){
   if(!environment.linkedin)return {status:409,error:'LinkedIn-Partner-Versand ist nicht eingerichtet.'};
   const draft=linkedInMessage(input);
   if(!draft)return {status:400,error:'Geben Sie eine Person- oder Unterhaltungs-URN und einen gültigen Klartext ein.'};
   for(const [key,entry] of linkedinPreviews)if(entry.expiresAt<=now)linkedinPreviews.delete(key);
   if(linkedinPreviews.size>=16)linkedinPreviews.delete(linkedinPreviews.keys().next().value);
   const confirmation=randomUUID();
   linkedinPreviews.set(confirmation,{draft,expiresAt:now+120000});
   return {status:200,result:{confirmation}};
  },
  sendLinkedIn(input,http,now=Date.now()){
   if(!environment.linkedin)return {status:409,error:'LinkedIn-Partner-Versand ist nicht eingerichtet.'};
   const confirmation=input?.confirmation;
   if(!input||Object.keys(input).length!==1||typeof confirmation!=='string')
    return {status:400,error:'Bestätigen Sie die Nachricht zuerst in der Vorschau.'};
   const entry=linkedinPreviews.get(confirmation);
   linkedinPreviews.delete(confirmation);
   if(!entry||entry.expiresAt<=now)return {status:409,error:'Die Bestätigung ist abgelaufen oder wurde bereits verwendet. Prüfen Sie das Postfach vor einem erneuten Versuch.'};
   return sendLinkedInPartner(environment.linkedin.token,entry.draft,http);
  },
  async check(input,http){
   if(input?.login!==undefined){
    const outcome=await checkInstagramPageMapping(input,http);
    if(outcome.status===200){
     const now=Date.now();
     for(const [id,value] of instagramPagePreviews)if(value.expiresAt<=now)instagramPagePreviews.delete(id);
     if(instagramPagePreviews.size>=16)instagramPagePreviews.delete(instagramPagePreviews.keys().next().value);
     const confirmation=randomUUID();
     instagramPagePreviews.set(confirmation,{page:input.page,account:input.account,version:input.version,
      digest:createHash('sha256').update(input.pageToken).digest('hex'),expiresAt:now+600000});
     return {...outcome,result:{...outcome.result,confirmation}};
    }
    return outcome;
   }
   const channel=input?.channel;
   if(input&&Object.hasOwn(input,'recipient')){
    if(channel!=='telegram')return {status:400,error:'Die Chat-Prüfung ist für Telegram verfügbar.'};
    return checkTelegramChat((await run(config)).telegram,input.recipient,http);
   }
   const entry=input?.token?configuredChannel(channelCredentials(input)):(await run(config))[channel];
   return checkSocialAccess(channel,entry,http);
  },
  async prepareTelegramStart(http){
   const snapshot=await run(()=>({bot:config().telegram,revision:credentialRevisions.get('telegram')}));
   const bot=snapshot.bot,digest=signature(bot||null);
   const identity=await checkSocialAccess('telegram',bot,http);
   if(identity.status!==200)return identity;
   const account=telegramBotAccount(bot),username=identity.result.username;
   if(!validConversationRecipientId(account)||!username)return {status:422,error:'Telegram hat die Bot-Kennung nicht bestätigt.'};
   return run(()=>{
   if(credentialRevisions.get('telegram')!==snapshot.revision||signature(config().telegram||null)!==digest)
    return {status:409,error:'Der Telegram-Zugang wurde inzwischen geändert. Erstellen Sie einen neuen Startlink.'};
   const now=Date.now();
   for(const [code,entry] of telegramStarts)if(entry.expiresAt<=now)telegramStarts.delete(code);
   if(telegramStarts.size>=16)telegramStarts.delete(telegramStarts.keys().next().value);
   const code='outlook_'+randomUUID().replaceAll('-','');
   telegramStarts.set(code,{account,revision:snapshot.revision,digest,expiresAt:now+600000});
   return {status:200,result:{code,username}};
   });
  },
  async readTelegramInbox(input={},http){
   if(!input||typeof input!=='object'||Array.isArray(input)||Object.keys(input).some(key=>key!=='bot')||
    input.bot!==undefined&&!validConversationRecipientId(input.bot))return {status:400,error:'Ungültiger Telegram-Eingangsabruf.'};
   const snapshot=await run(()=>({bot:config().telegram,revision:credentialRevisions.get('telegram')}));
   const account=telegramBotAccount(snapshot.bot);
   if(!account)return {status:409,error:'Richten Sie zuerst den Telegram-Bot ein.'};
   if(input.bot&&input.bot!==account)return {status:409,error:'Der Telegram-Bot wurde geändert. Öffnen Sie den Eingang über die aktuelle Kanalübersicht.'};
   const digest=signature(snapshot.bot),outcome=await readTelegramInbox(snapshot.bot,account,http);
   return run(()=>credentialRevisions.get('telegram')!==snapshot.revision||signature(config().telegram||null)!==digest?
    {status:409,error:'Der Telegram-Zugang wurde während des Abrufs geändert. Es wurden keine Nachrichten übernommen.'}:outcome);
  },
  async readTelegramSync({bot:expected,offset,offsetPreparedAt,signal}={},http){
   if(!validConversationRecipientId(expected)||offset!==undefined&&(!Number.isSafeInteger(offset)||offset<1||!Number.isSafeInteger(offsetPreparedAt)))
    return {status:400,error:'Ungültige Telegram-Synchronisation.'};
   const snapshot=await run(()=>({bot:config().telegram,revision:credentialRevisions.get('telegram')}));
   const account=telegramBotAccount(snapshot.bot);
   if(account!==expected)return {status:409,error:'Der zugewiesene Telegram-Bot ist nicht mehr verbunden. Die Synchronisation bestätigt keine weiteren Updates.'};
   const digest=signature(snapshot.bot),outcome=await readTelegramInbox(snapshot.bot,account,http,{offset,offsetPreparedAt,signal,raw:true,
    isCurrent:()=>credentialRevisions.get('telegram')===snapshot.revision&&signature(config().telegram||null)===digest});
   return run(()=>credentialRevisions.get('telegram')!==snapshot.revision||signature(config().telegram||null)!==digest?
    {status:409,error:'Der Telegram-Zugang wurde während der Synchronisation geändert.'}:outcome);
  },
  async downloadTelegramFile(input,http){
   const snapshot=await run(()=>({bot:config().telegram,revision:credentialRevisions.get('telegram')}));
   if(!snapshot.bot||telegramBotAccount(snapshot.bot)!==input?.bot)return {status:409,error:'Der ursprüngliche Telegram-Bot ist nicht verbunden. Verbinden Sie denselben Bot erneut.'};
   const digest=signature(snapshot.bot),current=()=>credentialRevisions.get('telegram')===snapshot.revision&&signature(config().telegram||null)===digest;
   const outcome=await downloadTelegramAttachment(snapshot.bot,input,http,{isCurrent:current});
   return run(()=>current()?outcome:{status:409,error:'Der Telegram-Zugang wurde während des Downloads geändert. Es wurde keine Datei übernommen.'});
  },
  async findTelegramStart(input,http){
   const {code}=input||{};
   if(typeof code!=='string'||!/^outlook_[a-f0-9]{32}$/.test(code)||Object.keys(input).length!==1)
    return {status:400,error:'Erstellen Sie zuerst einen Telegram-Startlink.'};
   const bot=(await run(config)).telegram;
   const entry=telegramStarts.get(code);
   if(!entry||entry.account!==telegramBotAccount(bot)||entry.expiresAt<=Date.now()||
    entry.revision!==credentialRevisions.get('telegram')||entry.digest!==signature(bot||null))
    return {status:409,error:'Der Startlink ist abgelaufen oder der Telegram-Bot wurde gewechselt. Erstellen Sie einen neuen Link.'};
   if(entry.running)return {status:409,error:'Die Suche nach dieser Chat-ID läuft bereits.'};
   entry.running=true;
   try{
    const outcome=await findTelegramStartChat(bot,code,entry.account,http);
    return await run(()=>{
     if(telegramStarts.get(code)!==entry||entry.expiresAt<=Date.now()||entry.revision!==credentialRevisions.get('telegram')||entry.digest!==signature(config().telegram||null))
      return {status:409,error:'Der Startlink ist abgelaufen oder der Telegram-Zugang wurde geändert. Erstellen Sie einen neuen Link.'};
     if(outcome.status===200)telegramStarts.delete(code);
     return outcome;
    });
   }finally{entry.running=false}
  },
  async listRecipients(input,http){
   if(!['facebook','instagram'].includes(input?.channel)||Object.keys(input).some(key=>!['channel','account','after','instagramSender'].includes(key)))
    return {status:400,error:'Die Unterhaltungsauswahl ist für Facebook Messenger und Instagram verfügbar.'};
   const settings=await run(config);
   return listConversationRecipients(settings[input.channel],input,http);
  },
  async listWhatsAppTemplates(input,http){
   if(!input||typeof input!=='object'||Array.isArray(input)||Object.keys(input).some(key=>!['waba','phone','after'].includes(key)))
    return {status:400,error:'Ungültiger Abruf für WhatsApp-Vorlagen.'};
   return listWhatsAppTemplates((await run(config)).whatsapp,input,http);
  }
 };
}

function linkedInMessage(input){
 if(!input||typeof input!=='object'||Array.isArray(input)||Object.keys(input).some(key=>!['destination','body'].includes(key)))return null;
 const {destination,body}=input;
 if(typeof destination!=='string'||typeof body!=='string'||!body.trim()||body.length>32000||
  /[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]|<\/?[a-z][^>]*>|<!--/i.test(body))return null;
 const person=/^urn:li:person:[A-Za-z0-9_-]{1,128}$/.test(destination);
 const thread=/^urn:li:messagingThread:[A-Za-z0-9_+=\/-]{1,512}$/.test(destination);
 if(!person&&!thread)return null;
 return {body,messageType:'MEMBER_TO_MEMBER',...(person?{recipients:[destination]}:{thread:destination})};
}
async function sendLinkedInPartner(token,draft,http=fetch){
 let response;
 try{
  response=await http('https://api.linkedin.com/v2/messages',{
   method:'POST',headers:{Authorization:'Bearer '+token,'Content-Type':'application/json'},
   body:JSON.stringify(draft),redirect:'error',signal:AbortSignal.timeout(15000)
  });
 }catch{
  return {status:502,unconfirmed:true,error:'Die LinkedIn-Annahme ist unklar. Prüfen Sie das Postfach vor einem erneuten Versuch.'};
 }
 if(response.status===201)return {status:200,result:{accepted:true}};
 if(response.status===401||response.status===403)
  return {status:403,error:'LinkedIn hat das Mitgliedertoken oder die Partnerfreigabe für diese Nachricht abgelehnt.'};
 if(response.status===429)return {status:429,error:'LinkedIn begrenzt den Versand gerade. Prüfen Sie die Partner-Vorgaben.'};
 if(response.status===408||response.status>=500||response.ok)
  return {status:502,unconfirmed:true,error:'Die LinkedIn-Annahme ist unklar. Prüfen Sie das Postfach vor einem erneuten Versuch.'};
 return {status:422,error:'LinkedIn hat die Nachricht abgelehnt. Prüfen Sie Empfängerkennung und Inhalt.'};
}

const validConversationRecipientId=value=>typeof value==='string'&&/^\d{1,28}$/.test(value);
const validConversationCursor=value=>typeof value==='string'&&/^[!-~]{1,2048}$/.test(value);
function conversationCursor(paging,url,current){
 if(typeof paging?.next!=='string'||!paging.next)return '';
 let next;
 try{next=new URL(paging.next)}catch{return ''}
 if(next.origin!==url.origin||next.pathname!==url.pathname||next.username||next.password)return '';
 const after=paging.cursors?.after??next.searchParams.get('after');
 return validConversationCursor(after)&&after!==current?after:'';
}
function validWhatsAppTemplate(template){
 return !!template&&typeof template==='object'&&!Array.isArray(template)&&Object.keys(template).length===2&&
  typeof template.name==='string'&&/^[a-z0-9_]{1,512}$/.test(template.name)&&
  typeof template.language==='string'&&/^[a-z]{2,3}(?:_[A-Z]{2})?$/.test(template.language);
}
const whatsAppTemplateFields='id,name,language,status,components,parameter_format';
function describeWhatsAppTemplate(item){
 const {id,name,language,status,components,parameter_format}=item||{};
 const format=typeof parameter_format==='string'?parameter_format.toUpperCase():'POSITIONAL';
 const template={name,language};
 if(status!=='APPROVED'||!validWhatsAppTemplate(template)||!Array.isArray(components)||components.length>3)return null;
 const parts=new Map();
 for(const part of components){
  if(part?.type==='HEADER'&&['IMAGE','DOCUMENT','VIDEO'].includes(part.format)){
   if(parts.has('HEADER'))return null;
   parts.set('HEADER',{type:'header',media:part.format.toLowerCase(),slots:[]});continue;
  }
  if(!['HEADER','BODY','FOOTER'].includes(part?.type)||parts.has(part.type)||
   part.type==='HEADER'&&part.format!=='TEXT'||typeof part.text!=='string'||!part.text.trim()||part.text.length>4000)return null;
  const pattern=/\{\{([a-z_]+|[1-9]\d*)\}\}/g;
  const slots=[...part.text.matchAll(pattern)].map(match=>match[1]);
  if(/\{\{|\}\}/.test(part.text.replace(pattern,''))||
   slots.length>(part.type==='HEADER'?1:part.type==='BODY'?10:0)||
   format==='POSITIONAL'&&slots.some((slot,index)=>slot!==String(index+1))||
   format==='NAMED'&&(new Set(slots).size!==slots.length||slots.some(slot=>!/^[a-z_]+$/.test(slot))))return null;
  parts.set(part.type,{type:part.type.toLowerCase(),text:part.text,slots});
 }
 if(!parts.has('BODY'))return null;
 const ordered=['HEADER','BODY','FOOTER'].map(type=>parts.get(type)).filter(Boolean);
 const text=ordered.map(part=>part.media?(part.media==='image'?'Bild im Vorlagenkopf · lokale PNG/JPEG-Datei erforderlich':part.media==='video'?'Video im Vorlagenkopf · lokale MP4-Datei erforderlich':'PDF im Vorlagenkopf · lokale PDF-Datei erforderlich'):part.text).join('\n\n');
 const preview=text.length>4000?text.slice(0,3999)+'…':text;
 if(!ordered.some(part=>part.slots.length||part.media))return {...template,preview};
 if(!validConversationRecipientId(id)||!['POSITIONAL','NAMED'].includes(format))return null;
 const revision=createHash('sha256').update(JSON.stringify({id,template,format,parts:ordered})).digest('hex');
 return {...template,preview,definition:{id,revision,format,parts:ordered}};
}
async function validatedWhatsAppParameters(entry,template,input,http,allowEmpty=false){
 const {id,revision,values}=input||{};
 if(!entry.waba||!validConversationRecipientId(id)||typeof revision!=='string'||!/^[a-f0-9]{64}$/.test(revision)||
  !values||typeof values!=='object'||Array.isArray(values)||Object.keys(input).length!==3)
  return {status:400,error:'Wählen Sie die Vorlage mit Platzhaltern erneut aus dem WhatsApp-Katalog aus.'};
 const entries=Object.entries(values);
 if(!entries.length&&!allowEmpty||entries.length>11||entries.some(([key,value])=>!/^(?:header|body)\.(?:[a-z_]+|[1-9]\d*)$/.test(key)||
  typeof value!=='string'||!value.trim()||value.length>1024||/[\x00-\x1f\x7f]/.test(value)))
  return {status:400,error:'Füllen Sie alle Platzhalter mit gültigem Text aus.'};
 const url=new URL('https://graph.facebook.com/'+entry.version+'/'+entry.waba+'/message_templates');
 url.searchParams.set('fields',whatsAppTemplateFields);
 url.searchParams.set('status','APPROVED');
 url.searchParams.set('name',template.name);
 url.searchParams.set('language',template.language);
 url.searchParams.set('limit','20');
 let data;
 try{
  const response=await http(url.href,{method:'GET',headers:{Authorization:'Bearer '+entry.token},
   redirect:'error',signal:AbortSignal.timeout(10000)});
  data=await response.json();
  if(!response.ok||data?.error){
   const failure=socialAuthFailure('whatsapp',response,data);if(failure)return failure;
   return {status:422,error:'WhatsApp hat die Freigabe der Vorlage nicht bestätigt. Laden Sie den Katalog neu.'};
  }
 }catch{return {status:502,error:'Die Vorlage konnte vor dem Versand nicht geprüft werden. Es wurde keine Nachricht gesendet.'}}
 const row=Array.isArray(data?.data)?data.data.find(item=>item?.id===id&&item.name===template.name&&item.language===template.language):null;
 const definition=describeWhatsAppTemplate(row)?.definition;
 if(definition?.revision!==revision)
  return {status:409,error:'Die WhatsApp-Vorlage wurde geändert oder ist nicht mehr freigegeben. Laden Sie den Katalog neu.'};
 const slots=definition.parts.flatMap(part=>part.slots.map(key=>part.type+'.'+key));
 if(entries.length!==slots.length||slots.some(key=>!Object.hasOwn(values,key)))
  return {status:400,error:'Füllen Sie alle Platzhalter mit gültigem Text aus.'};
 return {mediaHeader:definition.parts.find(part=>part.media)?.media,components:definition.parts.filter(part=>part.slots.length).map(part=>({type:part.type,
  parameters:part.slots.map(key=>({type:'text',...(definition.format==='NAMED'?{parameter_name:key}:{}),text:values[part.type+'.'+key]}))
 }))};
}
async function readWhatsAppSetupJson(response){
 const reader=response.body?.getReader?.();if(!reader)throw new Error('Keine lesbare Antwort.');const parts=[];let size=0,complete=false;
 try{for(;;){const part=await reader.read();if(part.done){complete=true;break}size+=part.value.byteLength;if(size>50000)throw new Error('Antwort zu groß.');parts.push(Buffer.from(part.value))}}finally{if(!complete)await reader.cancel().catch(()=>{});reader.releaseLock()}
 const bytes=Buffer.concat(parts);if(bytes.subarray(0,3).equals(Buffer.from([239,187,191])))throw new Error('Ungültige Antwort.');return JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(bytes));
}
export async function listWhatsAppSetupPhones(input,http=fetch,externalSignal){
 if(!input||typeof input!=='object'||Array.isArray(input)||Object.keys(input).some(key=>!['token','waba','version','after'].includes(key))||!validConversationRecipientId(input.waba)||input.after!==undefined&&!validConversationCursor(input.after))return {status:400,error:'Geben Sie Token, numerische Business-Konto-ID und API-Version ein.'};
 let entry;try{entry=channelCredentials({channel:'whatsapp',token:input.token,account:input.waba,waba:input.waba,version:input.version})}catch{return {status:400,error:'Geben Sie Token, numerische Business-Konto-ID und gültige API-Version ein.'}}
 const timeout=AbortSignal.timeout(10000),signal=externalSignal?AbortSignal.any([timeout,externalSignal]):timeout;
 try{
  signal.throwIfAborted();const url=new URL('https://graph.facebook.com/'+entry.version+'/'+entry.waba+'/phone_numbers');url.searchParams.set('fields','id,display_phone_number,verified_name');url.searchParams.set('limit','20');if(input.after)url.searchParams.set('after',input.after);
  const response=await http(url.href,{method:'GET',headers:{Authorization:'Bearer '+entry.token},redirect:'error',signal});signal.throwIfAborted();
  const data=await readWhatsAppSetupJson(response);signal.throwIfAborted();
  if(!response.ok||data?.error){const failure=socialAuthFailure('whatsapp',response,data);if(failure)return {...failure,error:(response.status===401||[0,190,401].includes(data?.error?.code))?'WhatsApp hat den Token nicht bestätigt. Erneuern Sie den Zugang; es wurde nichts gespeichert oder gesendet.':'Für die Nummernauswahl fehlt eine Anbieterfreigabe. Prüfen Sie whatsapp_business_management und den Zugriff auf dieses Business-Konto.'};if(response.status===429||[4,17,613,80007,80008,130429].includes(data?.error?.code))return {status:429,error:'WhatsApp begrenzt den Abruf. Versuchen Sie es später erneut.'};return {status:502,error:'WhatsApp hat die Nummernliste abgelehnt. Prüfen Sie Business-Konto-ID und Leseberechtigung.'}}
  if(!Array.isArray(data?.data)||data.data.length>20)return {status:502,error:'WhatsApp hat keine gültige begrenzte Nummernliste geliefert.'};
  const seen=new Set(),phones=[];
  for(const row of data.data){if(!row||!validConversationRecipientId(row.id)||seen.has(row.id)||typeof row.display_phone_number!=='string'||!/^[+0-9 ().-]{7,40}$/.test(row.display_phone_number)||!/[0-9]/.test(row.display_phone_number)||row.verified_name!==undefined&&typeof row.verified_name!=='string')return {status:502,error:'Die Nummernliste enthält ungültige oder mehrdeutige Einträge. Es wurde nichts übernommen.'};seen.add(row.id);phones.push({id:row.id,phone:row.display_phone_number,name:(row.verified_name||'').replace(/[\p{Cc}\p{Cf}]/gu,'').trim().slice(0,120)})}
  const cursor=conversationCursor(data.paging,url,input.after),after=cursor.includes(entry.token)?'':cursor;return {status:200,result:{waba:entry.waba,version:entry.version,phones,...(after?{after}:{}),sendPermissionVerified:false}};
 }catch{return {status:externalSignal?.aborted?499:502,error:externalSignal?.aborted?'Nummernabruf abgebrochen. Es wurde nichts übernommen.':'Die Nummernliste konnte nicht rechtzeitig sicher gelesen werden. Es wurde nichts gespeichert oder gesendet.'}}
}
async function listWhatsAppTemplates(entry,{waba,phone,after},http=fetch){
 if((waba!==undefined&&!validConversationRecipientId(waba))||(phone!==undefined&&!validConversationRecipientId(phone))||
  (after!==undefined&&(!validConversationCursor(after)||!waba||!phone)))
  return {status:400,error:'Die Position in der WhatsApp-Vorlagenliste ist ungültig. Laden Sie die Liste neu.'};
 if(!entry?.waba)return {status:409,error:'Hinterlegen Sie im WhatsApp-Zugang zusätzlich die WhatsApp Business-Konto-ID (WABA).'};
 if(waba&&waba!==entry.waba||phone&&phone!==entry.account)
  return {status:409,error:'Der WhatsApp-Zugang hat sich geändert. Laden Sie die Vorlagen erneut.'};
 const base='https://graph.facebook.com/'+entry.version+'/'+entry.waba+'/';
 const signal=AbortSignal.timeout(10000);
 const read=async url=>{
  const response=await http(url.href,{method:'GET',headers:{Authorization:'Bearer '+entry.token},redirect:'error',signal});
  const data=await response.json();
  const code=data?.error?.code;
  if(response.ok&&!data?.error)return Array.isArray(data?.data)?{data}:{
   status:502,error:'WhatsApp hat keine lesbare Liste geliefert.'};
  const failure=socialAuthFailure('whatsapp',response,data);
  if(failure)return {...failure,error:response.status===401||[0,190,401].includes(code)?
   'WhatsApp hat den Zugang nicht bestätigt. Der Zugriffstoken ist abgelaufen, widerrufen oder ungültig. Verbinden Sie denselben WhatsApp-Absender erneut und laden Sie danach die Vorlagen neu.':
   'Für den Vorlagenabruf fehlt eine Anbieterberechtigung. Erteilen Sie whatsapp_business_management und verbinden Sie denselben WhatsApp-Absender erneut. Ihre Entwürfe bleiben erhalten.'};
  if(response.status===429||[4,17,613,80008].includes(code))
   return {status:429,error:'WhatsApp begrenzt gerade den Abruf. Versuchen Sie es später erneut.'};
  if(response.status===403)
   return {status:403,error:'Für den Vorlagenabruf benötigt der WhatsApp-Zugang die Berechtigung whatsapp_business_management.'};
  return {status:502,error:'WhatsApp hat den Abruf abgelehnt. Prüfen Sie die Konto-ID und laden Sie die Liste bei Bedarf neu.'};
 };
 try{
  const numbers=new URL(base+'phone_numbers');
  numbers.searchParams.set('fields','id');
  numbers.searchParams.set('limit','100');
  let belongs=false;
  for(let page=0;page<3&&!belongs;page++){
   const result=await read(numbers);
   if(!result.data)return result;
   belongs=result.data.data.some(item=>item?.id===entry.account);
   const cursor=conversationCursor(result.data.paging,numbers,numbers.searchParams.get('after'));
   if(!cursor)break;
   numbers.searchParams.set('after',cursor);
  }
  if(!belongs)return {status:409,error:'WhatsApp hat die konfigurierte Telefonnummer-ID in diesem Business-Konto nicht bestätigt.'};
  const url=new URL(base+'message_templates');
  url.searchParams.set('fields',whatsAppTemplateFields);
  url.searchParams.set('status','APPROVED');
  url.searchParams.set('limit','20');
  if(after)url.searchParams.set('after',after);
  const result=await read(url);
  if(!result.data)return result;
  const templates=result.data.data.slice(0,20).map(describeWhatsAppTemplate).filter(Boolean);
  const cursor=conversationCursor(result.data.paging,url,after);
  return {status:200,result:{waba:entry.waba,phone:entry.account,templates,
   ...(cursor?{after:cursor}:{}),unavailable:Math.min(result.data.data.length,20)-templates.length}};
 }catch{return {status:502,error:'WhatsApp hat die Vorlagen nicht rechtzeitig oder nicht lesbar geliefert.'}}
}
function facebookConversationPerson(thread,account){
 const people=thread?.participants?.data;
 if(!Array.isArray(people)||!people.some(person=>person?.id===account))return null;
 const external=people.filter(person=>person?.id!==account);
 return external.length===1?external[0]:null;
}
const validInstagramObjectId=id=>typeof id==='string'&&/^[A-Za-z0-9_+/:=.-]{1,512}$/.test(id)&&id!=='.'&&id!=='..';
async function instagramConversationPerson(thread,account,base,read){
 if(!validInstagramObjectId(thread?.id))return null;
 const objectUrl=(id,fields)=>{
  const url=new URL(base.href);
  url.pathname=base.pathname.replace(/\/[^/]+\/conversations$/,'/'+encodeURIComponent(id));
  url.search='';
  url.searchParams.set('fields',fields);
  return url;
 };
 try{
  const conversation=await read(objectUrl(thread.id,'messages.limit(1){id}'));
  const messageId=conversation.response.ok?conversation.data?.messages?.data?.[0]?.id:null;
  if(!validInstagramObjectId(messageId))return null;
  const message=await read(objectUrl(messageId,'from,to'));
  if(!message.response.ok||!Array.isArray(message.data?.to?.data))return null;
  const people=[message.data.from,...message.data.to.data];
  if(people.some(person=>!validConversationRecipientId(person?.id))||!people.some(person=>person.id===account))return null;
  const others=new Map(people.filter(person=>person.id!==account)
   .map(person=>[person.id,person]));
  if(others.size!==1)return null;
  const {id,username}=others.values().next().value;
  return {id,name:typeof username==='string'&&/^[A-Za-z0-9._]{1,30}$/.test(username)?'@'+username:''};
 }catch{return null}
}
function instagramSenderFor(entry){return {login:'facebook-page',page:entry.page,account:entry.account}}
export function validInstagramSender(value){
 return !!value&&typeof value==='object'&&!Array.isArray(value)&&Object.keys(value).sort().join(',')==='account,login,page'&&
  value.login==='facebook-page'&&validConversationRecipientId(value.page)&&validConversationRecipientId(value.account);
}
function sameInstagramSender(a,b){return validInstagramSender(a)&&validInstagramSender(b)&&a.page===b.page&&a.account===b.account}
async function checkInstagramPageSender(entry,http=fetch){
 try{
  const url=new URL('https://graph.facebook.com/'+entry.version+'/me');
  url.searchParams.set('fields','id,connected_instagram_account');
  const response=await http(url.href,{method:'GET',headers:{Authorization:'Bearer '+entry.token},redirect:'error',signal:AbortSignal.timeout(10000)});
  const data=await response.json();
  const authFailure=!response.ok&&socialAuthFailure('instagram',response,data);
  if(authFailure)return authFailure;
  if(!response.ok)return {status:422,error:'Facebook hat die aktuelle Seiten-/Instagram-Verknüpfung nicht bestätigt. Prüfen Sie den Seitenzugang erneut.'};
  if(data?.id!==entry.page||data?.connected_instagram_account?.id!==entry.account)
   return {status:409,error:'Die Facebook-Seite ist inzwischen mit einem anderen Instagram-Konto verknüpft. Prüfen Sie den Zugang erneut.'};
  return {status:200,result:{verified:true,instagramSender:instagramSenderFor(entry)}};
 }catch{return {status:502,error:'Die aktuelle Seiten-/Instagram-Verknüpfung konnte nicht geprüft werden. Es wurde keine Nachricht gesendet.'}}
}
function conversationReadFailure(response,data,instagram,detail=false){
 const provider=instagram?'Instagram':'Facebook',code=data?.error?.code;
 if(response.status===401||code===190)return {rank:0,status:422,error:instagram?
  'Prüfen Sie den Instagram-Zugang und hinterlegen Sie bei Bedarf ein neues Zugriffstoken.':
  'Prüfen Sie den Facebook-Seitenzugang und hinterlegen Sie bei Bedarf ein neues Seiten-Token.'};
 if(code===10||Number.isInteger(code)&&code>=200&&code<=299)return {rank:1,status:403,error:provider+' erlaubt mit diesem Zugang keinen Abruf der Unterhaltungen. Prüfen Sie die Nachrichtenberechtigungen.'};
 if(response.status===429||[4,17,613,80006].includes(code))return {rank:2,status:429,error:provider+' begrenzt gerade den Abruf. Versuchen Sie es später erneut.'};
 if(!detail&&response.status===403)return {rank:1,status:403,error:provider+' erlaubt mit diesem Zugang keinen Abruf der Unterhaltungen. Prüfen Sie die Nachrichtenberechtigungen.'};
 if(detail&&response.status>=500)return {rank:3,status:502,error:'Instagram hat die Empfänger nicht rechtzeitig oder nicht lesbar geliefert. Laden Sie die Liste erneut.'};
 return null;
}
async function listConversationRecipients(entry,{channel,account,after,instagramSender},http=fetch){
 const instagram=channel==='instagram';
 const provider=instagram?'Instagram':'Facebook';
 if(after!==undefined&&(!validConversationCursor(after)||!validConversationRecipientId(account))||
  account!==undefined&&!validConversationRecipientId(account))
  return {status:400,error:'Die Position in der Unterhaltungsliste ist ungültig. Laden Sie die Liste neu.'};
 if(!entry)return {status:409,error:instagram?'Richten Sie zuerst den Instagram-Zugang ein.':'Richten Sie zuerst den Facebook-Seitenzugang ein.'};
 if(instagram&&entry.login==='facebook-page'){
  if(!sameInstagramSender(instagramSender,instagramSenderFor(entry)))return {status:409,error:'Der Instagram-Loginmodus oder die Seite hat sich geändert. Öffnen Sie einen neuen Editor über die Kanalübersicht.'};
  const checked=await checkInstagramPageSender(entry,http);if(checked.status!==200)return checked;
 }else if(instagramSender!==undefined)return {status:409,error:'Der Instagram-Loginmodus hat sich geändert. Öffnen Sie den Editor erneut.'};
 if(account!==undefined&&account!==entry.account)
  return {status:409,error:(instagram?'Das Instagram-Konto':'Die Facebook-Seite')+' hat sich geändert. Laden Sie die Unterhaltungen erneut.'};
 const limit=instagram?5:20;
 const url=new URL('https://'+(instagram&&entry.login!=='facebook-page'?'graph.instagram.com':'graph.facebook.com')+'/'+entry.version+'/'+(entry.login==='facebook-page'?entry.page:entry.account)+'/conversations');
 url.searchParams.set('platform',instagram?'instagram':'MESSENGER');
 url.searchParams.set('fields',instagram?'id,updated_time':'participants{id,name},updated_time');
 url.searchParams.set('limit',String(limit));
 if(after)url.searchParams.set('after',after);
 const signal=AbortSignal.timeout(10000);
 let collectDetailErrors=false;
 const detailErrors=[];
 const read=async target=>{
  try{
   const response=await http(target.href,{method:'GET',headers:{Authorization:'Bearer '+entry.token},redirect:'error',signal});
   const data=await response.json();
   if(collectDetailErrors&&(!response.ok||data?.error)){
    const failure=conversationReadFailure(response,data,instagram,true);if(failure)detailErrors.push(failure);
   }
   return {response,data};
  }catch(error){
   if(collectDetailErrors)detailErrors.push({rank:3,status:502,error:'Instagram hat die Empfänger nicht rechtzeitig oder nicht lesbar geliefert. Laden Sie die Liste erneut.'});
   throw error;
  }
 };
 let response,data;
 try{
  ({response,data}=await read(url));
 }catch{return {status:502,error:provider+' hat die Unterhaltungen nicht rechtzeitig oder nicht lesbar geliefert.'}}
 if(!response.ok||data?.error){
  const code=data?.error?.code;
  const failure=conversationReadFailure(response,data,instagram);
  if(failure){const {rank,...outcome}=failure;return outcome}
  if(after&&code===100)return {status:422,error:provider+' hat die Position in der Unterhaltungsliste abgelehnt. Laden Sie die Liste neu.'};
  return {status:502,error:provider+' hat die Unterhaltungsliste nicht bereitgestellt.'};
 }
 if(!Array.isArray(data?.data))return {status:502,error:provider+' hat keine lesbare Unterhaltungsliste geliefert.'};
 const threads=data.data.slice(0,limit);
 collectDetailErrors=instagram;
 const people=await Promise.all(threads.map(thread=>instagram?instagramConversationPerson(thread,entry.account,url,read):
  facebookConversationPerson(thread,entry.account)));
 if(detailErrors.length){const {rank,...failure}=detailErrors.sort((a,b)=>a.rank-b.rank)[0];return failure}
 const recipients=new Map();
 let unavailable=0;
 for(const [index,person] of people.entries()){
  const {id,name}=person||{};
  if(!validConversationRecipientId(id)){unavailable++;continue}
  if(recipients.has(id))continue;
  const label=typeof name==='string'?name.replace(/[\x00-\x1f\x7f]+/g,' ').trim().slice(0,160):'';
  const date=threads[index]?.updated_time;
  const updated=typeof date==='string'?Date.parse(date):NaN;
  recipients.set(id,{id,...(label?{name:label}:{}),...(Number.isFinite(updated)?{updatedAt:new Date(updated).toISOString()}:{})});
 }
 const cursor=conversationCursor(data.paging,url,after);
 return {status:200,result:{account:entry.account,recipients:[...recipients.values()],...(instagram&&entry.login==='facebook-page'?{instagramSender:instagramSenderFor(entry)}:{}),
  ...(cursor?{after:cursor}:{}),...(unavailable?{unavailable}:{})}};
}

function telegramMigration(response,data,recipient){
 const id=data?.parameters?.migrate_to_chat_id;
 if(response.status!==400||data?.ok!==false||!/^-[1-9]\d{0,19}$/.test(recipient)||
  !Number.isSafeInteger(id)||id>=0||id<=-(2**52)||String(id)===recipient)return null;
 return {status:409,telegramMigratedChatId:String(id),error:'Telegram meldet, dass diese Gruppe jetzt eine Supergruppe ist. Übernehmen Sie die neue Chat-ID.'};
}
async function readTelegramInbox(bot,account,http=fetch,{offset,offsetPreparedAt,signal:parentSignal,raw=false,isCurrent}={}){
 const startedAt=Date.now();
 const timeout=AbortSignal.timeout(raw?30000:10000),signal=parentSignal?AbortSignal.any([parentSignal,timeout]):timeout;
 const parse=async response=>{
  if(!raw||!response.body?.[Symbol.asyncIterator]&&typeof response.arrayBuffer!=='function')return response.json();
  const chunks=[];let total=0;
  if(response.body?.[Symbol.asyncIterator]){
   for await(const chunk of response.body){total+=chunk.length;if(total>16*1024*1024)throw new Error();chunks.push(Buffer.from(chunk))}
  }else{const bytes=Buffer.from(await response.arrayBuffer());if(bytes.length>16*1024*1024)throw new Error();chunks.push(bytes)}
  return JSON.parse(new TextDecoder('utf-8',{fatal:true,ignoreBOM:true}).decode(Buffer.concat(chunks)));
 };
 const read=async(method,params)=>{
  const url=new URL(bot.url);url.pathname=url.pathname.replace(/\/sendMessage$/,'/'+method);
  if(params)url.search=new URLSearchParams(params).toString();
  const response=await http(url.href,{method:'GET',redirect:'error',signal}),data=await parse(response);
  if(!response.ok||data?.ok!==true){
   const auth=socialAuthFailure('telegram',response,data);if(auth)return {failure:{...auth,error:'Telegram hat den Bot-Zugang nicht bestätigt. Prüfen Sie den Bot-Token in „Soziale Kanäle“. Es wurden keine Nachrichten übernommen.'}};
   return {failure:{status:response.status===409?409:502,error:response.status===409?
    'Telegram erlaubt den Abruf gerade nicht. Möglicherweise verwendet eine andere Anwendung den Bot.':
    'Telegram hat den Nachrichteneingang nicht bereitgestellt. Versuchen Sie es später erneut.'}};
  }
  return {value:data.result};
 };
 try{
  const webhook=await read('getWebhookInfo');if(webhook.failure)return webhook.failure;
  if(typeof webhook.value?.url!=='string')throw new Error();
  if(webhook.value.url)return {status:409,error:'Für diesen Bot ist ein Telegram-Webhook eingerichtet. Outlook verändert oder entfernt ihn nicht; rufen Sie Nachrichten in der zuständigen Bot-Anwendung ab.'};
  if(raw&&(signal.aborted||Date.now()<startedAt||Date.now()-startedAt>30000||isCurrent?.()===false))
   return {status:409,error:'Der Telegram-Abruf wurde abgebrochen oder der Zugang geändert. Es wird kein Offset gesendet.'};
  if(offset!==undefined&&(signal.aborted||Date.now()<offsetPreparedAt||Date.now()-offsetPreparedAt>30000))
   return {status:409,error:'Die vorbereitete Telegram-Bestätigung ist nicht mehr aktuell. Die nächste Runde beginnt ohne Offset.'};
  // Only the separate device-owned sync manager may pass an offset. Never change allowed_updates.
  const updates=await read('getUpdates',{limit:'100',timeout:raw?'20':'0',...(offset===undefined?{}:{offset:String(offset)})});if(updates.failure)return updates.failure;
  if(raw&&(signal.aborted||Date.now()<startedAt||Date.now()-startedAt>30000))
   return {status:409,error:'Die Telegram-Antwort ist nicht mehr aktuell. Die nächste Runde beginnt ohne Offset.'};
  if(!Array.isArray(updates.value)||updates.value.length>100)throw new Error();
  const entries=normalizeTelegramInboxUpdates(updates.value,account);
  return {status:200,result:{bot:account,entries,...(raw?{updates:updates.value}:{}),updateCount:updates.value.length,unsupported:updates.value.length-entries.length,backlog:updates.value.length===100}};
 }catch{return {status:502,error:'Telegram hat die Nachrichten nicht rechtzeitig oder nicht lesbar geliefert.'}}
}
async function downloadTelegramAttachment(bot,{file,signal:parentSignal}={},http=fetch,{isCurrent}={}){
 const maximum=20_000_000;
 if(!file||typeof file.fileId!=='string'||!/^[-A-Za-z0-9_]{1,1024}$/.test(file.fileId)||typeof file.uniqueId!=='string'||!/^[-A-Za-z0-9_]{1,256}$/.test(file.uniqueId)||
  file.size!==undefined&&(!Number.isSafeInteger(file.size)||file.size<0||file.size>maximum))return {status:413,error:'Telegram-Dateien können hier bis höchstens 20 MB heruntergeladen werden.'};
 const signal=parentSignal?AbortSignal.any([parentSignal,AbortSignal.timeout(30000)]):AbortSignal.timeout(30000),responses=[];
 const check=()=>{if(signal.aborted||isCurrent?.()===false)throw new Error()};
 async function read(response,limit){
  const length=response.headers?.get('content-length');
  if(length!==null&&length!==undefined&&(!/^\d+$/.test(length)||Number(length)>limit))throw new Error();
  if(!response.body?.getReader)throw new Error();
  const reader=response.body.getReader(),parts=[];let size=0,complete=false;
  try{
   while(true){check();const chunk=await reader.read();check();if(chunk.done){complete=true;break}size+=chunk.value.byteLength;if(size>limit)throw new Error();parts.push(Buffer.from(chunk.value))}
   if(length!==null&&length!==undefined&&Number(length)!==size)throw new Error();
   return Buffer.concat(parts,size);
  }finally{if(!complete)await reader.cancel().catch(()=>{});reader.releaseLock()}
 }
 try{
  check();const infoUrl=new URL(bot.url);infoUrl.pathname=infoUrl.pathname.replace(/\/sendMessage$/,'/getFile');infoUrl.search=new URLSearchParams({file_id:file.fileId});
  const response=await http(infoUrl.href,{method:'GET',redirect:'error',signal});responses.push(response);check();
  if(response.status!==200||response.redirected||response.url&&response.url!==infoUrl.href)throw new Error();
  const data=JSON.parse(new TextDecoder('utf-8',{fatal:true,ignoreBOM:true}).decode(await read(response,65536)));check();
  const metadata=data?.result;
  if(data.ok!==true||data.error||metadata?.file_id!==file.fileId||metadata?.file_unique_id!==file.uniqueId||
   metadata.file_size!==undefined&&(!Number.isSafeInteger(metadata.file_size)||metadata.file_size<0||metadata.file_size>maximum)||
   file.size!==undefined&&metadata.file_size!==undefined&&file.size!==metadata.file_size||
   typeof metadata.file_path!=='string'||metadata.file_path.length>512||! /^(?:[A-Za-z0-9_-]+\/){0,8}[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)*$/.test(metadata.file_path))throw new Error();
  const url=new URL(bot.url);url.pathname='/file'+url.pathname.replace(/\/sendMessage$/,'/')+metadata.file_path;url.search='';
  if(url.origin!=='https://api.telegram.org'||url.username||url.password)throw new Error();
  check();const download=await http(url.href,{method:'GET',redirect:'error',signal});responses.push(download);check();
  if(download.status!==200||download.redirected||download.url&&download.url!==url.href)throw new Error();
  const bytes=await read(download,Math.min(maximum,metadata.file_size??maximum,file.size??maximum));check();
  if(metadata.file_size!==undefined&&metadata.file_size!==bytes.length||file.size!==undefined&&file.size!==bytes.length)throw new Error();
  return {status:200,result:{bytes,size:bytes.length}};
 }catch{return {status:502,error:'Die Telegram-Datei konnte nicht sicher heruntergeladen werden. Prüfen Sie Botzugang, Dateiverfügbarkeit und die Grenze von 20 MB; versuchen Sie es danach ausdrücklich erneut.'}}
 finally{for(const response of responses)if(response.body&&!response.body.locked)await response.body.cancel().catch(()=>{})}
}
export function normalizeTelegramInboxUpdates(updates,account){
  const entries=[];
  for(const update of updates){
   const message=update?.message||update?.edited_message||update?.channel_post||update?.edited_channel_post;
   if(!Number.isSafeInteger(update?.update_id)||update.update_id<1||!message||message.direct_messages_topic||
    message.business_connection_id||!Number.isSafeInteger(message.message_id)||message.message_id<1||!Number.isSafeInteger(message.chat?.id)||message.chat.id===0||
    Math.abs(message.chat.id)>=2**52||!['private','group','supergroup','channel'].includes(message.chat.type)||
    message.message_thread_id!==undefined&&(!Number.isSafeInteger(message.message_thread_id)||message.message_thread_id<1)||
    message.is_topic_message&&!message.message_thread_id)continue;
   const date=message.date,changed=message.edit_date??date;
   if(![date,changed].every(value=>Number.isSafeInteger(value)&&value>0&&value<=8640000000000)||changed<date)continue;
   const attachment=[['document','Dokument'],['photo','Foto'],['video','Video'],['voice','Sprachnachricht'],['audio','Audio'],['sticker','Sticker']].find(([key])=>message[key])?.[1];
   const text=message.text??message.caption??'';
   if(typeof text!=='string'||text.length>8192||!text.trim()&&!attachment)continue;
   const label=(typeof message.chat.title==='string'?message.chat.title:'')||[message.chat.first_name,message.chat.last_name].filter(value=>typeof value==='string').join(' ')||
    (typeof message.chat.username==='string'?message.chat.username:'')||String(message.chat.id);
   entries.push({bot:account,updateId:update.update_id,chatId:String(message.chat.id),chatName:String(label).replace(/[\x00-\x1f\x7f]/g,' ').trim().slice(0,160),
    messageId:message.message_id,...(message.message_thread_id?{threadId:message.message_thread_id}:{}),text,
    date:new Date(date*1000).toISOString(),changedAt:new Date(changed*1000).toISOString(),edited:!!message.edit_date,...(attachment?{attachment}:{})});
  }
  return entries;
}
async function findTelegramStartChat(bot,code,account,http=fetch){
 const signal=AbortSignal.timeout(10000);
 const read=async(method,query)=>{
  const url=new URL(bot.url);
  url.pathname=url.pathname.replace(/\/sendMessage$/,'/'+method);
  if(query)url.search=new URLSearchParams(query).toString();
  const response=await http(url.href,{method:'GET',redirect:'error',signal});
  const data=await response.json();
  return {status:response.status,result:response.ok&&data?.ok===true?data.result:null};
 };
 try{
  const webhook=await read('getWebhookInfo');
  if(typeof webhook.result?.url!=='string')throw new Error();
  if(webhook.result.url)return {status:409,error:'Für diesen Bot ist bereits ein Telegram-Webhook eingerichtet. Verwenden Sie dort die Chat-ID.'};
  const updates=await read('getUpdates',{limit:'100',timeout:'0'});
  if(updates.status===409)return {status:409,error:'Telegram erlaubt den Abruf gerade nicht. Möglicherweise verwendet eine andere Anwendung den Bot.'};
  if(!Array.isArray(updates.result))throw new Error();
  const chats=new Set();
  for(const {message} of updates.result.slice(0,100)){
   if(message?.text==='/start '+code&&message.chat?.type==='private'&&Number.isSafeInteger(message.chat.id)&&message.chat.id>0)
    chats.add(String(message.chat.id));
  }
  if(chats.size>1)return {status:409,error:'Mehr als ein Chat hat denselben Startlink geöffnet. Erstellen Sie einen neuen Link für genau einen Empfänger.'};
  if(!chats.size&&updates.result.length>=100)return {status:409,error:'Telegram hat bereits 100 ältere Bot-Einträge geliefert. Die neue Startnachricht kann dahinter liegen; erneutes Suchen erreicht sie dann nicht. Verwenden Sie eine bereits bekannte Chat-ID oder lassen Sie die zuständige Bot-Anwendung ihre Einträge abholen. Outlook löscht keine Einträge und ändert keinen Telegram-Webhook.'};
  if(!chats.size)return {status:404,error:'Keine passende Startnachricht gefunden. Öffnen Sie den Link in Telegram, wählen Sie Start und suchen Sie erneut.'};
  return {status:200,result:{recipient:chats.values().next().value,account}};
 }catch{return {status:502,error:'Telegram hat die Startnachricht nicht bereitgestellt.'}}
}
async function checkTelegramChat(entry,input,http=fetch){
 const recipient=typeof input==='string'?input.trim():'';
 if(!validTelegramRecipient(recipient))
  return {status:400,error:'Geben Sie eine Telegram-Chat-ID oder einen @Kanalnamen ein.'};
 if(!entry)return {status:409,error:'Richten Sie zuerst den Telegram-Bot-Zugang ein.'};
 const signal=AbortSignal.timeout(10000);
 const read=async(method,parameters={})=>{
  const url=new URL(entry.url);
  url.pathname=url.pathname.replace(/\/sendMessage$/,'/'+method);
  for(const [key,value] of Object.entries(parameters))url.searchParams.set(key,value);
  const response=await http(url.href,{method:'GET',redirect:'error',signal});
  return {response,data:await response.json()};
 };
 try{
  const {response,data}=await read('getChat',{chat_id:recipient});
  const kind=data?.result?.type;
  if(response.ok&&data?.ok===true&&['private','group','supergroup','channel'].includes(kind)){
   const id=data.result.id;
   if(!Number.isSafeInteger(id)||id===0||!recipient.startsWith('@')&&String(id)!==recipient)
    return {status:422,error:'Telegram hat die angegebene Chat-ID nicht eindeutig bestätigt. Prüfen Sie die Chat-ID oder den Kanalnamen.'};
   const textAccess=kind==='private'?'':await telegramTextAccess(read,recipient,data.result).catch(()=>'');
   const account=telegramBotAccount(entry);
   return {status:200,result:{verified:true,kind,...(validConversationRecipientId(account)?{account}:{}),...(textAccess?{textAccess}:{})}};
  }
  const migration=telegramMigration(response,data,recipient);
  if(migration)return migration;
  if(response.status===401||data?.error_code===401)
   return {status:422,error:'Telegram hat den Bot-Zugang nicht bestätigt. Prüfen Sie den gespeicherten Zugang.'};
  if(response.status===429||data?.error_code===429)
   return {status:429,error:'Telegram begrenzt gerade die Abfragen. Versuchen Sie es später erneut.'};
  if(response.status>=500)
   return {status:502,error:'Telegram war für die Chat-Prüfung nicht erreichbar.'};
  return {status:422,error:'Telegram hat den Chat nicht bestätigt. Prüfen Sie die Chat-ID und den Zugang des Bots zum Chat.'};
 }catch{
  return {status:502,error:'Telegram war für die Chat-Prüfung nicht erreichbar.'};
 }
}

async function telegramTextAccess(read,recipient,chat){
 const bot=await read('getMe');
 const user=bot.data?.result;
 if(!bot.response.ok||bot.data?.ok!==true||user?.is_bot!==true||!Number.isSafeInteger(user.id)||user.id<=0)return '';
 const membership=await read('getChatMember',{chat_id:recipient,user_id:user.id});
 if(!membership.response.ok||membership.data?.ok!==true)return '';
 const member=membership.data.result;
 if(member?.user?.id!==user.id||member.user.is_bot!==true)return '';
 const status=member?.status;
 if(status==='left'||status==='kicked'||(status==='restricted'&&member.is_member===false))return 'not_member';
 if(status==='creator')return 'allowed';
 let allowed;
 if(chat.type==='channel'){
  if(status==='administrator')allowed=member.can_post_messages;
  else if(status==='member')allowed=false;
 }else if(status==='administrator')allowed=true;
 else if(status==='restricted'&&member.is_member===true)allowed=member.can_send_messages;
 else if(status==='member')allowed=chat.permissions?.can_send_messages;
 return typeof allowed==='boolean'?(allowed?'allowed':'restricted'):'';
}

export async function checkSocialAccess(channel,entry,http=fetch){
 if(channel==='instagram'&&entry?.login==='facebook-page')return checkInstagramPageSender(entry,http);
 if(channel==='linkedin')return {status:409,error:'Die LinkedIn-Partnerfreigabe lässt sich hier nicht prüfen.'};
 if(!Object.hasOwn(channelNames,channel)||!entry)return {status:409,error:'Für diesen Kanal fehlen die Zugangsdaten.'};
 const telegram=channel==='telegram';
 const url=new URL(entry.url);
 url.pathname=url.pathname.replace(/\/(?:sendMessage|messages)$/i,telegram?'/getMe':'');
 const account=url.pathname.split('/').at(-1);
 if(channel==='facebook')url.pathname=url.pathname.replace(/\/[^/]+$/,'/me');
 if(!telegram)url.searchParams.set('fields',{
  whatsapp:'id,display_phone_number,verified_name',facebook:'id,name',instagram:'id,username'
 }[channel]);
 try{
  const response=await http(url.href,{method:'GET',headers:entry.token?{Authorization:'Bearer '+entry.token}:{},
   redirect:'error',signal:AbortSignal.timeout(10000)});
  const result=await response.json();
  if(response.ok&&(telegram?result?.ok===true&&result?.result?.is_bot===true:String(result?.id)===account)){
   const identity={verified:true};
   const handle=telegram?result.result.username:result.username;
   if(typeof handle==='string'&&((telegram&&/^[A-Za-z0-9_]{5,32}$/.test(handle))||
      (channel==='instagram'&&/^[A-Za-z0-9_.]{1,30}$/.test(handle))))identity.username=handle;
   const label=channel==='facebook'?result.name:channel==='whatsapp'?result.verified_name:null;
   if(typeof label==='string'){
    const trimmed=label.replace(/[\p{Cc}\p{Cf}]/gu,'').trim().slice(0,120);
    if(trimmed)identity.name=trimmed;
   }
   if(channel==='whatsapp'&&typeof result.display_phone_number==='string'){
    const phone=result.display_phone_number.trim();
    if(/^[+0-9 ().-]{7,40}$/.test(phone)&&/\d/.test(phone))identity.phone=phone;
   }
   return {status:200,result:identity};
  }
  if(channel==='facebook'&&response.ok&&/^\d{1,28}$/.test(String(result?.id)))
   return {status:422,error:'Das Facebook-Token gehört zu einem anderen Profil oder einer anderen Seite. Prüfen Sie Seiten-ID und Seiten-Token.'};
  const code=result?.error?.code??result?.error_code;
  const detail=Number.isInteger(code)?' (Code '+code+')':'';
  return {status:422,error:telegram?'Telegram hat den Bot-Zugang nicht bestätigt'+detail+'.':
   'Meta hat den Zugriff auf die angegebene Identität nicht bestätigt'+detail+'. Prüfen Sie Token, Konto-ID und Leseberechtigung.'};
 }catch{
  return {status:502,error:'Der Anbieter war für die Zugangsprüfung nicht erreichbar.'};
 }
}

function whatsAppMediaType(name,bytes,video=false){
 if(video&&/\.mp4$/i.test(name)&&inspectWhatsAppTemplateVideo(bytes))return ['video','video/mp4'];
 if(/\.pdf$/i.test(name)&&bytes.subarray(0,5).toString('hex')==='255044462d')return ['document','application/pdf'];
 if(/\.png$/i.test(name)&&bytes.subarray(0,8).toString('hex')==='89504e470d0a1a0a')return ['image','image/png'];
 if(/\.jpe?g$/i.test(name)&&bytes.subarray(0,3).toString('hex')==='ffd8ff')return ['image','image/jpeg'];
 return null;
}
async function uploadMessengerAttachment(url,headers,media,filename,type,http,instagram=false){
 const body=new FormData();
 body.set('platform',instagram?'instagram':'MESSENGER');
 body.set('message',JSON.stringify({attachment:instagram?{type,is_reusable:true}:{type,payload:{is_reusable:true}}}));
 body.set('filedata',media,filename);
 try{
  const response=await http(url.replace(/\/messages$/,'/message_attachments'),
   {method:'POST',headers,body,redirect:'error',signal:AbortSignal.timeout(15000)});
  const result=await response.json();
  if(response.ok&&!result?.error&&typeof result?.attachment_id==='string'&&/^\d{1,100}$/.test(result.attachment_id))return result.attachment_id;
  if(!response.ok||result?.error){const failure=socialAuthFailure(instagram?'instagram':'facebook',response,result);if(failure)return failure}
 }catch{}
 return '';
}
async function uploadWhatsAppMedia(url,headers,media,filename,http){
 const body=new FormData();
 body.set('messaging_product','whatsapp');
 body.set('file',media,filename);
 try{
  const response=await http(url.replace(/\/messages$/,'/media'),
   {method:'POST',headers,body,redirect:'error',signal:AbortSignal.timeout(15000)});
  const result=await response.json();
  if(response.ok&&!result?.error&&typeof result?.id==='string'&&/^\d{1,40}$/.test(result.id))return result.id;
  if(!response.ok||result?.error){const failure=socialAuthFailure('whatsapp',response,result);if(failure)return failure}
 }catch{}
 return '';
}
export const editTelegramText=(config,input,http)=>editTelegramContent(config,input,http,false);
export const editTelegramCaption=(config,input,http)=>editTelegramContent(config,input,http,true);
async function editTelegramContent(config,input,http=fetch,caption=false){
 const entry=config.telegram;
 if(!entry)return {status:409,error:'Telegram ist nicht eingerichtet.'};
 if(!input||typeof input.telegramBotId!=='string'||!validConversationRecipientId(input.telegramBotId)||
  input.telegramBotId!==telegramBotAccount(entry))
  return {status:409,error:'Der Telegram-Bot für diese Nachricht ist nicht mehr verbunden. Bearbeiten Sie sie direkt in Telegram.'};
 const recipient=typeof input.recipient==='string'?input.recipient.trim():'';
 const messageId=input.messageId;
 const field=caption?'caption':'text',limit=caption?1024:4096;
 const label=caption?'Beschriftungsänderung':'Textänderung';
 const text=typeof input[field]==='string'?input[field].trim().replace(/\r\n?/g,'\n'):'';
 if(!validTelegramRecipient(recipient)||!/^-?[1-9]\d*$/.test(recipient)||!Number.isSafeInteger(messageId)||messageId<1||
  typeof input[field]!=='string'||(!caption&&!text)||[...text].length>limit)
  return {status:400,error:caption?'Geben Sie eine numerische Chat-ID, Nachrichten-ID und eine Beschriftung mit höchstens 1024 Zeichen an.':
   'Geben Sie eine numerische Chat-ID, Nachrichten-ID und einen Text mit 1 bis 4096 Zeichen an.'};
 let response,result;
 try{
  response=await http(entry.url.replace(/\/sendMessage$/,caption?'/editMessageCaption':'/editMessageText'),{method:'POST',
   headers:{'Content-Type':'application/json'},redirect:'error',signal:AbortSignal.timeout(20000),
   body:JSON.stringify({chat_id:recipient,message_id:messageId,[field]:text})});
  result=await response.json();
 }catch{return {status:502,unconfirmed:true,error:'Die '+label+' ist unklar. Prüfen Sie die Nachricht in Telegram, bevor Sie erneut ändern.'}}
 if(response.status===408||response.status>=500)return {status:502,unconfirmed:true,error:'Die '+label+' ist unklar. Prüfen Sie die Nachricht in Telegram.'};
 if(!response.ok||result?.ok!==true){
  if(response.status===429||result?.error_code===429){
   const wait=result?.parameters?.retry_after;
   const seconds=Number.isSafeInteger(wait)&&wait>0&&Number.isSafeInteger(Date.now()+wait*1000)?wait:null;
   return {status:429,unconfirmed:false,...(seconds?{telegramRetryAfterSeconds:seconds}:{}),
    error:'Telegram begrenzt gerade die Änderung. '+(seconds?'Versuchen Sie es frühestens in '+seconds+' Sekunden erneut.':'Warten Sie vor einem erneuten Versuch.')};
  }
  return {status:502,error:'Telegram hat die '+label+' abgelehnt. Prüfen Sie Bot, Nachrichten-ID und Bearbeitungsrechte; möglicherweise ist der Inhalt bereits so gespeichert.'};
 }
 if(!Number.isSafeInteger(result.result?.chat?.id)||String(result.result.chat.id)!==recipient)
  return {status:502,unconfirmed:true,error:'Telegram hat den ursprünglichen Chat nicht eindeutig bestätigt. Prüfen Sie die Nachricht in Telegram, bevor Sie erneut ändern.'};
 if(result.result?.message_id!==messageId||(caption?(result.result?.caption??''):result.result?.text)!==text)
  return {status:502,unconfirmed:true,error:'Telegram hat die '+label+' nicht eindeutig bestätigt. Prüfen Sie die Nachricht in Telegram.'};
 return {status:200,result:{edited:true,id:String(messageId),[field]:text,telegramBotId:input.telegramBotId}};
}
export async function checkInstagramPageMapping(input,http=fetch){
 const {channel,login,page,account,version,token,pageToken}=input||{};
 if(channel!=='instagram'||login!=='facebook-page'||!/^\d{1,28}$/.test(page||'')||typeof page!=='string'||
  !/^\d{1,28}$/.test(account||'')||typeof account!=='string'||typeof version!=='string'||!/^v\d{1,2}\.\d+$/.test(version)||
  typeof token!=='string'||!/^[!-~]{1,4096}$/.test(token)||typeof pageToken!=='string'||!/^[!-~]{1,4096}$/.test(pageToken))
  return {status:400,error:'Geben Sie Facebook-Seiten-ID, Instagram-ID, API-Version sowie getrennte Nutzer- und Seiten-Tokens ein.'};
 const request=async(path,fields,credential)=>{
  const url=new URL('https://graph.facebook.com/'+version+'/'+path);url.searchParams.set('fields',fields);
  const response=await http(url.href,{method:'GET',headers:{Authorization:'Bearer '+credential},redirect:'error',signal:AbortSignal.timeout(10000)});
  return {response,data:await response.json()};
 };
 try{
  const mapping=await request(page,'id,instagram_business_account',token);
  if(!mapping.response.ok)return {status:422,error:'Facebook hat die Zuordnungsabfrage abgelehnt. Prüfen Sie den Facebook-Nutzer-Token, instagram_basic, pages_show_list und die Aufgaben auf der Seite.'};
  if(mapping.data?.id!==page||mapping.data?.instagram_business_account?.id!==account)
   return {status:409,error:'Facebook bestätigt diese Seiten-/Instagram-Zuordnung nicht. Prüfen Sie beide IDs und die verknüpfte professionelle Instagram-Seite.'};
  const sender=await request('me','id,connected_instagram_account',pageToken);
  if(!sender.response.ok)return {status:422,error:'Facebook hat den Seiten-Token abgelehnt. Verwenden Sie einen gültigen Zugriffstoken der angegebenen Seite.'};
  if(sender.data?.id!==page)return {status:409,error:'Der Seiten-Token gehört nicht zur angegebenen Facebook-Seite.'};
  if(sender.data?.connected_instagram_account?.id!==account)return {status:409,error:'Der Seiten-Token bestätigt die aktuelle Instagram-Verknüpfung nicht.'};
  return {status:200,result:{mappingVerified:true,page,account}};
 }catch{return {status:502,error:'Facebook hat die Zuordnung nicht rechtzeitig oder nicht lesbar geliefert. Prüfen Sie die Verbindung und versuchen Sie es erneut.'}}
}
export function validInstagramImageUrl(value){
 if(typeof value!=='string'||value.length>2000||/[\s\x00-\x1f\x7f]/.test(value))return false;
 try{
  const url=new URL(value),host=url.hostname.toLowerCase();
  return url.protocol==='https:'&&!url.username&&!url.password&&!url.hash&&(!url.port||url.port==='443')&&
   /^(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+[a-z]{2,63}$/.test(host)&&
   !/(?:^|\.)(?:localhost|local|internal|test|invalid|example)$/.test(host);
 }catch{return false}
}
export async function sendSocial(config,input,http=fetch){
 const channel=input?.channel;
 const facebookReply=input?.facebookReply;
 if(facebookReply!==undefined){
  if(channel!=='facebook'||!facebookReply||typeof facebookReply!=='object'||Array.isArray(facebookReply)||
   Object.keys(facebookReply).sort().join(',')!=='account,mid,recipient'||
   typeof facebookReply.mid!=='string'||!/^[-A-Za-z0-9_:+=/.$]{1,512}$/.test(facebookReply.mid)||
   !validConversationRecipientId(facebookReply.account)||!validConversationRecipientId(facebookReply.recipient))
   return {status:400,error:'Der Messenger-Antwortbezug ist ungültig.'};
  if(facebookReply.account!==config.facebook?.account||typeof input.recipient!=='string'||facebookReply.recipient!==input.recipient.trim()||
   input.conversationAccount!==facebookReply.account)
   return {status:409,error:'Die Messenger-Antwort gehört zu einem anderen Empfänger oder Absenderkonto. Öffnen Sie sie erneut aus dem Verlauf.'};
 }
 if(channel==='linkedin')return {status:409,error:'LinkedIn verwendet den separat bestätigten Partner-Versand.'};
 if(!Object.hasOwn(channelNames,channel)||!config[channel])return {status:409,error:'Dieser Kanal ist für den direkten Versand nicht eingerichtet.'};
 if(input.senderLock!==undefined&&!sameSenderLock(channel,input.senderLock,senderLockFor(channel,config[channel])))
  return {status:409,error:'Der ursprüngliche Absender oder Loginmodus dieses Entwurfs wurde geändert. Es wurde keine Nachricht gesendet. Verwenden Sie wieder denselben Zugang oder erstellen Sie bewusst einen neuen Entwurf.'};
 const pageMode=channel==='instagram'&&config.instagram.login==='facebook-page';
 if(input.instagramSender!==undefined&&!validInstagramSender(input.instagramSender))return {status:400,error:'Der Instagram-Absenderbezug ist ungültig.'};
 if(pageMode?!sameInstagramSender(input.instagramSender,instagramSenderFor(config.instagram)):input.instagramSender!==undefined)
  return {status:409,error:'Der Instagram-Loginmodus oder das Seitenkonto hat sich geändert. Öffnen Sie einen neuen Editor über die Kanalübersicht; vorhandene Entwürfe werden nicht umgebogen.'};
 if(input.conversationAccount!==undefined){
  if(!['facebook','instagram'].includes(channel)||!validConversationRecipientId(input.conversationAccount))
   return {status:400,error:'Das Absenderkonto der ausgewählten Unterhaltung ist ungültig.'};
  if(input.conversationAccount!==config[channel].account)
   return {status:409,error:'Das Absenderkonto der Unterhaltung hat sich geändert. Laden Sie die Unterhaltungen neu und wählen Sie den Empfänger erneut.'};
 }
 if(input.telegramBotId!==undefined){
  if(channel!=='telegram'||!validConversationRecipientId(input.telegramBotId))
   return {status:400,error:'Die Telegram-Bot-ID ist ungültig.'};
  if(input.telegramBotId!==telegramBotAccount(config.telegram))
   return {status:409,error:'Der Telegram-Bot für diesen Entwurf hat sich geändert. Wählen Sie erneut „Chat prüfen“, bevor Sie senden.'};
 }
 if(input.silent!==undefined&&(channel!=='telegram'||typeof input.silent!=='boolean'))
  return {status:400,error:'Lautloser Versand ist nur für Telegram verfügbar.'};
 if(input.telegramThreadId!==undefined&&(channel!=='telegram'||!Number.isSafeInteger(input.telegramThreadId)||input.telegramThreadId<1))
  return {status:400,error:'Geben Sie eine positive ganze Telegram-Themen-ID an.'};
 if(input.telegramReplyToMessageId!==undefined&&(channel!=='telegram'||!Number.isSafeInteger(input.telegramReplyToMessageId)||input.telegramReplyToMessageId<1))
  return {status:400,error:'Geben Sie eine positive ganze Telegram-Antwortnachrichten-ID an.'};
 const recipient=typeof input.recipient==='string'?input.recipient.trim():'';
 const text=typeof input.text==='string'?input.text.trim():'';
 const valid=channel==='telegram'?validTelegramRecipient(recipient):
  channel==='whatsapp'?/^\+?[1-9]\d{6,14}$/.test(recipient):/^\d{1,28}$/.test(recipient);
 const file=input.attachment;
 const imageUrl=input.imageUrl;
 if(imageUrl!==undefined&&(channel!=='instagram'||!validInstagramImageUrl(imageUrl)||file!==undefined||text||input.template!==undefined))
  return {status:400,error:'Geben Sie eine öffentliche HTTPS-Bildadresse für Instagram ohne Begleittext oder weiteren Anhang ein.'};
 const template=input.template;
 if(template!==undefined){
  if(channel!=='whatsapp'||Object.hasOwn(input,'components')||input.text!==undefined&&input.text!=='')
   return {status:400,error:'WhatsApp-Vorlagen können nur ohne eigenen Nachrichtentext oder Anhang gesendet werden.'};
  if(!validWhatsAppTemplate(template))
   return {status:400,error:'Geben Sie den Namen und Sprachcode einer in WhatsApp freigegebenen Vorlage ein.'};
 }
 if(input.waba!==undefined||input.phone!==undefined){
  if(!template||!validConversationRecipientId(input.waba)||!validConversationRecipientId(input.phone))
   return {status:400,error:'Die Angaben zum ausgewählten WhatsApp Business-Konto sind ungültig.'};
  if(input.waba!==config[channel].waba||input.phone!==config[channel].account)
   return {status:409,error:'Der WhatsApp-Zugang hat sich geändert. Laden Sie die Vorlagen erneut.'};
 }
 let media=null,whatsAppType;
 const templateVideo=channel==='whatsapp'&&!!template&&/\.mp4$/i.test(file?.name||''),fileLimit=templateVideo?whatsAppTemplateVideoLimit:500000;
 if(file!==undefined){
  const encoded=typeof file?.data==='string'&&file.data.match(/^data:[\w.+-]*\/?[\w.+-]*;base64,([A-Za-z0-9+/]+={0,2})$/)?.[1];
  if(!(['telegram','whatsapp','facebook'].includes(channel)||pageMode)||!encoded||encoded.length>4*Math.ceil(fileLimit/3)||typeof file.name!=='string'||
   !file.name.trim()||file.name.length>240||/[\x00-\x1f\x7f/\\]/.test(file.name))
   return {status:400,error:templateVideo?'Prüfen Sie die lokale MP4-Kopfdatei (maximal16MB).':'Prüfen Sie den Dateianhang (maximal 500 KB).'};
  const bytes=Buffer.from(encoded,'base64');
  if(!bytes.length||bytes.length>fileLimit||bytes.toString('base64')!==encoded)
   return {status:400,error:'Ungültiger Dateianhang.'};
  let mimeType='application/octet-stream';
  if(channel==='whatsapp'){
   const format=whatsAppMediaType(file.name,bytes,templateVideo);
   if(!format)return {status:400,error:'Wählen Sie eine gültige PDF-/PNG-/JPEG-Datei oder für einen Video-Vorlagenkopf eine MP4-Datei mit H.264 und optional einer AAC-LC-Spur.'};
   [whatsAppType,mimeType]=format;
  }
  if(channel==='facebook'){
   const format=whatsAppMediaType(file.name,bytes);
   if(!format)return {status:400,error:'Wählen Sie für Messenger eine gültige PDF-, PNG- oder JPEG-Datei.'};
   if(text)return {status:400,error:'Senden Sie den Messenger-Anhang ohne Begleittext. Eine Textnachricht können Sie separat senden.'};
   mimeType=format[1];
  }
  if(pageMode){
   const format=whatsAppMediaType(file.name,bytes);
   if(!format||/[^\x20-\x7e]/.test(file.name))return {status:400,error:'Wählen Sie eine gültige PNG-, JPEG- oder PDF-Datei mit einem einfachen ASCII-Dateinamen.'};
   if(text||imageUrl)return {status:400,error:'Senden Sie den Instagram-Dateianhang ohne Begleittext oder zusätzliche Bildadresse.'};
   mimeType=format[1];
  }
  media=new Blob([bytes],{type:mimeType});
 }
 const max=media?1024:channel==='telegram'||channel==='whatsapp'?4096:1000;
 if(channel==='instagram'&&Buffer.byteLength(text,'utf8')>1000)
  return {status:400,error:'Instagram erlaubt höchstens 1000 UTF-8-Bytes Nachrichtentext. Kürzen Sie den Text; Umlaute und Emojis benötigen mehrere Bytes.'};
 if(!valid||(!text&&!media&&!template&&!imageUrl)||[...text].length>max)return {status:400,error:'Prüfen Sie Empfänger-ID und Nachrichtenlänge.'};

 const configEntry=config[channel];
 if(template&&file!==undefined&&input.templateParameters!==undefined&&!sameSenderLock('whatsapp',input.senderLock,senderLockFor('whatsapp',configEntry)))return {status:409,error:'Wählen Sie den ursprünglichen WhatsApp-Absender für diese Medienvorlage aus.'};
 if(template&&file!==undefined&&input.templateParameters===undefined)return {status:400,error:'Wählen Sie die Bild-/PDF-Vorlage aus dem freigegebenen Katalog aus.'};
 if(pageMode){const checked=await checkInstagramPageSender(configEntry,http);if(checked.status!==200)return checked}
 let templateComponents,templateMediaHeader;
 if(input.templateParameters!==undefined){
  if(!template||input.waba===undefined||input.phone===undefined)
   return {status:400,error:'Wählen Sie die Vorlage mit Platzhaltern aus dem WhatsApp-Katalog aus.'};
  const verified=await validatedWhatsAppParameters(configEntry,template,input.templateParameters,http,!!media);
  if(!verified.components)return verified;
  templateComponents=verified.components;templateMediaHeader=verified.mediaHeader;
  if(templateMediaHeader?(!media||whatsAppType!==templateMediaHeader):template&&media)return {status:400,error:'Wählen Sie die passende lokale Bild-, PDF- oder MP4-Datei für den freigegebenen Vorlagenkopf aus.'};
 }
 const payload=channel==='telegram'?{chat_id:recipient,text,...(input.silent?{disable_notification:true}:{}),
  ...(input.telegramThreadId?{message_thread_id:input.telegramThreadId}:{}),
  ...(input.telegramReplyToMessageId?{reply_parameters:{message_id:input.telegramReplyToMessageId,allow_sending_without_reply:false}}:{})}:
  channel==='whatsapp'?{messaging_product:'whatsapp',recipient_type:'individual',to:recipient.replace(/^\+/,''),
   ...(template?{type:'template',template:{name:template.name,language:{code:template.language},
    ...(templateComponents?{components:templateComponents}:{})}}:{type:'text',text:{body:text}})}:
  {recipient:{id:recipient},message:imageUrl?(pageMode?{attachment:{type:'image',payload:{url:imageUrl}}}:{attachments:[{type:'image',payload:{url:imageUrl}}]}):{text},...(channel==='facebook'?{messaging_type:'RESPONSE'}:{})};
 const headers={};
 if(facebookReply)payload.reply_to={mid:facebookReply.mid};
 if(configEntry.token)headers.Authorization='Bearer '+configEntry.token;
 let url=configEntry.url,body;
 if(media&&(channel==='facebook'||pageMode)){
  const type=media.type.startsWith('image/')?'image':'file';
  const attachmentId=await uploadMessengerAttachment(url,headers,media,file.name,type,http,pageMode);
  if(attachmentId&&typeof attachmentId==='object')return attachmentId;
  if(!attachmentId)return {status:502,error:(pageMode?'Instagram':'Messenger')+' hat das Hochladen des Anhangs nicht bestätigt. Die Nachricht wurde noch nicht gesendet.'};
  headers['Content-Type']='application/json';
  body=JSON.stringify({...payload,message:{attachment:{type:pageMode?'MEDIA_SHARE':type,payload:{attachment_id:attachmentId}}}});
 }else if(media&&channel==='whatsapp'){
  const mediaId=await uploadWhatsAppMedia(url,headers,media,file.name,http);
  if(mediaId&&typeof mediaId==='object')return mediaId;
  if(!mediaId)return {status:502,error:'WhatsApp hat das Hochladen der Datei nicht bestätigt. Die Nachricht wurde noch nicht gesendet.'};
  headers['Content-Type']='application/json';
  if(template){
   const verified=await validatedWhatsAppParameters(configEntry,template,input.templateParameters,http,!!media);
   if(!verified.components)return verified;
   if(verified.mediaHeader!==templateMediaHeader)return {status:409,error:'Der freigegebene Vorlagenkopf hat sich geändert. Die Nachricht wurde nicht gesendet.'};
   body=JSON.stringify({...payload,template:{...payload.template,components:[{type:'header',parameters:[{type:templateMediaHeader,[templateMediaHeader]:{id:mediaId}}]},...verified.components]}});
  }else body=JSON.stringify({...payload,type:whatsAppType,text:undefined,
   [whatsAppType]:{id:mediaId,...(whatsAppType==='document'?{filename:file.name}:{}),...(text?{caption:text}:{})}});
 }else if(media){
  url=url.replace(/\/sendMessage$/,'/sendDocument');
  body=new FormData();
  body.set('chat_id',recipient);
  if(input.telegramThreadId)body.set('message_thread_id',String(input.telegramThreadId));
  if(input.telegramReplyToMessageId)body.set('reply_parameters',JSON.stringify(payload.reply_parameters));
  body.set('document',media,file.name);
  if(input.silent)body.set('disable_notification','true');
  if(text)body.set('caption',text);
 }else{
  headers['Content-Type']='application/json';
  body=JSON.stringify(payload);
 }
 let response,result;
 try{
  response=await http(url,{method:'POST',headers,body,redirect:'error',signal:AbortSignal.timeout(15000)});
  result=await response.json();
 }catch{
  return {status:502,unconfirmed:true,error:'Der Empfang beim Anbieter ist unklar. Prüfen Sie den Chat vor einem erneuten Versuch.'};
 }
 const id=channel==='telegram'?result?.result?.message_id:channel==='whatsapp'?result?.messages?.[0]?.id:result?.message_id;
 if(response.ok&&channel!=='telegram'&&(result?.error||typeof id!=='string'||!id.trim()||/[\x00-\x1f\x7f]/.test(id)))
  return {status:502,unconfirmed:true,error:'Der Anbieter hat keine eindeutige Nachrichtenkennung bestätigt. Prüfen Sie den Chat vor einem erneuten Versuch.'};
 if(response.ok&&['facebook','instagram'].includes(channel)&&Object.hasOwn(result,'recipient_id')&&result.recipient_id!==recipient)
  return {status:502,unconfirmed:true,error:'Der Anbieter hat einen anderen oder ungültigen Empfänger bestätigt. Prüfen Sie den ursprünglichen Chat vor einem erneuten Versuch.'};
 if(response.ok&&channel==='telegram'&&(result?.ok!==true||!Number.isSafeInteger(id)||id<1||
  !Number.isSafeInteger(result?.result?.chat?.id)||result.result.chat.id===0||
  (!recipient.startsWith('@')&&String(result.result.chat.id)!==recipient)))
  return {status:502,unconfirmed:true,error:'Telegram hat Nachricht und Zielchat nicht eindeutig bestätigt. Prüfen Sie den Chat vor einem erneuten Versuch.'};
 if(response.ok&&channel==='telegram'&&input.telegramReplyToMessageId&&result?.result?.reply_to_message?.message_id!==undefined&&
  result.result.reply_to_message.message_id!==input.telegramReplyToMessageId)
  return {status:502,unconfirmed:true,error:'Telegram hat ein anderes Antwortziel bestätigt. Prüfen Sie den Chat vor einem erneuten Versuch.'};
 if(response.ok&&channel==='telegram'&&input.telegramThreadId&&result?.result?.message_thread_id!==undefined&&
  result.result.message_thread_id!==input.telegramThreadId)
  return {status:502,unconfirmed:true,error:'Telegram hat ein anderes Thema bestätigt. Prüfen Sie den Chat vor einem erneuten Versuch.'};
 if(response.status===408||response.status>=500||(response.ok&&!id))
  return {status:502,unconfirmed:true,error:'Der Empfang beim Anbieter ist unklar. Prüfen Sie den Chat vor einem erneuten Versuch.'};
 if(!response.ok){
  if(channel==='telegram'){
   const migration=telegramMigration(response,result,recipient);
   if(migration)return migration;
  }
  const code=result?.error?.code??result?.error_code;
  const detail=Number.isInteger(code)?' (Code '+code+')':'';
  let guidance=template?'Prüfen Sie Empfänger, Vorlagenname, Sprachcode und Freigabe im WhatsApp Manager.':
   'Prüfen Sie Konto, Empfänger und zulässiges Nachrichtenfenster.';
  if(channel==='telegram'&&input.telegramThreadId)guidance='Prüfen Sie Chat, Themen-ID und die Schreibrechte des Bots in diesem Thema.';
  if(channel==='telegram'&&input.telegramReplyToMessageId)guidance='Prüfen Sie Chat, Antwortnachrichten-ID und Schreibrechte. Die ursprüngliche Nachricht muss dort noch verfügbar sein.';
  const authFailure=socialAuthFailure(channel,response,result);
  if(authFailure)return authFailure;
  if(channel==='whatsapp'&&!template&&code===131047)
   return {status:502,socialAction:'whatsapp_template',error:'Das WhatsApp-Servicefenster ist geschlossen. Außerhalb des 24-Stunden-Fensters wählen Sie eine freigegebene Vorlage oder warten, bis der Empfänger das Fenster mit einer neuen Nachricht oder einem Anruf öffnet.'};
  else if(channel==='whatsapp'&&code===131056)
   return {status:502,error:'WhatsApp begrenzt gerade Nachrichten an diesen Empfänger (Code 131056). Warten Sie, bevor Sie erneut an diesen Empfänger senden. Andere Empfänger sind von dieser einzelnen Begrenzung nicht automatisch betroffen.'};
  else if(channel==='whatsapp'&&[80007,130429].includes(code))
   return {status:502,error:'WhatsApp hat sein Versandlimit erreicht (Code '+code+'). Warten Sie und senden Sie seltener, bevor Sie einen neuen Versuch ausdrücklich starten.'};
  else if(response.status===429||code===429||channel!=='telegram'&&[4,17,341,613,80008].includes(code)){
   const wait=channel==='telegram'?result?.parameters?.retry_after:null;
   if(Number.isSafeInteger(wait)&&wait>0&&Number.isSafeInteger(Date.now()+wait*1000))
    return {status:502,telegramRetryAfterSeconds:wait,
     error:'Der Anbieter hat den Versand abgelehnt'+detail+'. Der Anbieter begrenzt den Versand. Versuchen Sie es frühestens in '+wait+' Sekunden erneut.'};
   guidance='Der Anbieter begrenzt den Versand. Warten Sie vor einem erneuten Versuch.';
  }
  return {status:502,error:'Der Anbieter hat den Versand abgelehnt'+detail+'. '+guidance};
 }
 return {status:200,result:{channel,id:String(id),accepted:true,
  ...(channel==='telegram'?{telegramBotId:telegramBotAccount(configEntry)}:{}),...(pageMode?{instagramSender:instagramSenderFor(configEntry)}:{})}};
}

export function createWhatsAppTemplateVideoTools(){
 const max=16_000_000;
 function inspectWhatsAppTemplateVideo(value){
  try{
   const b=value instanceof Uint8Array?value:new Uint8Array(value);if(!b.length||b.length>max)return null;const v=new DataView(b.buffer,b.byteOffset,b.byteLength),text=(p,n)=>String.fromCharCode(...b.subarray(p,p+n));let count=0;
   const boxes=(start,end)=>{const out=[];for(let p=start;p<end;){if(++count>4096||p+8>end)throw Error();const size=v.getUint32(p),type=text(p+4,4);if(size<8||p+size>end)throw Error();out.push({type,start:p+8,end:p+size});p+=size}return out};
   const only=(list,type)=>{const x=list.filter(x=>x.type===type);if(x.length!==1)throw Error();return x[0]},child=(box,type)=>only(boxes(box.start,box.end),type);
   const top=boxes(0,b.length),ftyp=only(top,'ftyp'),moov=only(top,'moov');only(top,'mdat');if(ftyp.end-ftyp.start<8||!['isom','iso2','mp41','mp42','avc1'].includes(text(ftyp.start,4)))return null;
   let video=0,audio=0;
   for(const track of boxes(moov.start,moov.end).filter(x=>x.type==='trak')){
    const mdia=child(track,'mdia'),hdlr=child(mdia,'hdlr');if(hdlr.end-hdlr.start<12)throw Error();const handler=text(hdlr.start+8,4);if(!['vide','soun'].includes(handler))return null;
    const minf=child(mdia,'minf'),stbl=child(minf,'stbl'),stsd=child(stbl,'stsd');if(stsd.end-stsd.start<8||v.getUint32(stsd.start)!==0||v.getUint32(stsd.start+4)!==1)throw Error();const samples=boxes(stsd.start+8,stsd.end);if(samples.length!==1)throw Error();const sample=samples[0];
    const dinf=child(minf,'dinf'),dref=child(dinf,'dref');if(dref.end-dref.start<8||v.getUint32(dref.start)!==0||v.getUint32(dref.start+4)!==1)throw Error();const urls=boxes(dref.start+8,dref.end);if(urls.length!==1||urls[0].type!=='url '||urls[0].end-urls[0].start!==4||v.getUint32(urls[0].start)!==1)throw Error();
    if(handler==='vide'){
     if(++video>1||sample.type!=='avc1'||sample.end-sample.start<78||v.getUint16(sample.start+6)!==1)throw Error();const avc=only(boxes(sample.start+78,sample.end),'avcC'),p=avc.start;if(avc.end-p<7||b[p]!==1||![66,77,100].includes(b[p+1]))throw Error();let at=p+6,n=b[p+5]&31;if(!n||n>31)throw Error();for(let i=0;i<n;i++){if(at+2>avc.end)throw Error();const len=v.getUint16(at);at+=2;if(!len||at+len>avc.end||(b[at]&31)!==7)throw Error();at+=len}if(at>=avc.end)throw Error();n=b[at++];if(!n)throw Error();for(let i=0;i<n;i++){if(at+2>avc.end)throw Error();const len=v.getUint16(at);at+=2;if(!len||at+len>avc.end||(b[at]&31)!==8)throw Error();at+=len}
    }else{
     if(++audio>1||sample.type!=='mp4a'||sample.end-sample.start<28||v.getUint16(sample.start+6)!==1||v.getUint16(sample.start+8)!==0)throw Error();const esds=only(boxes(sample.start+28,sample.end),'esds');if(esds.end-esds.start<12)throw Error();const desc=(at,end)=>{if(at+2>end)throw Error();const tag=b[at++];let len=0,last;for(let i=0;i<4;i++){if(at>=end)throw Error();last=b[at++];len=(len<<7)|(last&127);if(!(last&128))break;if(i===3)throw Error()}if(at+len>end)throw Error();return{tag,at,end:at+len}};const es=desc(esds.start+4,esds.end);if(es.tag!==3||es.end!==esds.end||es.at+3>es.end||b[es.at+2]!==0)throw Error();const dec=desc(es.at+3,es.end);if(dec.tag!==4||dec.at+13>dec.end||b[dec.at]!==64)throw Error();const config=desc(dec.at+13,dec.end);if(config.tag!==5||config.end-config.at<2||(b[config.at]>>3)!==2)throw Error();
    }
   }
   return video===1?{mime:'video/mp4',videoCodec:'H.264',audioCodec:audio?'AAC-LC':null,size:b.length}:null;
  }catch{return null}
 }
 return Object.freeze({inspectWhatsAppTemplateVideo,whatsAppTemplateVideoLimit:max});
}

const {inspectWhatsAppTemplateVideo,whatsAppTemplateVideoLimit}=createWhatsAppTemplateVideoTools();

export function createWhatsAppVideoStore({indexedDB=globalThis.indexedDB,crypto=globalThis.crypto,locks=globalThis.navigator?.locks,readReferences,maxBytes=256_000_000,maxObjects=1000,now=Date.now}={}){
 const name='outlook-whatsapp-template-videos',lockName='outlook-whatsapp-template-video-work-v2',maximum=16_000_000;
 const fail=(code,message)=>Object.assign(Error(message),{code});let opening,schemaReady;const leases=new WeakSet(),offers=new WeakMap();
 if(typeof readReferences!=='function'||!Number.isSafeInteger(maxBytes)||maxBytes<1||maxBytes>256_000_000||!Number.isSafeInteger(maxObjects)||maxObjects<1||maxObjects>1000)throw fail('configuration','Die Videoablage ist nicht vollständig eingerichtet.');
 const hash=async bytes=>[...new Uint8Array(await crypto.subtle.digest('SHA-256',bytes))].map(x=>x.toString(16).padStart(2,'0')).join('');
 const validRef=r=>!!r&&Object.keys(r).sort().join()==='digest,size,version'&&r.version===1&&/^[a-f0-9]{64}$/.test(r.digest)&&Number.isSafeInteger(r.size)&&r.size>0&&r.size<=maximum;
 const exact=(v,keys)=>v&&typeof v==='object'&&!Array.isArray(v)&&Object.keys(v).sort().join()===keys.slice().sort().join();
 function readConnection(db){return new Promise((resolve,reject)=>{const t=db.transaction(['objects','meta'],'readonly');let objects,metadata;t.onabort=()=>reject(t.error||fail('storage','Die Videoablage konnte nicht gelesen werden.'));t.onerror=()=>{};t.oncomplete=()=>resolve({objects,metadata,usage:usage(metadata.find(x=>x.id==='usage'))});const a=t.objectStore('objects').getAll(),b=t.objectStore('meta').getAll();a.onsuccess=()=>objects=a.result;b.onsuccess=()=>metadata=b.result})}
 async function verifyData(data,current=()=>true){if(!Array.isArray(data.objects)||!Array.isArray(data.metadata)||data.metadata.length>1||data.metadata.some(v=>v.id!=='usage'))throw fail('corrupt','Unbekannte Videometadaten werden nicht übernommen oder bereinigt.');let size=0;const ids=new Set();for(const value of data.objects){const object=record(value);if(ids.has(object.id)||await hash(object.bytes)!==object.id)throw fail('corrupt','Die Prüfsumme eines Videos ist beschädigt. Es wird nichts gelöscht.');if(!current())throw fail('stale','Die Vorschau wurde geändert.');ids.add(object.id);size+=object.size}if(size!==data.usage.size||ids.size!==data.usage.count)throw fail('corrupt','Die Videoablage und ihre Belegung widersprechen sich. Es wird nichts gelöscht.');data.objects.sort((a,b)=>a.id.localeCompare(b.id));return data}
 function database(){return opening??=new Promise((resolve,reject)=>{
  if(!indexedDB?.open){opening=undefined;reject(fail('unavailable','Die lokale Videoablage ist nicht verfügbar.'));return}
  const bad=e=>{opening=undefined;reject(e)},admit=db=>{db.onversionchange=()=>{db.close();opening=undefined;schemaReady=undefined};resolve(db)},known=db=>Array.from(db.objectStoreNames).sort().join()==='meta,objects';
  const request=indexedDB.open(name);let blocked=false;
  request.onupgradeneeded=event=>{if(event.oldVersion!==0||Array.from(request.result.objectStoreNames).length){request.transaction.abort();bad(fail('schema','Eine unbekannte Videoablage wird nicht zurückgesetzt.'));return}for(const key of ['objects','meta'])request.result.createObjectStore(key,{keyPath:'id'})};
  request.onblocked=()=>{blocked=true;bad(fail('blocked','Schließen Sie ältere Outlook-Fenster und öffnen Sie die Videoablage erneut.'))};request.onerror=()=>bad(fail('storage','Die Videoablage konnte nicht geöffnet werden.'));
  request.onsuccess=async()=>{const db=request.result;if(blocked){db.close();return}if(!known(db)||![1,2].includes(db.version)){db.close();bad(fail('schema','Die Struktur der Videoablage ist unbekannt.'));return}if(db.version===2){admit(db);return}
   try{const verified=await verifyData(await readConnection(db));db.close();const upgrade=indexedDB.open(name,2);let stopped=false;const abort=()=>{stopped=true;upgrade.transaction.abort();bad(fail('schema','Die Videoablage wurde während der geprüften Übernahme geändert. Es wird nichts zurückgesetzt.'))};upgrade.onblocked=()=>{stopped=true;bad(fail('blocked','Schließen Sie ältere Outlook-Fenster und versuchen Sie die geprüfte Übernahme erneut.'))};upgrade.onerror=()=>bad(fail('schema','Die geprüfte Videoablage konnte nicht übernommen werden.'));
    upgrade.onupgradeneeded=event=>{if(event.oldVersion!==1||!known(upgrade.result)){abort();return}const a=upgrade.transaction.objectStore('objects').getAll(),b=upgrade.transaction.objectStore('meta').getAll();a.onsuccess=()=>{try{if(a.result.length!==verified.objects.length||a.result.some(v=>{const old=verified.objects.find(x=>x.id===v.id);return !old||!exact(v,['id','size','bytes'])||v.size!==old.size||!sameBytes(v.bytes,old.bytes)}))abort()}catch{abort()}};b.onsuccess=()=>{try{if(b.result.length!==verified.metadata.length||JSON.stringify(b.result)!==JSON.stringify(verified.metadata))abort()}catch{abort()}}};
    upgrade.onsuccess=()=>{if(stopped){upgrade.result.close();return}if(!known(upgrade.result)||upgrade.result.version!==2){upgrade.result.close();bad(fail('schema','Die Videoablage ist nicht eindeutig übernommen.'));return}admit(upgrade.result)};
   }catch(error){db.close();bad(error)}
  };
 })}

 async function tx(mode,body){const db=await database();return new Promise((resolve,reject)=>{const transaction=db.transaction(['objects','meta'],mode);let result,error;transaction.oncomplete=()=>resolve(result);transaction.onabort=()=>reject(error||transaction.error||fail('storage','Die Videoänderung wurde nicht vollständig gespeichert.'));transaction.onerror=()=>{};const abort=e=>{error=e;try{transaction.abort()}catch{reject(e)}};const get=(store,id,next)=>{const request=transaction.objectStore(store).get(id);request.onsuccess=()=>{try{next(request.result)}catch(e){abort(e)}}};const all=(store,next)=>{const request=transaction.objectStore(store).getAll();request.onsuccess=()=>{try{next(request.result)}catch(e){abort(e)}}};try{body({transaction,get,all,abort,set:v=>result=v})}catch(e){abort(e)}})}
 function usage(v){if(v===undefined)return{id:'usage',size:0,count:0};if(!exact(v,['id','size','count'])||v.id!=='usage'||!Number.isSafeInteger(v.size)||v.size<0||v.size>maxBytes||!Number.isSafeInteger(v.count)||v.count<0||v.count>maxObjects)throw fail('corrupt','Die Belegung der Videoablage ist beschädigt. Es wird nichts gelöscht.');return v}
 function record(v){if(!exact(v,['id','size','bytes'])||!/^[a-f0-9]{64}$/.test(v.id)||!Number.isSafeInteger(v.size)||v.size<1||v.size>maximum||Object.prototype.toString.call(v.bytes)!=='[object ArrayBuffer]'||v.bytes.byteLength!==v.size)throw fail('corrupt','Ein Videoobjekt ist beschädigt. Es wird nichts gelöscht.');return v}
 const sameBytes=(a,b)=>{if(a.byteLength!==b.byteLength)return false;const left=new Uint8Array(a),right=new Uint8Array(b);return left.every((v,i)=>v===right[i])};
 const check=(lease,current=()=>true)=>{if(!leases.has(lease)||lease.released||!current())throw fail('stale','Die Auswahl oder das Fenster wurde geändert. Öffnen Sie die Vorschau erneut.')};
 async function withLock(mode,fn){if(!locks?.request)throw fail('locks','Diese Browserumgebung bietet keine sichere fensterübergreifende Videoablage. Verwenden Sie ein aktuelles App-Fenster.');return locks.request(lockName,{mode,ifAvailable:true},lock=>{if(!lock)throw fail('busy','Ein anderes Fenster verwendet gerade Videos. Schließen Sie offene Videoentwürfe oder beenden Sie den Import/Export und versuchen Sie es erneut.');return fn()})}
 async function acquireRead(current=()=>true){let publish,failClaim;const ready=new Promise((r,j)=>{publish=r;failClaim=j});let releaseWait;const wait=new Promise(r=>releaseWait=r);const work=withLock('shared',async()=>{if(!current())throw fail('stale','Das Fenster wurde geändert.');await (schemaReady??=inventory(current).catch(error=>{schemaReady=undefined;throw error}));if(!current())throw fail('stale','Das Fenster wurde geändert.');let released=false;const lease=Object.freeze({get released(){return released},release(){if(released)return work;released=true;leases.delete(lease);releaseWait();return work}});leases.add(lease);publish(lease);await wait});work.catch(failClaim);return ready}
 async function withRead(fn,current=()=>true){const lease=await acquireRead(current);try{check(lease,current);return await fn(lease)}finally{await lease.release()}}
 async function inventory(current){if(!current())throw fail('stale','Die Vorschau wurde geändert.');const data=await tx('readonly',({get,all,set})=>get('meta','usage',v=>all('objects',objects=>all('meta',metadata=>set({usage:usage(v),objects,metadata})))));if(!current())throw fail('stale','Die Vorschau wurde geändert.');return verifyData(data,current)}
 function referenceSnapshot(){const refs=readReferences();if(!Array.isArray(refs)||refs.length>10000)throw fail('references','Die Entwurfsverweise sind nicht eindeutig lesbar.');for(const r of refs)if(!exact(r,['id','name','ref','unknown','snapshot'])||typeof r.id!=='string'||!r.id||typeof r.name!=='string'||typeof r.unknown!=='boolean'||typeof r.snapshot!=='string'||r.snapshot.length>100000||!validRef(r.ref))throw fail('references','Ein gespeicherter Videohinweis ist nicht eindeutig. Es wird nichts gelöscht.');return JSON.stringify(refs)}
 const snapshot=(data,refs)=>JSON.stringify({usage:data.usage,objects:data.objects.map(x=>({id:x.id,size:x.size})),refs});
 async function prepare(current=()=>true){return withLock('exclusive',async()=>{const refs=referenceSnapshot(),data=await inventory(current);if(referenceSnapshot()!==refs)throw fail('stale','Die Entwürfe wurden geändert. Prüfen Sie die Ablage erneut.');const references=JSON.parse(refs);if(references.some(r=>data.objects.some(o=>o.id===r.ref.digest&&o.size!==r.ref.size)))throw fail('references','Ein Videoverweis widerspricht der gespeicherten Dateigröße.');const offer=Object.freeze({id:crypto.randomUUID(),bytes:data.usage.size,count:data.usage.count,maxBytes,maxObjects,cleanupAvailable:!!locks?.request,files:data.objects.map(o=>Object.freeze({digest:o.id,size:o.size,references:references.filter(r=>r.ref.digest===o.id).map(r=>({id:r.id,name:r.name,unknown:r.unknown}))}))});offers.set(offer,{snapshot:snapshot(data,refs),expires:now()+300000});return offer})}
 async function commit(offer,selected,acknowledgeReferenced,current=()=>true){return withLock('exclusive',async()=>{const previous=offers.get(offer);offers.delete(offer);if(!previous||previous.expires<=now()||!Array.isArray(selected)||!selected.length||selected.length>1000||new Set(selected).size!==selected.length||selected.some(x=>typeof x!=='string'||!/^[a-f0-9]{64}$/.test(x)))throw fail('stale','Die Löschvorschau ist abgelaufen oder ungültig.');const refs=referenceSnapshot(),data=await inventory(current);if(previous.expires<=now()||snapshot(data,refs)!==previous.snapshot||referenceSnapshot()!==refs)throw fail('stale','Videos oder Entwürfe wurden geändert. Öffnen Sie eine neue Vorschau.');const wanted=new Set(selected),chosen=data.objects.filter(x=>wanted.has(x.id));if(chosen.length!==selected.length)throw fail('stale','Die gewählten Dateien sind nicht mehr eindeutig vorhanden.');const references=JSON.parse(refs);if(references.some(r=>wanted.has(r.ref.digest))&&acknowledgeReferenced!=='delete-referenced-videos')throw fail('confirmation','Bestätigen Sie ausdrücklich den Verlust der Videobytes noch verwendeter oder unbestätigter Entwürfe.');if(!current())throw fail('stale','Die Bestätigung wurde geändert.');await tx('readwrite',({transaction,get,all,set})=>get('meta','usage',u=>all('objects',objects=>{if(JSON.stringify(usage(u))!==JSON.stringify(data.usage)||objects.length!==data.objects.length||objects.some(o=>{const old=data.objects.find(x=>x.id===o.id);return !old||o.size!==old.size||!sameBytes(o.bytes,old.bytes)}))throw fail('stale','Die Ablage wurde vor dem Löschen geändert.');if(previous.expires<=now()||!current()||referenceSnapshot()!==refs)throw fail('stale','Die Bestätigung oder ein Entwurf wurde geändert.');for(const item of chosen)transaction.objectStore('objects').delete(item.id);transaction.objectStore('meta').put({id:'usage',size:data.usage.size-chosen.reduce((n,x)=>n+x.size,0),count:data.usage.count-chosen.length});set({deleted:chosen.length,bytes:chosen.reduce((n,x)=>n+x.size,0)})})));return{deleted:chosen.length,bytes:chosen.reduce((n,x)=>n+x.size,0),recordsPreserved:true}})}
 return Object.freeze({acquireRead,withRead,prepare,commit,cleanupAvailable:!!locks?.request,
  async put(value,lease,current=()=>true){check(lease,current);if(Object.prototype.toString.call(value)!=='[object Uint8Array]'||!value.byteLength||value.byteLength>maximum)throw fail('limit','Ein Video darf höchstens16MB enthalten.');const bytes=new Uint8Array(value),id=await hash(bytes);check(lease,current);await tx('readwrite',({transaction,get,set})=>get('meta','usage',u=>get('objects',id,old=>{check(lease,current);const used=usage(u);if(old){record(old);if(!sameBytes(old.bytes,bytes.buffer))throw fail('corrupt','Ein gespeichertes Video wurde verändert.');set(true);return}if(used.size+bytes.length>maxBytes||used.count+1>maxObjects)throw fail('quota','Die lokale Videoablage ist voll. Öffnen Sie Videoablage verwalten.');transaction.objectStore('objects').put({id,size:bytes.length,bytes:bytes.buffer});transaction.objectStore('meta').put({id:'usage',size:used.size+bytes.length,count:used.count+1});set(true)})));check(lease,current);return Object.freeze({version:1,digest:id,size:bytes.length})},
  async get(ref,lease,current=()=>true){check(lease,current);if(!validRef(ref))throw fail('reference','Der Videoverweis ist ungültig.');const value=await tx('readonly',({get,set})=>get('objects',ref.digest,set));check(lease,current);if(!value)throw fail('missing','Die Videobytes fehlen. Wählen Sie die ursprüngliche Datei erneut.');record(value);if(value.id!==ref.digest||value.size!==ref.size||await hash(value.bytes)!==ref.digest)throw fail('corrupt','Das gespeicherte Video wurde verändert.');check(lease,current);return new Uint8Array(value.bytes.slice(0))}
 });
}
