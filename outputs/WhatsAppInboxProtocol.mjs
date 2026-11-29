import {createHmac,timingSafeEqual} from 'node:crypto';

const object=value=>!!value&&typeof value==='object'&&!Array.isArray(value);
const numeric=value=>typeof value==='string'&&/^[1-9]\d{0,27}$/.test(value);
const identifier=value=>typeof value==='string'&&value.length>0&&value.length<=512&&!/[\x00-\x1f\x7f]/.test(value);
const fail=(status,message)=>{throw Object.assign(Error(message),{status})};
export const whatsappRawLimit=1024*1024;
export const whatsappReplyTypeSupported=type=>['text','image','audio','video','document','sticker','location','contacts','interactive','button','order'].includes(type);

// Both the public callback and explicit signed import must enter here with the
// original bytes. JSON reserialization is not a signature verification method.
export function verifyWhatsAppEnvelope(bytes,signature,{secret,waba,phone,epoch},now=Date.now()){
 if(!Buffer.isBuffer(bytes)||bytes.length===0||bytes.length>whatsappRawLimit)fail(413,'Die WhatsApp-Originaldaten sind leer oder zu groß.');
 if(typeof secret!=='string'||!/^\S{16,4096}$/.test(secret)||!numeric(waba)||!numeric(phone)||!identifier(epoch))fail(503,'Der WhatsApp-Empfang ist nicht vollständig eingerichtet.');
 if(typeof signature!=='string'||!/^sha256=[a-fA-F0-9]{64}$/.test(signature))fail(403,'Die WhatsApp-Signatur fehlt oder ist ungültig.');
 const actual=Buffer.from(signature.slice(7),'hex'),expected=createHmac('sha256',secret).update(bytes).digest();
 if(!timingSafeEqual(actual,expected))fail(403,'Die WhatsApp-Signatur passt nicht zu diesem Empfangszugang.');
 let body;
 try{
  if(bytes[0]===0xef&&bytes[1]===0xbb&&bytes[2]===0xbf)throw Error();
  body=JSON.parse(new TextDecoder('utf-8',{fatal:true,ignoreBOM:true}).decode(bytes));
 }catch{fail(400,'Die signierten WhatsApp-Originaldaten sind kein gültiges UTF-8-JSON.');}
 if(!object(body)||body.object!=='whatsapp_business_account'||!Array.isArray(body.entry)||body.entry.length<1||body.entry.length>20)fail(400,'Die WhatsApp-Lieferung hat ein unbekanntes Format.');
 const messages=[],statuses=[];let changesCount=0;
 for(const entry of body.entry){
  if(!object(entry)||entry.id!==waba||!Array.isArray(entry.changes)||entry.changes.length<1||entry.changes.length>20)fail(409,'Die Lieferung gehört nicht eindeutig zum ausgewählten WhatsApp Business-Konto.');
  for(const change of entry.changes){
   if(++changesCount>50)fail(413,'Die WhatsApp-Lieferung enthält zu viele Änderungen.');
   if(!object(change)||change.field!=='messages'||!object(change.value))fail(400,'Dieser WhatsApp-Ereignistyp wird noch nicht unterstützt.');
   const value=change.value;
   if(value.messaging_product!=='whatsapp'||!object(value.metadata)||value.metadata.phone_number_id!==phone)fail(409,'Die Lieferung gehört nicht zur ausgewählten WhatsApp-Telefonnummer.');
   for(const key of ['messages','statuses'])if(value[key]!==undefined&&(!Array.isArray(value[key])||value[key].length>100))fail(413,'Die WhatsApp-Lieferung enthält eine ungültige oder zu große Liste.');
   for(const message of value.messages||[]){
    if(messages.length>=100)fail(413,'Die WhatsApp-Lieferung enthält zu viele Nachrichten.');
    if(!object(message)||!identifier(message.id)||typeof message.timestamp!=='string'||!/^\d{1,12}$/.test(message.timestamp)||!identifier(message.type))fail(400,'Eine WhatsApp-Nachricht enthält keine sichere Originalidentität.');
    const seconds=Number(message.timestamp),time=seconds*1000;
    if(!Number.isSafeInteger(time)||time<=0)fail(400,'Eine WhatsApp-Nachricht enthält keine gültige Originalzeit.');
    const recipient=typeof message.from==='string'&&/^[1-9]\d{6,14}$/.test(message.from)?message.from:null;
    if(message.from!==undefined&&!recipient)fail(400,'Die WhatsApp-Absendernummer ist ungültig.');
    if(message.type==='text'&&(!object(message.text)||typeof message.text.body!=='string'||Buffer.byteLength(message.text.body)>100000))fail(400,'Der WhatsApp-Nachrichtentext ist ungültig oder zu groß.');
    messages.push({id:message.id,waba,phone,epoch,recipient,timestamp:seconds,type:message.type,
     text:message.type==='text'?message.text.body:'',replyable:!!recipient&&time<=now&&whatsappReplyTypeSupported(message.type),
     readonlyReason:!recipient?'Für diesen Absender ist keine Telefonnummer belegt.':time>now?'Die Originalzeit liegt in der Zukunft.':!whatsappReplyTypeSupported(message.type)?'Dieser Ereignistyp wird hier nur lesbar gespeichert und belegt kein Nachrichtenfenster.':null,
     raw:message});
   }
   for(const status of value.statuses||[]){
    if(statuses.length>=100||!object(status)||!identifier(status.id)||!identifier(status.status))fail(400,'Die WhatsApp-Zustellmeldung ist ungültig oder zu groß.');
    statuses.push({id:status.id,status:status.status,raw:status});
   }
  }
 }
 return {messages,statuses};
}

export function whatsappMessageWindow(record,source,now=Date.now()){
 if(!record||record.waba!==source.waba||record.phone!==source.phone||record.epoch!==source.epoch||!record.replyable||!record.recipient||!whatsappReplyTypeSupported(record.type))return {allowed:false,reason:'Die ursprüngliche Nachricht ist für diese Empfangsverbindung nicht als Antwortziel belegt.'};
 const end=record.timestamp*1000+24*60*60*1000;
 return now>=record.timestamp*1000&&now<end?{allowed:true,until:new Date(end).toISOString()}:
  {allowed:false,reason:'Ein aktuelles 24-Stunden-Nachrichtenfenster ist hier nicht belegt. Wählen Sie ausdrücklich eine freigegebene Vorlage.'};
}
