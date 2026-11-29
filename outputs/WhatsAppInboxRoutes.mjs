import {whatsappRawLimit} from './WhatsAppInboxProtocol.mjs';
async function raw(req,limit,signal){
 const parts=[];let size=0;
 signal.throwIfAborted();
 for await(const part of req.iterator({destroyOnReturn:false})){signal.throwIfAborted();size+=part.length;if(size>limit)throw Object.assign(Error('Die WhatsApp-Datei ist zu groß.'),{status:413});parts.push(part)}
 return Buffer.concat(parts);
}
const json=bytes=>{if(bytes[0]===0xef&&bytes[1]===0xbb&&bytes[2]===0xbf)throw Error();return JSON.parse(new TextDecoder('utf-8',{fatal:true,ignoreBOM:true}).decode(bytes))};
export async function whatsappInboxRoute(req,res,{social,browserAuthorized,respond}){
 const url=new URL(req.url,'http://127.0.0.1'),callback=url.pathname==='/webhooks/v1/whatsapp',paired=url.pathname.startsWith('/bridge/channels/whatsapp/inbox/');
 if(!callback&&!paired)return false;
 const controller=new AbortController(),abort=()=>{if(!res.writableEnded){controller.abort();req.destroy?.()}};req.once?.('aborted',abort);res.once?.('close',abort);if(req.aborted||res.destroyed)controller.abort();
 const timeout=setTimeout(abort,15000);timeout.unref?.();
 try{
  if(paired&&!browserAuthorized){respond(res,403,{error:'Koppeln Sie diesen Browser mit Outlook Lokal.'});return true}
  if(callback&&req.method==='GET'){
   const verified=await social.whatsappVerification(url.searchParams);controller.signal.throwIfAborted();verified.assertCurrent();const challenge=verified.challenge;
   res.writeHead(200,{'Content-Type':'text/plain; charset=utf-8','Cache-Control':'no-store','Referrer-Policy':'no-referrer'});res.end(challenge);return true;
  }
  if(req.method!=='POST'||callback&&url.search){respond(res,400,{error:'Ungültige WhatsApp-Empfangsanfrage.'});return true}
  if(callback){const receipt=await social.whatsappReceive(await raw(req,whatsappRawLimit,controller.signal),req.headers['x-hub-signature-256'],controller.signal);receipt.assertCurrent();respond(res,200,{received:true,...receipt});return true}
  let input;try{input=json(await raw(req,1500000,controller.signal))}catch(error){if(error.status)throw error;throw Object.assign(Error('Die WhatsApp-Eingabe ist kein gültiges UTF-8-JSON.'),{status:400})}
  const action=url.pathname.split('/').at(-1);let result;
  if(action==='configure')result=await social.setupWhatsAppReceiver(input);
  else if(action==='import'){
   if(!input||Object.keys(input).sort().join(',')!=='data,signature'||typeof input.data!=='string'||input.data.length>1400000||!/^[A-Za-z0-9+/]*={0,2}$/.test(input.data))throw Object.assign(Error('Wählen Sie die signierte Originaldatei und ihre Signatur.'),{status:400});
   const bytes=Buffer.from(input.data,'base64');if(bytes.toString('base64')!==input.data)throw Object.assign(Error('Die Originaldatei ist ungültig kodiert.'),{status:400});
   result=await social.whatsappReceive(bytes,input.signature,controller.signal);
  }else if(['list','reply','export'].includes(action))result=await social.whatsappInbox(action,input,controller.signal);
  else throw Object.assign(Error('Unbekannte WhatsApp-Eingangsaktion.'),{status:404});
  controller.signal.throwIfAborted();result.assertCurrent?.();respond(res,200,{result});return true;
 }catch(error){respond(res,error.status||502,{error:error.status?error.message:'Der WhatsApp-Eingang konnte nicht sicher verarbeitet werden. Es wurde keine Nachricht gesendet.'});return true}
 finally{clearTimeout(timeout);req.removeListener?.('aborted',abort);res.removeListener?.('close',abort)}
}
