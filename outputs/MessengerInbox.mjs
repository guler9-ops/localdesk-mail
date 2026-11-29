import {randomUUID,createHash} from 'node:crypto';
const object=v=>!!v&&typeof v==='object'&&!Array.isArray(v),numeric=v=>typeof v==='string'&&/^\d{1,28}$/.test(v);
const graphId=v=>typeof v==='string'&&/^[-A-Za-z0-9_:+=/.$]{1,512}$/.test(v)&&v!=='.'&&v!=='..';
const token=v=>typeof v==='string'&&/^[a-f0-9-]{36}$/.test(v);
const exact=(v,keys)=>object(v)&&Object.keys(v).every(k=>keys.includes(k));
const fail=(status,message)=>{throw Object.assign(Error(message),{status})};
const label=v=>typeof v==='string'?v.replace(/[\x00-\x1f\x7f]/g,' ').slice(0,160):'';
const digest=v=>createHash('sha256').update(JSON.stringify(v)).digest('hex');
function participants(value,page){
 const rows=value?.participants?.data;
 if(!Array.isArray(rows)||rows.length!==2||!rows.every(r=>numeric(r?.id))||rows[0].id===rows[1].id||!rows.some(r=>r.id===page))return null;
 const person=rows.find(r=>r.id!==page);return {recipient:person.id,name:label(person.name)};
}
function message(row,proof){
 if(!graphId(row?.id)||typeof row.created_time!=='string'||!Number.isFinite(Date.parse(row.created_time)))return null;
 const from=row.from?.id,to=row.to?.data;
 const bound=numeric(from)&&Array.isArray(to)&&to.length===1&&numeric(to[0]?.id)&&
  (from===proof.recipient&&to[0].id===proof.context.entry.account||from===proof.context.entry.account&&to[0].id===proof.recipient);
 const unsupported=!bound||row.is_unsupported===true||row.message!==undefined&&typeof row.message!=='string';
 const text=!unsupported&&typeof row.message==='string'?row.message:'';
 if(Buffer.byteLength(text)>200000)return null;
 return {id:row.id,createdAt:new Date(row.created_time).toISOString(),incoming:from===proof.recipient,unassigned:!bound,text,unsupported,
  noText:!text,...(!unsupported?{from,to:to[0].id}:{})};
}
export function createMessengerInbox({resolve,now=Date.now}={}){
 if(typeof resolve!=='function')throw Error('Messenger-Quellprüfung fehlt.');
 const proofs=new Map(),views=new WeakMap();
 const publish=(context,result)=>{context.assertCurrent();views.set(result,context);return result};
 function keep(value){for(const [id,p]of proofs)if(p.expiresAt<=now())proofs.delete(id);if(proofs.size>=300)fail(429,'Zu viele offene Messenger-Abfragen. Öffnen Sie den Eingang später neu.');const id=randomUUID();proofs.set(id,{...value,expiresAt:now()+300000});return id}
 function lookup(id,kind){const p=token(id)&&proofs.get(id);if(!p||p.kind!==kind||p.expiresAt<=now())fail(410,'Diese Messenger-Auswahl ist abgelaufen. Laden Sie die Unterhaltung erneut.');return p}
 async function read(context,path,params,http,externalSignal){
  context.assertCurrent();externalSignal?.throwIfAborted();
  const url=new URL('https://graph.facebook.com/'+context.entry.version+'/'+path);for(const[k,v]of Object.entries(params))url.searchParams.set(k,String(v));
  const signal=externalSignal?AbortSignal.any([externalSignal,AbortSignal.timeout(10000)]):AbortSignal.timeout(10000);
  let response,data;
  try{
   response=await http(url.href,{method:'GET',headers:{Authorization:'Bearer '+context.entry.token},redirect:'error',signal});
   const chunks=[];let count=0;for await(const chunk of response.body||[]){signal.throwIfAborted();count+=chunk.length;if(count>2097152)fail(502,'Messenger hat zu viele Daten geliefert. Laden Sie eine kleinere Seite neu.');chunks.push(chunk)}
   data=JSON.parse(new TextDecoder('utf-8',{fatal:true,ignoreBOM:true}).decode(Buffer.concat(chunks)));
  }catch(error){if(error.status)throw error;fail(502,'Messenger konnte nicht vollständig gelesen werden. Es wurde keine Nachricht gesendet.');}
  context.assertCurrent();signal.throwIfAborted();
  if(!response.ok||data?.error){const code=data?.error?.code;
   if(response.status===401||[102,190].includes(code))fail(401,'Der Facebook-Zugang ist abgelaufen oder ungültig. Verbinden Sie dieselbe Seite erneut.');
   if(code>=200&&code<=299)fail(403,'Meta hat den Messenger-Lesezugriff für diese Seite nicht freigegeben. Prüfen Sie Page-Token, MESSAGING-Aufgabe und die für diesen Lese-Endpunkt benötigten App-Rechte.');
   if(response.status===429||[4,17,32,613,80004,80006].includes(code))fail(429,'Meta begrenzt den Messenger-Abruf. Warten Sie und laden Sie später ausdrücklich neu.');
   if(response.status===403)fail(403,'Meta hat den Messenger-Lesezugriff abgelehnt. Die Verbindung allein belegt noch keine Nachrichtenberechtigung.');
   fail(502,'Meta hat die angeforderten Messenger-Daten nicht bereitgestellt.');
  }return data;
 }
 function next(data,proof){const after=data?.paging?.cursors?.after;if(!data?.paging?.next)return undefined;if(typeof after!=='string'||!after||after.length>2048||!/^[!-~]+$/.test(after)||proof.seen?.includes(after))fail(502,'Die Messenger-Seitenfolge ist unvollständig oder wiederholt sich. Laden Sie die Liste neu.');if(proof.page>=10)return undefined;return keep({...proof,after,page:proof.page+1,seen:[...(proof.seen||[]),after]})}
 async function membership(proof,http,signal){const data=await read(proof.context,encodeURIComponent(proof.conversation),{fields:'id,participants{id,name}'},http,signal),person=participants(data,proof.context.entry.account);if(data.id!==proof.conversation||!person||person.recipient!==proof.recipient)fail(409,'Die Unterhaltung gehört nicht mehr eindeutig zur ursprünglichen Seite und Person. Laden Sie den Eingang neu.');}
 return {
  assertCurrent(result){const context=views.get(result);if(!context)fail(409,'Diese Messenger-Antwort ist nicht mehr gültig.');context.assertCurrent()},
  async conversations(input,http=fetch,signal){
   if(!exact(input,['senderLock','cursor'])||!object(input.senderLock))fail(400,'Wählen Sie zuerst die verbundene Facebook-Seite.');
   let proof;if(input.cursor!==undefined){proof=lookup(input.cursor,'conversations');if(JSON.stringify(proof.context.senderLock)!==JSON.stringify(input.senderLock))fail(409,'Der ursprüngliche Absender wurde gewechselt.');proof.context.assertCurrent()}
   else proof={kind:'conversations',context:await resolve(input.senderLock),page:1,seen:[]};
   const data=await read(proof.context,proof.context.entry.account+'/conversations',{platform:'MESSENGER',fields:'id,participants{id,name},updated_time',limit:20,...(proof.after?{after:proof.after}:{})},http,signal);
   if(!Array.isArray(data.data)||data.data.length>20)fail(502,'Messenger hat keine begrenzte Unterhaltungsliste geliefert.');
   const items=[];let unsupported=0;for(const row of data.data){const person=participants(row,proof.context.entry.account);if(!person||!graphId(row.id)){unsupported++;continue}const p={kind:'conversation',context:proof.context,conversation:row.id,...person};items.push({selection:keep(p),name:person.name||'Messenger-Kontakt',recipient:person.recipient,...(Number.isFinite(Date.parse(row.updated_time))?{updatedAt:new Date(row.updated_time).toISOString()}:{})})}
   return publish(proof.context,{senderLock:proof.context.senderLock,items,unsupported,cursor:next(data,proof),partial:!!data.paging?.next,limited:!!data.paging?.next&&proof.page>=10});
  },
  async messages(input,http=fetch,signal){
   if(!exact(input,['selection','cursor']))fail(400,'Ungültige Messenger-Unterhaltung.');let proof=lookup(input.selection,'conversation'),paging=input.cursor===undefined?{page:1,seen:[]}:lookup(input.cursor,'messages');
   if(paging.selection&&paging.selection!==input.selection)fail(409,'Diese Seite gehört zu einer anderen Unterhaltung.');await membership(proof,http,signal);
   const data=await read(proof.context,encodeURIComponent(proof.conversation)+'/messages',{fields:'id,created_time,from{id,name},to{id,name},message,is_unsupported',limit:20,...(paging.after?{after:paging.after}:{})},http,signal);
   if(!Array.isArray(data.data)||data.data.length>20)fail(502,'Messenger hat keine begrenzte Nachrichtenseite geliefert.');
   const items=[];let unsupported=0;for(const row of data.data){const m=message(row,proof);if(!m){unsupported++;continue}if(m.unsupported)unsupported++;items.push({...m,...(m.incoming&&!m.unsupported?{reply:keep({kind:'reply',proof,message:m,hash:digest(m)})}:{})})}
   items.sort((a,b)=>a.createdAt.localeCompare(b.createdAt)||a.id.localeCompare(b.id));
   return publish(proof.context,{senderLock:proof.context.senderLock,name:proof.name||'Messenger-Kontakt',recipient:proof.recipient,items,unsupported,cursor:next(data,{kind:'messages',selection:input.selection,...paging}),partial:!!data.paging?.next,limited:!!data.paging?.next&&paging.page>=10});
  },
  async reply(input,http=fetch,signal){
   if(!exact(input,['reply']))fail(400,'Ungültiger Antwortbezug.');const saved=lookup(input.reply,'reply'),proof=saved.proof;await membership(proof,http,signal);
   const data=await read(proof.context,encodeURIComponent(saved.message.id),{fields:'id,created_time,from{id,name},to{id,name},message,is_unsupported'},http,signal),fresh=message(data,proof);
   if(!fresh||!fresh.incoming||fresh.unsupported||digest(fresh)!==saved.hash)fail(409,'Diese Nachricht wurde geändert oder ist nicht mehr eindeutig lesbar. Laden Sie die Unterhaltung neu.');
   return publish(proof.context,{senderLock:proof.context.senderLock,recipient:proof.recipient,conversationAccount:proof.context.entry.account,facebookReply:{mid:fresh.id,account:proof.context.entry.account,recipient:proof.recipient}});
  }
 };
}
