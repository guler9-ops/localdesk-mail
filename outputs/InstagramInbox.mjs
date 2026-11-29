import {randomUUID,createHash} from 'node:crypto';
const object=v=>!!v&&typeof v==='object'&&!Array.isArray(v),numeric=v=>typeof v==='string'&&/^\d{1,28}$/.test(v),id=v=>typeof v==='string'&&/^[-A-Za-z0-9_:+=/.$]{1,512}$/.test(v)&&!['.','..'].includes(v);
const exact=(v,keys)=>object(v)&&Object.keys(v).every(k=>keys.includes(k));
const fail=(status,message)=>{throw Object.assign(Error(message),{status})};
const hash=v=>createHash('sha256').update(JSON.stringify(v)).digest('hex');
const stamp=v=>typeof v==='string'&&Number.isFinite(Date.parse(v))?new Date(v).toISOString():null;
function normalized(row,context,recipient){
 if(!id(row?.id)||!stamp(row.created_time))return null;const from=row.from?.id,to=row.to?.data;
 const pair=numeric(from)&&Array.isArray(to)&&to.length===1&&numeric(to[0]?.id)&&from!==to[0].id&&(from===context.entry.account||to[0].id===context.entry.account);
 const other=pair?(from===context.entry.account?to[0].id:from):null,bound=!!other&&(!recipient||other===recipient);
 const unsupported=!bound||row.is_unsupported===true||row.message!==undefined&&typeof row.message!=='string';
 const text=!unsupported&&typeof row.message==='string'?row.message:'';if(Buffer.byteLength(text)>200000)return null;
 return {id:row.id,createdAt:stamp(row.created_time),incoming:from===other,unassigned:!bound,text,unsupported,recipient:other,
  ...(bound?{from,to:to[0].id,name:String((from===other?row.from:to[0]).username||'Instagram-Kontakt').replace(/[\x00-\x1f\x7f]/g,' ').slice(0,160)}:{})};
}
export function createInstagramInbox({resolve,now=Date.now}={}){
 if(typeof resolve!=='function')throw Error('Instagram-Quellprüfung fehlt.');const proofs=new Map(),views=new WeakMap();
 const publish=(context,result)=>{context.assertCurrent();views.set(result,context);return {...result,...(context.entry.login==='facebook-page'?{instagramSender:{login:'facebook-page',page:context.entry.page,account:context.entry.account}}:{})}};
 // Associate the actual published object, never a caller-supplied identity.
 const view=(context,result)=>{const out=publish(context,result);views.set(out,context);return out};
 function keep(row){for(const[k,v]of proofs)if(v.expires<=now())proofs.delete(k);if(proofs.size>=300)fail(429,'Zu viele offene Instagram-Abfragen. Öffnen Sie den Eingang später neu.');const key=randomUUID();proofs.set(key,{...row,expires:now()+300000});return key}
 function lookup(key,kind){const row=typeof key==='string'&&proofs.get(key);if(!row||row.kind!==kind||row.expires<=now())fail(410,'Diese Instagram-Auswahl ist abgelaufen. Rufen Sie die Unterhaltungen neu ab und wählen Sie erneut.');return row}
 const bounded=signal=>signal?AbortSignal.any([signal,AbortSignal.timeout(25000)]):AbortSignal.timeout(25000);
 async function read(context,path,params,http,signal){
  context.assertCurrent();signal.throwIfAborted();const host=context.entry.login==='facebook-page'?'graph.facebook.com':'graph.instagram.com';
  const url=new URL('https://'+host+'/'+context.entry.version+'/'+path);for(const[k,v]of Object.entries(params))url.searchParams.set(k,String(v));
  let response,data;try{response=await http(url.href,{method:'GET',headers:{Authorization:'Bearer '+context.entry.token},redirect:'error',signal:AbortSignal.any([signal,AbortSignal.timeout(10000)])});
   let count=0;const chunks=[];for await(const chunk of response.body||[]){signal.throwIfAborted();count+=chunk.length;if(count>2097152)fail(502,'Instagram hat zu viele Daten geliefert.');chunks.push(chunk)}
   data=JSON.parse(new TextDecoder('utf-8',{fatal:true,ignoreBOM:true}).decode(Buffer.concat(chunks)));
  }catch(error){if(error.status)throw error;fail(502,'Instagram konnte nicht vollständig gelesen werden. Es wurde nichts gesendet.');}
  context.assertCurrent();signal.throwIfAborted();if(!response.ok||data?.error){const code=data?.error?.code;
   if(response.status===401||[102,190].includes(code))fail(401,'Der Instagram-Zugang ist abgelaufen oder ungültig. Verbinden Sie denselben Loginmodus erneut.');
   if(code>=200&&code<=299)fail(403,'Meta hat den Nachrichtenlesezugriff für dieses professionelle Instagram-Konto und diesen Loginmodus nicht freigegeben.');
   if(response.status===429||[4,17,32,613,80004,80006].includes(code))fail(429,'Meta begrenzt den Instagram-Abruf. Warten Sie und laden Sie später ausdrücklich neu.');
   if(response.status===403)fail(403,'Instagram hat den Lesezugriff abgelehnt. Ein Token allein bestätigt keine Nachrichtenrechte.');
   if(response.status===404||code===100)fail(410,'Diese Nachricht oder Unterhaltung ist bei Meta nicht mehr abrufbar. Ältere Nachrichtendetails sind begrenzt.');
   fail(502,'Meta hat die Instagram-Daten nicht bereitgestellt.');
  }return data;
 }
 async function source(context,http,signal){context.assertCurrent();if(context.entry.login==='facebook-page'){
  const data=await read(context,'me',{fields:'id,connected_instagram_account'},http,signal);
  if(data.id!==context.entry.page||data.connected_instagram_account?.id!==context.entry.account)fail(409,'Diese Facebook-Seite ist nicht mehr mit dem ursprünglichen professionellen Instagram-Konto verbunden.');
 }}
 const listPath=context=>(context.entry.login==='facebook-page'?context.entry.page:context.entry.account)+'/conversations';
 const listParams=context=>({platform:context.entry.login==='facebook-page'?'INSTAGRAM':'instagram',fields:'id,updated_time',limit:5});
 async function ids(context,conversation,http,signal){const data=await read(context,encodeURIComponent(conversation),{fields:'messages.limit(20){id,created_time}'},http,signal);
  if(data.id!==conversation||!Array.isArray(data.messages?.data)||data.messages.data.length>100)fail(502,'Instagram hat keine eindeutig zugeordnete Nachrichtenliste geliefert.');
  const rows=data.messages.data;if(rows.some(r=>!id(r?.id)||!stamp(r.created_time))||new Set(rows.map(r=>r.id)).size!==rows.length)fail(502,'Instagram hat ungültige Nachrichtenkennungen geliefert.');
  return [...rows].sort((a,b)=>Date.parse(b.created_time)-Date.parse(a.created_time)||a.id.localeCompare(b.id)).slice(0,20);
 }
 async function detail(context,messageId,http,signal){const data=await read(context,encodeURIComponent(messageId),{fields:'id,created_time,from,to,message'},http,signal);if(data.id!==messageId)fail(502,'Instagram hat eine andere Nachrichtenkennung geliefert.');return data}
 async function membership(proof,http,signal){await source(proof.context,http,signal);const data=await read(proof.context,listPath(proof.context),{...listParams(proof.context),user_id:proof.recipient,limit:20},http,signal);
  if(!Array.isArray(data.data)||data.data.length>20||!data.data.some(row=>row?.id===proof.conversation))fail(409,'Die Unterhaltung gehört nicht mehr nachweisbar zum ursprünglichen Instagram-Konto und Empfänger.');
 }
 async function collect(rows,fn){const results=new Array(rows.length);let index=0,failure;await Promise.allSettled([0,1].map(async()=>{while(index<rows.length&&!failure){const n=index++;try{results[n]=await fn(rows[n])}catch(error){failure=error;throw error}}}));if(failure)throw failure;return results}
 function next(data,proof){if(!data.paging?.next)return undefined;const after=data.paging?.cursors?.after;
  if(typeof after!=='string'||!after||after.length>2048||!/^[!-~]+$/.test(after)||proof.seen.includes(after))fail(502,'Instagram hat eine wiederholte oder ungültige Seitenposition geliefert.');
  if(proof.page>=10)return undefined;return keep({...proof,after,page:proof.page+1,seen:[...proof.seen,after]});
 }
 return {
  assertCurrent(result){const context=views.get(result);if(!context)fail(409,'Diese Instagram-Antwort ist nicht mehr gültig.');context.assertCurrent()},
  async conversations(input,http=fetch,outer){
   if(!exact(input,['senderLock','cursor'])||!object(input.senderLock))fail(400,'Wählen Sie zuerst den verbundenen Instagram-Loginmodus.');const signal=bounded(outer);
   const proof=input.cursor===undefined?{kind:'conversations',context:await resolve(input.senderLock),page:1,seen:[]}:lookup(input.cursor,'conversations');
   if(Object.keys(input.senderLock).some(key=>!['account','version','login','page'].includes(key))||!['account','version','login','page'].every(key=>proof.context.senderLock[key]===input.senderLock[key]))fail(409,'Der Instagram-Loginmodus wurde gewechselt.');await source(proof.context,http,signal);
   const data=await read(proof.context,listPath(proof.context),{...listParams(proof.context),...(proof.after?{after:proof.after}:{})},http,signal);
   if(!Array.isArray(data.data)||data.data.length>5)fail(502,'Instagram hat keine begrenzte Unterhaltungsliste geliefert.');let unsupported=0;
   const candidates=await collect(data.data,async row=>{if(!id(row?.id)){unsupported++;return null}try{
    const latest=await ids(proof.context,row.id,http,signal);if(!latest.length){unsupported++;return null}const m=normalized(await detail(proof.context,latest[0].id,http,signal),proof.context);
    if(!m||m.unassigned){unsupported++;return null}const selection=keep({kind:'conversation',context:proof.context,conversation:row.id,recipient:m.recipient,name:m.name});return {selection,recipient:m.recipient,name:m.name,...(stamp(row.updated_time)?{updatedAt:stamp(row.updated_time)}:{})};
   }catch(error){if(error.status!==410)throw error;unsupported++;return null}});
   return view(proof.context,{senderLock:proof.context.senderLock,items:candidates.filter(Boolean),unsupported,cursor:next(data,proof),partial:!!data.paging?.next,limited:!!data.paging?.next&&proof.page>=10});
  },
  async messages(input,http=fetch,outer){
   if(!exact(input,['selection']))fail(400,'Instagram zeigt ausschließlich die aktuellsten zwanzig Nachrichtendetails ohne ältere Detailseiten.');const signal=bounded(outer),proof=lookup(input.selection,'conversation');await membership(proof,http,signal);
   const latest=await ids(proof.context,proof.conversation,http,signal);let unsupported=0;
   const items=await collect(latest,async row=>{try{const m=normalized(await detail(proof.context,row.id,http,signal),proof.context,proof.recipient);if(!m){unsupported++;return null}if(m.unsupported)unsupported++;return {...m,...(m.incoming&&!m.unsupported?{reply:keep({kind:'reply',proof,message:m,hash:hash(m)})}:{})}}catch(error){if(error.status!==410)throw error;unsupported++;return {id:row.id,createdAt:stamp(row.created_time),incoming:false,unassigned:true,text:'',unsupported:true,unavailable:true}}});
   const shown=items.filter(Boolean).sort((a,b)=>a.createdAt.localeCompare(b.createdAt)||a.id.localeCompare(b.id));if(Buffer.byteLength(JSON.stringify(shown))>2097152)fail(502,'Die Instagram-Nachrichtenseite ist zu groß. Es wurden keine Texte still gekürzt.');
   return view(proof.context,{senderLock:proof.context.senderLock,name:proof.name,recipient:proof.recipient,items:shown,unsupported,latestOnly:true});
  },
  async reply(input,http=fetch,outer){
   if(!exact(input,['reply']))fail(400,'Ungültige Instagram-Auswahl.');const signal=bounded(outer),saved=lookup(input.reply,'reply'),proof=saved.proof;await membership(proof,http,signal);
   if(!(await ids(proof.context,proof.conversation,http,signal)).some(row=>row.id===saved.message.id))fail(410,'Diese Nachricht gehört nicht mehr zu den aktuellsten abrufbaren Details. Wählen Sie erneut.');
   const fresh=normalized(await detail(proof.context,saved.message.id,http,signal),proof.context,proof.recipient);if(!fresh||!fresh.incoming||fresh.unsupported||hash(fresh)!==saved.hash)fail(409,'Die ursprüngliche Nachricht wurde geändert oder ist nicht mehr eindeutig lesbar.');
   const mode=proof.context.entry.login==='facebook-page'?'facebook-page':'instagram-login';return view(proof.context,{senderLock:proof.context.senderLock,recipient:proof.recipient,conversationAccount:proof.context.entry.account,instagramReplyContext:{conversationId:proof.conversation,messageId:fresh.id,account:proof.context.entry.account,recipient:proof.recipient,mode,...(mode==='facebook-page'?{page:proof.context.entry.page}:{})}});
  }
 };
}
