import {schedulingPollPage} from './SchedulingPollPage.mjs';
import {randomUUID} from 'node:crypto';
import {endpoint,route,headersFor,limits,uuid,exact,plain,failure,remoteOpenApi} from './ConnectorProtocol.mjs';

const text={503:'Die lokale Outlook-Verbindung ist nicht verfügbar.',504:'Der Ausgang ist unklar. Diesen Aufruf nicht automatisch wiederholen.'};
function send(res,status,value,extra={}){
 if(res.destroyed||res.writableEnded)return;
 res.writeHead(status,{'Content-Type':'application/json; charset=utf-8','Cache-Control':'no-store','X-Content-Type-Options':'nosniff','Referrer-Policy':'no-referrer',...extra});res.end(JSON.stringify(value));
}
function rawResponse(res,status,headers,bytes){
 if(res.destroyed||res.writableEnded)return;
 res.writeHead(status,{'Cache-Control':'no-store','X-Content-Type-Options':'nosniff','Referrer-Policy':'no-referrer',...headers});res.end(bytes);
}
export async function readBody(req,max,signal){
 const chunks=[];let length=0;signal?.throwIfAborted();
 const timer=setTimeout(()=>req.destroy?.(failure(408,'Die Übertragung ist abgelaufen.')),15000);timer.unref?.();
 try{const stream=typeof req.iterator==='function'?req.iterator({destroyOnReturn:false}):req;
  for await(const chunk of stream){signal?.throwIfAborted();length+=chunk.length;if(length>max)throw failure(413,'Die Connector-Anfrage ist zu groß.');chunks.push(Buffer.from(chunk));}
  return Buffer.concat(chunks);
 }finally{clearTimeout(timer)}
}
function json(bytes){
 try{if(bytes.subarray(0,3).equals(Buffer.from([239,187,191])))throw Error();return JSON.parse(new TextDecoder('utf-8',{fatal:true,ignoreBOM:true}).decode(bytes))}
 catch{throw failure(400,'Gültiges JSON in UTF-8 ohne Byte Order Mark ist erforderlich.');}
}
function signed(req,bytes){
 const peer=req.headers['x-connector-peer'],counter=req.headers['x-connector-counter'],signature=req.headers['x-connector-signature'];
 return {input:{method:req.method,path:req.url,peer,counter,body:bytes},signature};
}
const frameHeaders=request=>headersFor(request.kind,request.method,{...request.headers});
export function createConnectorService({store,origin,clock=Date.now,requestTimeout=90000,callbackTimeout=10000,pollTimeout=25000}={}){
 origin=endpoint(origin);const host=new URL(origin).hostname;
 const jobs=new Map(),waiters=new Map(),connections=new Map(),cancellations=new Map(),active=new Set(),incoming=new Set();let retired=false;
 function finish(job,status,value){
  if(!jobs.delete(job.id))return;clearTimeout(job.timer);job.cleanup();send(job.res,status,value,{'X-Outlook-Connector-Outcome':job.assigned?'unknown':'not_dispatched'});job.resolve();
 }
 function lose(job,reason){
  if(job.assigned){const list=cancellations.get(job.peer)||[];if(list.length<32)list.push({id:job.id,session:job.assigned});cancellations.set(job.peer,list);}
  finish(job,job.assigned?504:503,{error:text[job.assigned?504:503],reason});deliver(job.peer);
 }
 function closeWaiter(peer,status=409){
  const waiter=waiters.get(peer);if(!waiter)return;waiters.delete(peer);clearTimeout(waiter.timer);waiter.cleanup();send(waiter.res,status,{error:'Diese Geräteverbindung wurde beendet.'});waiter.resolve();
 }
 function deliver(peer){
  const waiter=waiters.get(peer);if(!waiter)return;
  try{store.assertPeer(peer,waiter.session)}catch{closeWaiter(peer,403);return}
  const cancellation=(cancellations.get(peer)||[]).find(item=>item.session===waiter.session);
  let value;
  if(cancellation){cancellations.set(peer,(cancellations.get(peer)||[]).filter(item=>item!==cancellation));value={cancel:cancellation.id};}
  else if(waiter.capacity){
   const job=[...jobs.values()].find(job=>job.peer===peer&&!job.assigned&&job.expiresAt>clock());
   if(job){job.assigned=waiter.session;value={request:job.frame};}
  }
  if(!value)return;
  waiters.delete(peer);clearTimeout(waiter.timer);waiter.cleanup();send(waiter.res,200,{v:1,session:waiter.session,...value});waiter.resolve();
 }
 function invalidate(peer){closeWaiter(peer,403);for(const job of [...jobs.values()])if(job.peer===peer)lose(job,'connection_changed');connections.delete(peer);}
 async function publicRequest(req,res,url){
  const match=url.pathname.match(/^\/c\/([A-Za-z0-9_-]{24,64})\//);if(!match)throw failure(404,'Unbekannte Connector-Route.');
  const allowed=route(match[1],req.method,req.url),peer=store.peerForPublic(match[1]),connection=peer&&connections.get(peer.id);
  if(!peer||!connection||connection.session!==peer.session||clock()-connection.seen>35000)throw failure(503,text[503]);
  if(!connection[allowed.kind==='api'?'api':allowed.kind==='scheduling'?'scheduling':allowed.kind==='metaInbox'?'metaInbox':'whatsapp'])throw failure(403,'Dieser Bereich ist auf dem lokalen Gerät nicht freigegeben.');
  if(allowed.kind==='scheduling'&&allowed.page){if(req.headers['transfer-encoding']||req.headers['content-length']&&req.headers['content-length']!=='0')throw failure(400,'Diese Antwortseite übernimmt keinen Requestbody.');rawResponse(res,200,{'Content-Type':'text/html; charset=utf-8','Content-Security-Policy':schedulingPollPage.csp},schedulingPollPage.bytes);return}
  if(jobs.size>=limits.queue)throw failure(429,'Zu viele offene Connector-Aufrufe.');
  const headers=frameHeaders({...allowed,method:req.method,headers:req.headers});
  const bytes=await readBody(req,allowed.bodyLimit);store.assertPeer(peer.id,connection.session);
  if(retired||connections.get(peer.id)!==connection)throw failure(503,text[503]);
  if(jobs.size>=limits.queue)throw failure(429,'Zu viele offene Connector-Aufrufe.');
  const id=randomUUID(),expiresAt=clock()+(['whatsapp','metaInbox'].includes(allowed.kind)?callbackTimeout:requestTimeout);
  await new Promise(resolve=>{
   const gone=()=>{if(!res.writableEnded)lose(job,'caller_closed')};
   const job={id,peer:peer.id,kind:allowed.kind,method:req.method,path:allowed.path,res,resolve,assigned:null,expiresAt,
    frame:{v:1,id,method:req.method,path:allowed.path,headers,body:bytes.toString('base64'),expiresAt},
    cleanup(){req.removeListener?.('aborted',gone);res.removeListener?.('close',gone)}};
   job.timer=setTimeout(()=>lose(job,'deadline'),Math.max(1,expiresAt-clock()));job.timer.unref?.();jobs.set(id,job);req.once?.('aborted',gone);res.once?.('close',gone);deliver(peer.id);
  });
 }
 async function control(req,res,path){
  if(req.method!=='POST'||req.url!==path)throw failure(404,'Unbekannte Connector-Steuerroute.');
  if(path!=='/connector/v1/pair'&&!store.hasPeer(req.headers['x-connector-peer']))throw failure(403,'Die Geräteverbindung ist nicht gültig.');
  const bytes=await readBody(req,path==='/connector/v1/result'?limits.wire:2048),body=json(bytes),auth=signed(req,bytes);
  if(path==='/connector/v1/pair'){
   if(!exact(body,['v','device','publicKey','code'])||body.v!==1)throw failure(400,'Ungültige Paarung.');
   const result=store.pair({id:body.device,publicKey:body.publicKey,code:body.code},auth.input,auth.signature);send(res,200,{v:1,...result});return;
  }
  if(path==='/connector/v1/connect'){
   if(!(exact(body,['v','api','whatsapp'])||exact(body,['v','api','whatsapp','scheduling'])||exact(body,['v','api','whatsapp','metaInbox'])||exact(body,['v','api','whatsapp','scheduling','metaInbox']))||body.v!==1||typeof body.api!=='boolean'||typeof body.whatsapp!=='boolean'||Object.hasOwn(body,'scheduling')&&typeof body.scheduling!=='boolean'||Object.hasOwn(body,'metaInbox')&&body.metaInbox!==true)throw failure(400,'Ungültige Geräteverbindung.');
   const result=store.connect(auth.input,auth.signature);invalidate(result.id);connections.set(result.id,{session:result.session,seen:clock(),api:body.api,whatsapp:body.whatsapp,scheduling:body.scheduling===true,metaInbox:body.metaInbox===true});send(res,200,{v:1,...result,features:['scheduling-poll-v1','meta-inbox-push-v1']});return;
  }
  const peer=store.accept(auth.input,auth.signature);
  if(!plain(body)||body.v!==1||!uuid(body.session))throw failure(400,'Ungültige Geräteanfrage.');
  store.assertPeer(peer.id,body.session);const connection=connections.get(peer.id);
  if(!connection||connection.session!==body.session)throw failure(409,'Verbinden Sie das lokale Gerät erneut.');
  connection.seen=clock();
  if(path==='/connector/v1/disconnect'){
   if(!exact(body,['v','session']))throw failure(400,'Ungültige Trennung.');store.disconnect(peer.id,body.session);invalidate(peer.id);send(res,200,{v:1,disconnected:true});return;
  }
  if(path==='/connector/v1/poll'){
   if(!exact(body,['v','session','capacity'])||!Number.isInteger(body.capacity)||body.capacity<0||body.capacity>limits.workers)throw failure(400,'Ungültige Abrufkapazität.');
   if(waiters.has(peer.id))closeWaiter(peer.id,409);
   await new Promise(resolve=>{
    const gone=()=>{if(waiters.get(peer.id)===waiter){waiters.delete(peer.id);clearTimeout(waiter.timer);waiter.cleanup();resolve()}};
    const waiter={res,session:body.session,capacity:body.capacity,resolve,cleanup(){req.removeListener?.('aborted',gone);res.removeListener?.('close',gone)}};
    // A zero-credit poll can carry cancellation only. Return it promptly so
    // freed workers advertise new capacity without aborting an assigned poll.
    waiter.timer=setTimeout(()=>{if(waiters.get(peer.id)!==waiter)return;waiters.delete(peer.id);waiter.cleanup();try{store.assertPeer(peer.id,body.session);send(res,200,{v:1,session:body.session})}catch{send(res,403,{error:'Die Geräteverbindung wurde widerrufen.'})}resolve()},body.capacity?pollTimeout:Math.min(pollTimeout,1000));waiter.timer.unref?.();
    waiters.set(peer.id,waiter);req.once?.('aborted',gone);res.once?.('close',gone);deliver(peer.id);
   });return;
  }
  if(path==='/connector/v1/result'){
   if(!exact(body,['v','session','job','outcome','status','headers','body'])||!uuid(body.job)||!['response','unknown','not_dispatched'].includes(body.outcome)||!Number.isInteger(body.status)||body.status<200||body.status>599||!plain(body.headers)||
    Object.keys(body.headers).some(key=>!['content-type','retry-after'].includes(key)||typeof body.headers[key]!=='string'||!/^[\x20-\x7e]{1,200}$/.test(body.headers[key]))||typeof body.body!=='string')throw failure(400,'Ungültige lokale Antwort.');
   if(body.status>=300&&body.status<400||body.headers['content-type']&&!/^(application\/json|text\/plain)(;\s*charset=utf-8)?$/i.test(body.headers['content-type'])||body.headers['retry-after']&&!/^\d{1,6}$/.test(body.headers['retry-after']))throw failure(502,'Eine umgeleitete oder unbekannte lokale Antwort wird nicht übernommen.');
   const data=Buffer.from(body.body,'base64');if(data.toString('base64')!==body.body||data.length>limits.response)throw failure(413,'Die lokale Antwort ist zu groß oder ungültig.');
   const job=jobs.get(body.job);if(!job){send(res,200,{v:1,acknowledged:false});return;}
   if(job.peer!==peer.id||job.assigned!==body.session)throw failure(403,'Die Antwort gehört zu einer anderen Geräteverbindung.');
   let response=data,headers={...body.headers};
   if(['whatsapp','metaInbox'].includes(job.kind)&&job.method==='POST'&&body.status===200){const ack=json(data);if(body.outcome!=='response'||ack?.received!==true||ack?.persisted!==true)throw failure(502,'Der dauerhafte lokale Empfang wurde nicht bestätigt.');}
   if(job.path==='/api/v1/openapi.json'&&body.status===200){response=Buffer.from(JSON.stringify(remoteOpenApi(json(data),origin,peer.public_id)));headers['content-type']='application/json; charset=utf-8';}
   if(!jobs.delete(job.id))throw failure(409,'Dieser Aufruf wurde bereits abgeschlossen.');clearTimeout(job.timer);job.cleanup();rawResponse(job.res,body.status,{...headers,'X-Outlook-Connector-Outcome':body.outcome,'X-Outlook-Connector-Request':job.id},response);job.resolve();send(res,200,{v:1,acknowledged:true});return;
  }
  throw failure(404,'Unbekannte Connector-Steuerroute.');
 }
 async function handle(req,res){
  try{
   if(retired)throw failure(503,text[503]);
   if(![host,host+':443'].includes(req.headers.host))throw failure(403,'Unpassender Connector-Hostname.');
   const parsed=new URL(req.url,origin);
   if(req.url!==parsed.pathname+parsed.search||/[\x00-\x20\x7f\\#]/.test(req.url)||parsed.pathname.includes('%')||parsed.pathname.includes('//'))throw failure(400,'Ungültige Connector-URL.');
   if(parsed.pathname.startsWith('/c/'))return await publicRequest(req,res,parsed);
   if(parsed.pathname.startsWith('/connector/v1/'))return await control(req,res,parsed.pathname);
   if(parsed.pathname.startsWith('/admin/v1/')&&!parsed.search){
    const auth=req.headers.authorization;if(typeof auth!=='string'||!auth.startsWith('Bearer ')||!store.isAdmin(auth.slice(7)))throw failure(403,'Die Serververwaltung ist nicht freigegeben.');
    if(req.method==='POST'&&parsed.pathname==='/admin/v1/pair-code'){const body=json(await readBody(req,1024));if(!exact(body,['v'])||body.v!==1)throw failure(400,'Ungültige Paarungsanfrage.');send(res,200,{v:1,...store.newCode()});return;}
    if(req.method==='GET'&&parsed.pathname==='/admin/v1/peers'){send(res,200,{v:1,peers:store.peers()});return;}
    const revoke=parsed.pathname.match(/^\/admin\/v1\/peers\/([a-f0-9-]{36})\/revoke$/);
    if(req.method==='POST'&&revoke){const body=json(await readBody(req,1024));if(!exact(body,['v'])||body.v!==1)throw failure(400,'Ungültiger Widerruf.');store.revoke(revoke[1]);invalidate(revoke[1]);send(res,200,{v:1,revoked:true});return;}
   }
   throw failure(404,'Unbekannte Connector-Route.');
  }catch(error){send(res,error.status||503,{error:error.status?error.message:text[503],...(!res.headersSent?{outcome:'not_dispatched'}:{})})}
 }
 return Object.freeze({
  handler(req,res){if(active.size>=32){send(res,429,{error:'Zu viele gleichzeitige Connector-Anfragen.'},{Connection:'close'});return Promise.resolve()}const task=handle(req,res);active.add(task);incoming.add(req);task.finally(()=>{active.delete(task);incoming.delete(req)});return task},
  retire(){if(retired)return;retired=true;for(const job of [...jobs.values()])lose(job,'server_stopping');for(const peer of [...waiters.keys()])closeWaiter(peer,503);for(const req of incoming)req.destroy?.();store.retire()},
  async drain(){if(!retired)throw failure(503,'Connector zuerst anhalten.');await Promise.allSettled([...active]);await store.drain()},
 });
}
