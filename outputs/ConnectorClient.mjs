import https from 'node:https';
import http from 'node:http';
import {lookup as dnsLookup} from 'node:dns/promises';
import {duplexPair} from 'node:stream';
import {existsSync} from 'node:fs';
import {join} from 'node:path';
import {generateKeyPairSync,createPublicKey,randomUUID} from 'node:crypto';
import {openConnectorStore} from './ConnectorStore.mjs';
import {endpoint,publicAddress,signFrame,requestFrame,callDigest,limits,exact,uuid,publicId,failure,route,headersFor,sha} from './ConnectorProtocol.mjs';

const paths=new Set(['/connector/v1/pair','/connector/v1/connect','/connector/v1/poll','/connector/v1/result','/connector/v1/disconnect']);
function parse(bytes){try{if(bytes.subarray(0,3).equals(Buffer.from([239,187,191])))throw Error();return JSON.parse(new TextDecoder('utf-8',{fatal:true,ignoreBOM:true}).decode(bytes))}catch{throw failure(502,'Der Connector hat keine gültige UTF-8-Antwort geliefert.')}}
export function createPublicTransport(origin,{lookup=dnsLookup,request=https.request,administrative=false}={}){
 origin=endpoint(origin);const hostname=new URL(origin).hostname,agent=new https.Agent({keepAlive:true,maxSockets:4,maxFreeSockets:2,maxCachedSessions:0});
 return Object.freeze({
  async post(path,bytes,headers,signal){
   const admitted=administrative?(path==='/admin/v1/pair-code'||/^\/admin\/v1\/peers\/[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}\/revoke$/.test(path)):paths.has(path);
   if(!admitted||!Buffer.isBuffer(bytes)||bytes.length>limits.wire)throw failure(400,'Ungültige Connector-Steuerroute.');signal?.throwIfAborted();
   return new Promise((resolve,reject)=>{
    let settled=false,timer,aborted;const finish=(error,value)=>{if(settled)return;settled=true;clearTimeout(timer);if(aborted)signal?.removeEventListener('abort',aborted);error?reject(error):resolve(value)};
    const outgoing=request(new URL(path,origin),{method:'POST',agent,rejectUnauthorized:true,servername:hostname,headers:{'Content-Type':'application/json','Content-Length':String(bytes.length),...headers},
     lookup:(_host,_options,callback)=>{lookup(hostname,{all:true,verbatim:true}).then(addresses=>{
      if(signal?.aborted)throw failure(499,'Die Connector-Verbindung wurde getrennt.');
      if(!Array.isArray(addresses)||!addresses.length||addresses.some(item=>!publicAddress(item.address)))throw failure(403,'Die Connector-Domain verweist nicht ausschließlich auf öffentliche Adressen.');
      const candidates=addresses.filter(item=>!Number(_options?.family)||item.family===Number(_options.family));
      if(!candidates.length)throw failure(403,'Für diese Connector-Adresse ist keine passende öffentliche Adressfamilie verfügbar.');
      if(_options?.all)callback(null,candidates.map(({address,family})=>({address,family})));else callback(null,candidates[0].address,candidates[0].family);
     }).catch(callback)},
    },response=>{
     if(response.statusCode>=300&&response.statusCode<400){response.destroy();outgoing.destroy();finish(failure(502,'Connector-Weiterleitungen werden nicht verfolgt.'));return}
     const parts=[];let length=0;
     response.on('data',chunk=>{length+=chunk.length;if(length>limits.wire){response.destroy();finish(failure(502,'Die Connector-Antwort ist zu groß.'))}else parts.push(chunk)});
     response.on('error',()=>finish(failure(502,'Die Connector-Antwort wurde unterbrochen.')));
     response.on('end',()=>finish(null,{status:response.statusCode,bytes:Buffer.concat(parts)}));
    });
    outgoing.on('socket',socket=>socket.once('secureConnect',()=>{if(!socket.authorized||!publicAddress(socket.remoteAddress||''))outgoing.destroy(failure(403,'Der Connector-TLS-Endpunkt ist nicht bestätigt.'))}));
    outgoing.once('error',()=>finish(failure(signal?.aborted?499:502,signal?.aborted?'Die Connector-Verbindung wurde getrennt.':'Der HTTPS-Connector ist nicht sicher erreichbar. Prüfen Sie Adresse, Zertifikat und Verbindung.')));
    aborted=()=>outgoing.destroy(failure(499,'Die Connector-Verbindung wurde getrennt.'));
    timer=setTimeout(()=>outgoing.destroy(failure(504,'Die Connector-Antwort ist abgelaufen.')),path==='/connector/v1/poll'?35000:15000);timer.unref?.();signal?.addEventListener('abort',aborted,{once:true});if(signal?.aborted)aborted();else outgoing.end(bytes);
   });
  },
  close(){agent.destroy()},
 });
}

// Genuine Node HTTP parsing in private memory streams; never binds a TCP port.
// The actual handler still performs its original Host/Bearer/job/scope checks.
export function createLocalDispatcher(handler,origin,{schedulingKey=''}={}){
 const target=new URL(origin);if(target.protocol!=='http:'||target.hostname!=='127.0.0.1'||!target.port)throw failure(503,'Der lokale API-Empfänger fehlt.');
 let retired=false;const active=new Set(),sockets=new Set();
 const server=http.createServer((req,res)=>{const task=Promise.resolve().then(()=>handler(req,res));active.add(task);task.catch(()=>{if(!res.headersSent&&!res.destroyed){res.writeHead(503);res.end('{}')}}).finally(()=>active.delete(task))});
 return Object.freeze({
  async dispatch(request,signal){
   if(retired)throw failure(503,'Der lokale Connector ist angehalten.');
   const allowed=route('abcdefghijklmnopqrstuvwx',request.method,'/c/abcdefghijklmnopqrstuvwx'+request.path),headers=headersFor(allowed.kind,request.method,request.headers);
   if(allowed.kind==='scheduling'){if(!/^[a-f0-9]{64}$/.test(schedulingKey))throw failure(403,'Der private Antwortempfänger ist nicht vorhanden.');headers['x-outlook-scheduling-relay']=schedulingKey;}
   signal?.throwIfAborted();const [client,socket]=duplexPair();sockets.add(client);sockets.add(socket);server.emit('connection',socket);
   return new Promise((resolve,reject)=>{
    const agent=new http.Agent();agent.createConnection=()=>client;
    let settled=false;const end=(error,result)=>{if(settled)return;settled=true;signal?.removeEventListener('abort',abort);agent.destroy();client.destroy();socket.destroy();sockets.delete(client);sockets.delete(socket);error?reject(error):resolve(result)};
    const outgoing=http.request({hostname:target.hostname,port:target.port,method:request.method,path:request.path,agent,headers:{Host:target.host,...headers,...(request.method==='POST'?{'Content-Length':String(request.bytes.length)}:{})}},response=>{
     const parts=[];let length=0;response.on('data',chunk=>{length+=chunk.length;if(length>limits.response)end(failure(502,'Die lokale Antwort ist zu groß; der Ausgang kann unklar sein.'));else parts.push(chunk)});
     response.once('error',()=>end(failure(502,'Die lokale Antwort wurde unterbrochen.')));
     response.once('end',()=>{if(!response.complete){end(failure(502,'Die lokale Antwort ist unvollständig.'));return}const output={};for(const key of ['content-type','retry-after'])if(typeof response.headers[key]==='string')output[key]=response.headers[key];end(null,{status:response.statusCode,headers:output,bytes:Buffer.concat(parts)})});
    });
    const abort=()=>outgoing.destroy(failure(499,'Der Aufruf wurde getrennt.'));outgoing.once('error',()=>end(failure(499,'Der Aufruf ist unterbrochen; nicht automatisch wiederholen.')));signal?.addEventListener('abort',abort,{once:true});outgoing.end(request.method==='POST'?request.bytes:undefined);
   });
  },
  retire(){retired=true;for(const socket of sockets)socket.destroy()},
  async drain(){if(!retired)throw failure(503,'Den Connector zuerst anhalten.');while(active.size)await Promise.allSettled([...active])},
 });
}

export function createConnectorClient({directory,vault,resolveManaged,dispatch,retireDispatch=()=>{},drainDispatch=async()=>{},getManagedClients=async()=>[],transportFactory=createPublicTransport,clock=Date.now,isSchedulingEnabled=()=>false}={}){
 let store,config=null,identity,transport,session,controller,pollController,loop,wake,running=false,retired=false,fault='',generation=0,connection='off',lastError='',features=[];const workers=new Map();
 function load(create=false){
  if(store)return store;if(!create&&!existsSync(join(directory,'state.sqlite')))return null;
  store=openConnectorStore(directory,'client');config=store.clientConfig();return store;
 }
 function current(expected=config){
  if(retired||fault||config!==expected)throw failure(503,fault||'Die Connector-Einstellung wurde geändert.');store?.assertCurrent();return true;
 }
 async function key(expected){
  current(expected);if(!vault)throw failure(503,'Die Verbindung benötigt den vollständigen Mac-Schlüsselbundhelfer.');
  const rows=await vault.read();current(expected);
  if(!Array.isArray(rows)||rows.length!==1||!exact(rows[0],['v','device','privateKey','publicKey'])||rows[0].v!==1||rows[0].device!==expected.device||rows[0].publicKey!==expected.publicKey)
   throw failure(503,'Der lokale Geräteschlüssel passt nicht zum gespeicherten Verlauf. Es wird nichts neu angelegt.');
  const derived=createPublicKey(rows[0].privateKey).export({format:'der',type:'spki'}).toString('base64');if(derived!==expected.publicKey)throw failure(503,'Der lokale Geräteschlüssel ist nicht bestätigt.');
  identity=rows[0];return identity;
 }
 function save(next){try{store.saveClientConfig(next);config=next}catch{fault='Die Connector-Einstellung ist nicht eindeutig gespeichert. Die Verbindung bleibt bis zum Neustart und erneuter Prüfung angehalten.';throw failure(503,fault)}}
 async function control(path,value,expected,signal){
  current(expected);if(!identity||identity.device!==expected.device)await key(expected);current(expected);signal?.throwIfAborted();
  const bytes=Buffer.from(JSON.stringify(value)),counter=store.nextCounter(),input={method:'POST',path,peer:expected.device,counter,body:bytes};
  const response=await transport.post(path,bytes,{'x-connector-peer':expected.device,'x-connector-counter':counter,'x-connector-signature':signFrame(input,identity.privateKey)},signal);current(expected);signal?.throwIfAborted();
  const result=parse(response.bytes);if(response.status!==200)throw failure(response.status,[400,403,409].includes(response.status)?'Die Connector-Kopplung oder der Auftrag wurde abgelehnt. Prüfen Sie den lokalen und den eigenen Serverstatus.':'Der Connector ist nicht erreichbar. Kein Schreibaufruf wird wiederholt.');return result;
 }
 function stop(){features=[];generation++;wake?.();controller?.abort();controller=null;for(const worker of workers.values())worker.controller.abort();transport?.close();session=null;connection='off'}
 async function execute(frame,expected,runGeneration,sourceSession,worker){
  let receipt,binding,request,dispatched=false;const abort=worker.controller;
  const check=()=>{current(expected);if(!running||runGeneration!==generation||sourceSession!==session)throw failure(499,'Diese Geräteverbindung ist beendet.');abort.signal.throwIfAborted()};
  let timer;
  try{
   request=requestFrame(frame,expected.publicId,clock());check();
   timer=setTimeout(()=>abort.abort(),Math.max(1,request.expiresAt-clock()));timer.unref?.();
   if(request.kind==='scheduling'){if(isSchedulingEnabled(expected)!==true)throw failure(403,'Öffentliche Terminantworten sind nicht freigegeben.');}
   else if(request.kind==='metaInbox'){if(expected.metaInbox!==true||!features.includes('meta-inbox-push-v1'))throw failure(403,'Meta-Empfang ist für diese Verbindung nicht freigegeben.');}
   else if(request.kind==='whatsapp'){if(!expected.whatsapp)throw failure(403,'WhatsApp ist für diese Verbindung nicht freigegeben.');}
   else{
    binding=await resolveManaged(request.headers.authorization);check();
    if(!binding||!uuid(binding.principal)||!expected.clients.includes(binding.principal)||binding.assertCurrent?.()!==true)throw failure(403,'Dieser verwaltete lokale API-Zugang ist nicht für die Verbindung freigegeben.');
    if(request.method==='POST')receipt=store.reserve({principal:binding.principal,key:request.headers['idempotency-key'],digest:callDigest(request),requestId:request.id});
   }
   check();if(binding&&binding.assertCurrent()!==true)throw failure(403,'Der API-Zugang wurde geändert.');
   dispatched=true;const response=await dispatch(request,abort.signal);check();if(binding&&binding.assertCurrent()!==true)throw failure(403,'Der API-Zugang wurde geändert.');
   try{receipt?.finish(response.status)}catch{fault='Die lokale Antwort liegt vor, ihre Quittung konnte nicht bestätigt werden. Keine Wiederholung; lokalen Verlauf prüfen.';}
   current(expected);
   await control('/connector/v1/result',{v:1,session:sourceSession,job:request.id,outcome:'response',status:response.status,headers:response.headers,body:response.bytes.toString('base64')},expected,abort.signal);
  }catch(error){
   try{receipt?.finish(null)}catch{}
   if(!retired&&!fault&&config===expected&&session===sourceSession&&!controller?.signal.aborted){
    const status=error.status&&error.status>=400&&error.status<=599?error.status:503;
    const data=Buffer.from(JSON.stringify({error:status===409?'Dieser Aufruf ist bereits bekannt oder gehört zu anderen Originaldaten. Nicht automatisch erneut ausführen.':'Der lokale Aufruf wurde abgelehnt oder unterbrochen. Den Ausgang gegebenenfalls in Outlook prüfen.',...(error.receipt?{receipt:error.receipt}:{})}));
    try{await control('/connector/v1/result',{v:1,session:sourceSession,job:frame.id,outcome:dispatched||error.receipt?'unknown':'not_dispatched',status,headers:{'content-type':'application/json'},body:data.toString('base64')},expected,controller?.signal)}catch{}
   }
  }finally{clearTimeout(timer);if(workers.get(frame.id)===worker)workers.delete(frame.id)}
 }
 async function runLoop(expected,runGeneration){
  let delay=1000;
  while(!retired&&config===expected&&expected.enabled&&runGeneration===generation){
   try{
    controller=new AbortController();transport=transportFactory(expected.endpoint);connection='connecting';
    const opened=await control('/connector/v1/connect',{v:1,api:expected.clients.length>0,whatsapp:expected.whatsapp,...(isSchedulingEnabled(expected)===true?{scheduling:true}:{}),...(expected.metaInbox===true?{metaInbox:true}:{})},expected,controller.signal);
    if(opened?.v!==1||opened.id!==expected.device||opened.publicId!==expected.publicId||!uuid(opened.session))throw failure(502,'Der eigene Connector hat eine andere Gerätebindung zurückgegeben.');
    features=Array.isArray(opened.features)&&opened.features.every(f=>typeof f==='string')?opened.features:[];if(expected.metaInbox===true&&!features.includes('meta-inbox-push-v1'))throw failure(409,'Der eigene HTTPS-Connector unterstützt Meta-Empfang noch nicht. Aktualisieren Sie seine Operatorversion.');session=opened.session;connection='connected';lastError='';delay=1000;
    while(config===expected&&!retired&&runGeneration===generation&&!controller.signal.aborted){
     pollController=new AbortController();let result;
     try{result=await control('/connector/v1/poll',{v:1,session,capacity:Math.max(0,limits.workers-workers.size)},expected,AbortSignal.any([controller.signal,pollController.signal]))}
     catch(error){if(pollController.signal.aborted&&!controller.signal.aborted)continue;throw error}
     if(result?.v!==1||result.session!==session||Object.keys(result).some(key=>!['v','session','request','cancel'].includes(key)))throw failure(502,'Ungültiger Connector-Abruf.');
     if(result.cancel){if(!uuid(result.cancel))throw failure(502,'Ungültiger Abbruch.');workers.get(result.cancel)?.controller.abort();}
     if(result.request){if(workers.size>=limits.workers||workers.has(result.request.id))throw failure(409,'Eine Anfrage wird bereits verarbeitet.');const holder={controller:new AbortController(),done:null};workers.set(result.request.id,holder);holder.done=execute(result.request,expected,runGeneration,session,holder);holder.done.catch(()=>{});}
    }
   }catch(error){if(config===expected&&!retired&&runGeneration===generation){connection='disconnected';lastError=error.status===403?'Die Gerätefreigabe wurde abgelehnt oder widerrufen. Keine Anfrage wird wiederholt.':'Die Verbindung ist unterbrochen. Nur die Verbindung wird neu aufgebaut; Schreibaufrufe werden nicht wiederholt.';}}
   finally{controller?.abort();transport?.close();session=null;for(const work of workers.values())work.controller.abort();}
   if(config!==expected||retired||runGeneration!==generation)break;
   await new Promise(resolve=>{const timer=setTimeout(()=>{wake=null;resolve()},delay);timer.unref?.();wake=()=>{clearTimeout(timer);wake=null;resolve()};});delay=Math.min(30000,delay*2);
  }
 }
 return Object.freeze({
  async status(){try{load();const clients=await getManagedClients();return {v:1,available:!!vault,configured:!!config,enabled:config?.enabled===true,error:!!fault||!vault,message:fault||(!vault?'Für diese Verbindung ist die vollständige Mac-App mit Schlüsselbundhelfer erforderlich.':lastError),connection,source:config?{revision:config.revision,device:config.device,endpoint:config.endpoint,publicId:config.publicId}:null,whatsapp:config?.whatsapp===true,metaInbox:config?.metaInbox===true,metaInboxAvailable:connection==='connected'&&features.includes('meta-inbox-push-v1'),clients:config?.clients||[],availableClients:clients,schedulingAvailable:connection==='connected'&&features.includes('scheduling-poll-v1'),receipts:store?.receipts()||[]}}catch{return {v:1,configured:false,enabled:false,error:true,message:'Der private Connector-Verlauf ist nicht sicher lesbar. Es wird keine Verbindung aktiviert.',connection:'off'}}},
  schedulingContext(){
   const expected=config,heldSession=session,heldGeneration=generation;const ready=!!expected&&!retired&&!fault&&expected.enabled&&connection==='connected'&&!!heldSession&&features.includes('scheduling-poll-v1');
   return {enabled:ready,error:!!fault,connection,schedulingAvailable:ready,source:expected?{endpoint:expected.endpoint,device:expected.device,publicId:expected.publicId,revision:expected.revision}:null,assertCurrent:()=>{try{current(expected);return ready&&!retired&&!fault&&config===expected&&session===heldSession&&generation===heldGeneration&&connection==='connected'&&features.includes('scheduling-poll-v1')}catch{return false}}};
  },
  async refreshScheduling(){const expected=config;if(!expected)return;stop();await loop;current(expected);if(expected.enabled)this.start();},
  async setup({endpoint:base,code,expectedRevision=null},signal){
   signal?.throwIfAborted();
   if(!vault)throw failure(503,'Die Verbindung benötigt die vollständige Mac-App mit Schlüsselbundhelfer. Es wurde keine Kopplung angelegt.');
   if(retired||fault)throw failure(503,'Die Verbindung ist angehalten.');load(true);if((config?.revision||null)!==expectedRevision||config?.enabled)throw failure(409,'Die Einstellung wurde geändert oder ist noch aktiv. Trennen Sie sie zuerst.');
   const origin=endpoint(base),keys=generateKeyPairSync('ed25519'),device=randomUUID(),pub=keys.publicKey.export({format:'der',type:'spki'}).toString('base64');
   const next={v:1,revision:randomUUID(),device,endpoint:origin,publicId:null,publicKey:pub,enabled:false,whatsapp:false,clients:[]};save(next);
   identity={v:1,device,privateKey:keys.privateKey.export({format:'pem',type:'pkcs8'}),publicKey:pub};
   if(!vault)throw failure(503,'Der lokale Schlüsselbund ist nicht verfügbar.');try{await vault.write([identity]);current(next)}catch{fault='Die Geräteschlüssel-Speicherung ist unklar. Keine Verbindung aktivieren; nach Neustart prüfen.';throw failure(503,fault)}
   signal?.throwIfAborted();transport=transportFactory(origin);
   try{const result=await control('/connector/v1/pair',{v:1,device,publicKey:pub,code},next,signal);if(result?.v!==1||result.id!==device||!publicId(result.publicId))throw failure(502,'Die Gerätebindung wurde nicht bestätigt.');save({...next,revision:randomUUID(),publicId:result.publicId});return this.status()}finally{transport.close()}
  },
  async checkSetup({expectedRevision},signal){
   signal?.throwIfAborted();
   load();if(!config||config.revision!==expectedRevision||config.enabled)throw failure(409,'Laden Sie die getrennte Connector-Einstellung erneut.');
   const expected=config;await key(expected);current(expected);transport=transportFactory(expected.endpoint);
   try{
    const result=await control('/connector/v1/connect',{v:1,api:false,whatsapp:false},expected,signal);
    if(result?.v!==1||result.id!==expected.device||!publicId(result.publicId)||!uuid(result.session)||(expected.publicId&&expected.publicId!==result.publicId))throw failure(502,'Die ursprüngliche Gerätebindung wurde nicht bestätigt.');
    save({...expected,revision:randomUUID(),publicId:result.publicId});return this.status();
   }finally{transport.close()}
  },
  async configure({expectedRevision,enabled,whatsapp,clients,metaInbox=false},signal){
   signal?.throwIfAborted();
   load();if(!config||config.revision!==expectedRevision||typeof enabled!=='boolean'||typeof whatsapp!=='boolean'||typeof metaInbox!=='boolean'||!Array.isArray(clients))throw failure(409,'Laden Sie die Connector-Einstellung erneut.');
   const expected=config,available=await getManagedClients();current(expected);signal?.throwIfAborted();if(clients.some(id=>!available.some(row=>row.id===id)))throw failure(403,'Wählen Sie ausschließlich vorhandene verwaltete API-Zugänge.');
   stop();await loop;current(expected);signal?.throwIfAborted();save({...expected,revision:randomUUID(),enabled,whatsapp,...(metaInbox?{metaInbox:true}:Object.hasOwn(expected,'metaInbox')?{metaInbox:false}:{}),clients:[...clients]});if(enabled)this.start();return this.status();
  },
  async disconnect({expectedRevision}){
   load();if(!config||config.revision!==expectedRevision)throw failure(409,'Laden Sie den aktuellen Verbindungsstatus erneut.');
   // Do not wait for Vault/client-list/network work before withdrawing local
   // admission. Disabling is independently possible with a paused/deleted key.
   stop();save({...config,revision:randomUUID(),enabled:false});await loop;
   lastError='Lokal getrennt. Die Gerätefreigabe auf Ihrem Server bleibt bestehen, bis Sie sie dort widerrufen. Bereits angenommene Aktionen werden nicht zurückgerollt.';
   return this.status();
  },
  start(){load();if(retired||fault||!config?.enabled||loop)return;running=true;const expected=config,runGeneration=++generation;loop=runLoop(expected,runGeneration).finally(()=>{loop=null;running=false})},
  retire(){retired=true;running=false;stop();retireDispatch();store?.retire()},
  async drain(){if(!retired)throw failure(503,'Den Connector zuerst anhalten.');await Promise.allSettled([loop,...[...workers.values()].map(work=>work.done)].filter(Boolean));await drainDispatch();await store?.drain()},
 });
}
