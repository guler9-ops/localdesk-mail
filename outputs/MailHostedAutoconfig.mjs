import {createHash,randomBytes} from 'node:crypto';
import {validateMailIncomingImage,createMailInboxImageManifestTools} from './MailMimeEnvelope.mjs';
import {validateOneClickContext} from './MailUnsubscribeOneClick.mjs';
import {Resolver} from 'node:dns/promises';
import {request as httpsRequest} from 'node:https';
import {isIP} from 'node:net';
import {publicDiscoveryDomain,publicDiscoveryAddress} from './DavDiscoveryDns.mjs';

const maxXml=120000;
const absent=error=>['ENODATA','ENOTFOUND'].includes(error?.code);
function abortError(){return Object.assign(new Error('Autokonfiguration abgebrochen.'),{name:'AbortError'});}

async function addresses(resolver,host,signal){
 if(signal.aborted)return null;
 const answers=await Promise.all([()=>resolver.resolve4(host),()=>resolver.resolve6(host)].map(resolve=>
  Promise.resolve().then(resolve).catch(error=>absent(error)?[]:null)));
 if(signal.aborted||answers.some(value=>!Array.isArray(value)||value.length>64))return null;
 const ips=[...new Set(answers.flat())];
 // DNS resolve4/6 follows CNAME to final addresses. ANY nonpublic answer denies the entire host.
 return ips.length&&ips.length<=64&&ips.every(publicDiscoveryAddress)?ips:null;
}

function readXml(url,ips,{request,signal}){
 return new Promise(resolve=>{
  if(signal.aborted){resolve(null);return}
  let req,response,settled=false,size=0;const chunks=[];
  const finish=value=>{
   if(settled)return;settled=true;signal.removeEventListener('abort',cancel);
   response?.destroy();req?.destroy();resolve(value);
  };
  const cancel=()=>finish(null);
  signal.addEventListener('abort',cancel,{once:true});
  const lookup=(hostname,options,callback)=>{
   if(typeof options==='function'){callback=options;options={}}
   if(signal.aborted||hostname!==url.hostname){callback(abortError());return}
   const candidates=ips.map(address=>({address,family:isIP(address)})).filter(value=>!options?.family||value.family===Number(options.family));
   if(!candidates.length){callback(new Error('Keine passende öffentliche Adresse.'));return}
   if(options?.all)callback(null,candidates);else callback(null,candidates[0].address,candidates[0].family);
  };
  try{
   req=request(url,{method:'GET',agent:false,servername:url.hostname,rejectUnauthorized:true,lookup,signal,
    headers:{Accept:'application/xml, text/xml;q=0.9','Accept-Encoding':'identity'}},res=>{
     response=res;
     if(settled){res.destroy();return}
     const length=res.headers['content-length'],encoding=res.headers['content-encoding'];
     if(res.statusCode!==200||encoding&&encoding!=='identity'||length!==undefined&&(!/^\d+$/.test(String(length))||Number(length)>maxXml)){finish(null);return}
     res.on('error',()=>finish(null));res.on('aborted',()=>finish(null));
     res.on('data',chunk=>{
      if(settled)return;
      const bytes=Buffer.isBuffer(chunk)?chunk:Buffer.from(chunk);size+=bytes.length;
      if(size>maxXml){finish(null);return}chunks.push(bytes);
     });
     res.on('end',()=>{
      if(signal.aborted){finish(null);return}
      const xml=Buffer.concat(chunks).toString('utf8');
      // The original browser parser remains authoritative for XML semantics and supported auth.
      finish(xml&&!/\x00|<!DOCTYPE|<!ENTITY/i.test(xml)&&/<clientConfig\b/i.test(xml)?xml:null);
     });
    });
   req.on('error',()=>finish(null));
   if(settled||signal.aborted){req.destroy();finish(null);return}
   req.end();
  }catch{finish(null)}
 });
}

/** Two fixed HTTPS locations only; no credentials, address local part, redirect, proxy, or guessed mail host. */
export async function discoverHostedMail(input,{signal:outerSignal,resolver,request=httpsRequest,timeoutMs=6000,onCandidate=()=>{}}={}){
 const domain=publicDiscoveryDomain(input);if(!domain)return [];
 if(!Number.isInteger(timeoutMs)||timeoutMs<1||timeoutMs>6000)throw new Error('Ungültiges Zeitbudget.');
 const controller=new AbortController(),{signal}=controller;
 const dns=resolver||new Resolver({timeout:1800,tries:1});
 const abort=()=>controller.abort();
 const cancelDns=()=>{try{dns.cancel?.()}catch{}};
 outerSignal?.addEventListener('abort',abort,{once:true});signal.addEventListener('abort',cancelDns,{once:true});
 if(outerSignal?.aborted)abort();
 const timer=setTimeout(abort,timeoutMs);
 const candidates=[{kind:'autoconfig',url:new URL('https://autoconfig.'+domain+'/mail/config-v1.1.xml')},
  {kind:'well-known',url:new URL('https://'+domain+'/.well-known/autoconfig/mail/config-v1.1.xml')}];
 try{
  // One total budget. Both locations proceed concurrently; array order preserves provider priority.
  const found=[null,null];
  const jobs=Promise.all(candidates.map(async({kind,url},index)=>{
   if(url.hostname.length>253||signal.aborted)return null;
   const ips=await addresses(dns,url.hostname,signal);
   if(!ips||signal.aborted)return null;
   const xml=await readXml(url,ips,{request,signal});
   found[index]=xml?{kind,xml}:null;if(found[index])onCandidate(found[index]);return found[index];
  }));
  const cancelled=new Promise(resolve=>{if(signal.aborted)resolve([]);else signal.addEventListener('abort',()=>resolve(found.filter(Boolean)),{once:true})});
  return (await Promise.race([jobs,cancelled])).filter(Boolean);
 }finally{clearTimeout(timer);outerSignal?.removeEventListener('abort',abort);signal.removeEventListener('abort',cancelDns)}
}

/** Bound serialized XML contribution, including escaping, to < 361 KB for all three candidates. */
export function boundedMailDiscoveryXml(xml,hostedXml){
 const accepted=value=>typeof value==='string'&&Buffer.byteLength(value,'utf8')<=maxXml&&Buffer.byteLength(JSON.stringify(value),'utf8')<=maxXml?value:null;
 const hosted=Array.isArray(hostedXml)?hostedXml.slice(0,2).filter(value=>value&&['autoconfig','well-known'].includes(value.kind)).map(value=>({kind:value.kind,xml:accepted(value.xml)})).filter(value=>value.xml):[];
 return {xml:accepted(xml),hostedXml:hosted};
}

const {mailInboxImageURL,mailInboxImageURLs}=createMailInboxImageManifestTools();
// Only a MIME-derived, source-bound paired-reader ticket can initiate a GET.
const inboxImageExact=(value,keys)=>value&&typeof value==='object'&&!Array.isArray(value)&&Object.keys(value).sort().join()===keys.slice().sort().join();
const inboxImageError=(status=409)=>Object.assign(new Error('Dieses Nachrichtenbild kann nicht sicher geladen werden. Öffnen Sie die unveränderte Nachricht und prüfen Sie die Postfachverbindung.'),{status});
export function inboxImageURL(value,baseURL){const url=mailInboxImageURL(value,baseURL);return url&&publicDiscoveryDomain(new URL(url).hostname)===new URL(url).hostname?url:null}
export function inboxImageURLs(html,baseURL,excludedSources=[]){return mailInboxImageURLs(html,baseURL,excludedSources).filter(url=>inboxImageURL(url))}
export async function loadInboxImage(urlValue,options={}){return loadInboxImageHop(urlValue,options,0,new Set())}
async function loadInboxImageHop(urlValue,{resolver=new Resolver(),request=httpsRequest,signal,assertCurrent=()=>true,maxBytes=2_000_000}={},hop,visited){
 maxBytes=Math.min(2_000_000,Number.isSafeInteger(maxBytes)&&maxBytes>0?maxBytes:2_000_000);const urlText=inboxImageURL(urlValue);if(!urlText)throw inboxImageError(400);if(visited.has(urlText)||hop>3)throw inboxImageError();visited.add(urlText);const url=new URL(urlText);const current=()=>{signal.throwIfAborted();if(assertCurrent()!==true)throw inboxImageError()};current();let rejectDNS;const abortedDNS=new Promise((_,reject)=>rejectDNS=reject),cancelDNS=()=>{try{resolver.cancel?.()}catch{}rejectDNS(inboxImageError())};signal.addEventListener('abort',cancelDNS,{once:true});let ips;try{ips=await Promise.race([addresses(resolver,url.hostname,signal),abortedDNS])}finally{signal.removeEventListener('abort',cancelDNS)}current();if(!ips)throw inboxImageError();
 const result=await new Promise((resolve,reject)=>{let req,res,settled=false,size=0;const chunks=[];const finish=(error,value)=>{if(settled)return;settled=true;signal.removeEventListener('abort',cancel);res?.destroy();req?.destroy();error?reject(error):resolve(value)},cancel=()=>finish(inboxImageError());signal.addEventListener('abort',cancel,{once:true});
  const lookup=(hostname,options,callback)=>{if(typeof options==='function'){callback=options;options={}}try{current();if(hostname!==url.hostname)throw inboxImageError();const found=ips.map(address=>({address,family:isIP(address)})).filter(row=>!options?.family||row.family===Number(options.family));if(!found.length)throw inboxImageError();options?.all?callback(null,found):callback(null,found[0].address,found[0].family)}catch(error){callback(error)}};
  try{current();req=request(url,{method:'GET',agent:false,servername:url.hostname,rejectUnauthorized:true,lookup,signal,headers:{Accept:'image/png, image/apng, image/jpeg, image/gif, image/webp','Accept-Encoding':'identity'}},response=>{res=response;if(settled){res.destroy();return}try{current();if([301,302,303,307,308].includes(res.statusCode)){const location=res.headers.location;if(hop>=3||typeof location!=='string'||location.length>4096||/[\x00-\x20\x7f\\]/.test(location)||(res.rawHeaders||[]).filter((value,index)=>index%2===0&&String(value).toLowerCase()==='location').length>1)throw inboxImageError();const next=new URL(location,url);next.hash='';const target=inboxImageURL(next.href);if(!target)throw inboxImageError();finish(null,{redirect:target});return}const contentType=String(res.headers['content-type']||''),mimeMatch=contentType.length<=1024?/^[ \t]*(image\/(?:png|apng|jpeg|gif|webp))[ \t]*(?:;[^\r\n]*)?$/i.exec(contentType):null,mime=mimeMatch?.[1].toLowerCase(),length=res.headers['content-length'],encoding=res.headers['content-encoding'];if(res.statusCode!==200||!['image/png','image/apng','image/jpeg','image/gif','image/webp'].includes(mime)||encoding&&encoding!=='identity'||length!==undefined&&(!/^\d+$/.test(String(length))||Number(length)>maxBytes))throw inboxImageError();res.on('error',()=>finish(inboxImageError()));res.on('aborted',()=>finish(inboxImageError()));res.on('data',chunk=>{try{current();const bytes=Buffer.isBuffer(chunk)?chunk:Buffer.from(chunk);size+=bytes.length;if(size>maxBytes)throw inboxImageError(413);chunks.push(bytes)}catch(error){finish(error)}});res.on('end',()=>{try{current();const bytes=Buffer.concat(chunks);const shape=validateMailIncomingImage(new Uint8Array(bytes),mime);if(length!==undefined&&Number(length)!==bytes.length||!shape)throw inboxImageError();finish(null,{mime,data:bytes.toString('base64'),size:bytes.length,pixels:shape.pixels||shape.width*shape.height})}catch(error){finish(error)}})}catch(error){finish(error)}});req.on('error',()=>finish(inboxImageError()));req.end()}catch(error){finish(error)}
 });
 if(result.redirect){current();return loadInboxImageHop(result.redirect,{resolver,request,signal,assertCurrent,maxBytes},hop+1,visited)}return result;
}

function validateInboxImageContext(context,ref){
 if(context?.source?.kind!=='cached-archive'){validateOneClickContext(context,ref);if(context.source.kind==='account'&&!['server-full','server-download'].includes(ref.provenance))throw inboxImageError();return}
 const hex=(value,n)=>typeof value==='string'&&new RegExp('^[a-f0-9]{'+n+'}$').test(value),text=(value,max)=>typeof value==='string'&&Buffer.byteLength(value)<=max&&!/[\x00-\x1f\x7f]/.test(value);
 if(!inboxImageExact(ref,['version','digest','size','provenance'])||ref.version!==1||!hex(ref.digest,64)||!Number.isSafeInteger(ref.size)||ref.size<1||ref.size>20_000_000||!['server-full','server-download'].includes(ref.provenance)||!inboxImageExact(context,['readerId','messageId','revision','messageSource','folder','source'])||!inboxImageExact(context.source,['kind','accountSource'])||!hex(context.source.accountSource,32)||!hex(context.messageSource,32)||!hex(context.revision,64)||typeof context.readerId!=='string'||!/^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/.test(context.readerId)||!text(context.messageId,600)||!context.messageId||!text(context.folder,600)||['Entwürfe','Postausgang','Gesendete Elemente'].includes(context.folder))throw inboxImageError(400);
 // Explicit saved-server-original mode: immutable byte/archive binding only.
 // This deliberately grants no current mailbox or credential authority.
}
export function createInboxImageProxy({browserAuthorized,respond,parseIncomingImages,bindSource,sourceCurrent,request=httpsRequest,resolverFactory=()=>new Resolver(),clock=Date.now,timeout=10000}={}){
 if([browserAuthorized,respond,parseIncomingImages,bindSource,sourceCurrent].some(fn=>typeof fn!=='function'))throw Error('Inbox image source configuration');
 const tickets=new Map(),operations=new Set(),controllers=new Set();let retired=false,uploads=0,loads=0,heldBytes=0;
 const closeTicket=ticket=>{const entry=tickets.get(ticket);if(!entry)return;entry.closed=true;for(const controller of entry.controllers)controller.abort();tickets.delete(ticket)};
 const prune=()=>{for(const [ticket,entry]of tickets)if(entry.expiresAt<=clock())closeTicket(ticket)};
 const current=(entry,signal)=>{signal.throwIfAborted();if(retired||entry.closed||entry.expiresAt<=clock()||entry.binding.assertCurrent()!==true||(entry.context.source.kind==='account'&&sourceCurrent(entry.context)!==true))throw inboxImageError()};
 const raw=async(req,max,signal)=>{const chunks=[];let size=0;for await(const part of req.iterator({destroyOnReturn:false})){signal.throwIfAborted();const bytes=Buffer.from(part);size+=bytes.length;if(size>max)throw inboxImageError(413);chunks.push(bytes)}signal.throwIfAborted();return Buffer.concat(chunks)};
 const json=bytes=>{try{if(bytes.subarray(0,3).equals(Buffer.from([239,187,191])))throw Error();return JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(bytes))}catch{throw inboxImageError(400)}};
 async function run(req,res,path){
  if(browserAuthorized(req)!==true){respond(res,403,{error:'Koppeln Sie diesen Browser mit Outlook Lokal.'});return true}
  const controller=new AbortController(),signal=controller.signal,close=()=>{if(!res.writableEnded)controller.abort()},stopRead=()=>req.destroy?.(),timer=setTimeout(()=>controller.abort(),timeout);timer.unref?.();controllers.add(controller);req.once('aborted',close);res.once('close',close);signal.addEventListener('abort',stopRead,{once:true});let originalHeld=0,upload=false,loading=false,entry;
  try{
   if(retired||req.method!=='POST'||path.search||!['prepare','load','cancel'].includes(path.pathname.slice('/bridge/mail/inbox-images/'.length)))throw inboxImageError(404);
   if(req.headers['content-encoding']&&req.headers['content-encoding']!=='identity')throw inboxImageError(415);prune();const action=path.pathname.split('/').at(-1);let result;
   if(action==='prepare'){
    if(req.headers['content-type']!=='application/octet-stream')throw inboxImageError(415);const header=req.headers['x-outlook-inbox-image-context'];if(typeof header!=='string'||header.length>5500||!/^[A-Za-z0-9+/]+={0,2}$/.test(header))throw inboxImageError(400);const decoded=Buffer.from(header,'base64');if(decoded.length>4096||decoded.toString('base64')!==header)throw inboxImageError(400);const metadata=json(decoded);
    if(!inboxImageExact(metadata,['context','originalRef']))throw inboxImageError(400);validateInboxImageContext(metadata.context,metadata.originalRef);
    if(uploads>=2||heldBytes+metadata.originalRef.size>40_000_000||tickets.size>=16)throw inboxImageError(429);uploads++;upload=true;heldBytes+=metadata.originalRef.size;originalHeld=metadata.originalRef.size;
    const context=structuredClone(metadata.context),ref=Object.freeze({...metadata.originalRef});Object.freeze(context.source);Object.freeze(context);const binding=context.source.kind==='account'?await bindSource(context,ref,signal):Object.freeze({assertCurrent:()=>true});entry={context,ref,binding,expiresAt:clock()+90000,closed:false,controllers:new Set(),used:new Set(),budget:0,pixels:0};current(entry,signal);
    const bytes=await raw(req,ref.size,signal);current(entry,signal);if(bytes.length!==ref.size||createHash('sha256').update(bytes).digest('hex')!==ref.digest)throw inboxImageError();
    const parsed=await parseIncomingImages(new Uint8Array(bytes));current(entry,signal);if(parsed?.kind!=='ordinary'||typeof parsed.html!=='string')throw inboxImageError();for(const image of parsed.images||[]){const shape=validateMailIncomingImage(image.bytes,image.mime);if(!shape)throw inboxImageError();entry.budget+=image.bytes.length;entry.pixels+=shape.pixels||shape.width*shape.height}if(entry.budget>16_000_000||entry.pixels>32_000_000)throw inboxImageError(413);
    if((parsed.unsupportedContentLocations||[]).some(value=>!inboxImageURL(value,parsed.baseURL)))throw inboxImageError(422);const excluded=new Set((parsed.unsupportedContentLocations||[]).flatMap(value=>{const url=inboxImageURL(value,parsed.baseURL);return url?[url]:[]}));entry.urls=inboxImageURLs(parsed.html,parsed.baseURL,(parsed.embeddedSources||[]).map(row=>row.src)).filter(url=>!excluded.has(url));if(!entry.urls.length)throw inboxImageError(422);const ticket=randomBytes(32).toString('hex');current(entry,signal);tickets.set(ticket,entry);result={ticket,images:entry.urls.map((url,index)=>({index,url})),expiresAt:entry.expiresAt,originalDigest:ref.digest};
   }else{
    if(!/^application\/json(?:;\s*charset=utf-8)?$/i.test(req.headers['content-type']||''))throw inboxImageError(415);const input=json(await raw(req,1024,signal));if(!inboxImageExact(input,action==='load'?['ticket','index']:['ticket'])||typeof input.ticket!=='string'||!/^[a-f0-9]{64}$/.test(input.ticket))throw inboxImageError(400);
    if(action==='cancel'){closeTicket(input.ticket);result={cancelled:true}}else{
     entry=tickets.get(input.ticket);if(!entry||!Number.isSafeInteger(input.index)||input.index<0||input.index>=entry.urls.length||entry.used.has(input.index))throw inboxImageError();current(entry,signal);
     if(loads>=2||entry.budget>=16_000_000||entry.pixels>=32_000_000)throw inboxImageError(429);const reservation=Math.min(2_000_000,16_000_000-entry.budget);loads++;loading=true;entry.used.add(input.index);entry.budget+=reservation;entry.controllers.add(controller);
     let image;try{image=await loadInboxImage(entry.urls[input.index],{resolver:resolverFactory(),request,signal,maxBytes:reservation,assertCurrent:()=>{current(entry,signal);return true}})}catch(error){/* A failed response may already have consumed its full byte allowance. Keep this reservation charged. */throw error}current(entry,signal);entry.budget-=reservation-image.size;if(entry.pixels+image.pixels>32_000_000)throw inboxImageError(413);entry.pixels+=image.pixels;result={mime:image.mime,data:image.data,size:image.size,index:input.index};
    }
   }
   signal.throwIfAborted();if(retired||browserAuthorized(req)!==true)throw inboxImageError();if(entry)current(entry,signal);if(!res.destroyed&&!res.writableEnded)respond(res,200,result,{'Cache-Control':'no-store','X-Content-Type-Options':'nosniff'});return true;
  }catch(error){if(!res.destroyed&&!res.writableEnded)respond(res,error.status||409,{error:inboxImageError().message},{'Cache-Control':'no-store'});return true}
  finally{clearTimeout(timer);signal.removeEventListener('abort',stopRead);req.removeListener('aborted',close);res.removeListener('close',close);controllers.delete(controller);entry?.controllers.delete(controller);if(upload){uploads--;heldBytes-=originalHeld}if(loading)loads--}
 }
 return Object.freeze({route(req,res){const path=new URL(req.url,'http://127.0.0.1');if(!path.pathname.startsWith('/bridge/mail/inbox-images/'))return false;const operation=run(req,res,path);operations.add(operation);operation.then(()=>operations.delete(operation),()=>operations.delete(operation));return operation},retire(){if(retired)return;retired=true;for(const controller of controllers)controller.abort();for(const ticket of tickets.keys())closeTicket(ticket)},async drain(){if(!retired)throw Error('Inbox image reader must retire before drain');while(operations.size)await Promise.allSettled([...operations])}});
}
