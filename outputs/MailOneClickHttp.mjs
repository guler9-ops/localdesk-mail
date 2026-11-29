import https from 'node:https';
import tls from 'node:tls';
import {Resolver} from 'node:dns/promises';
import {isIP,BlockList} from 'node:net';
import {publicDiscoveryDomain,publicDiscoveryAddress} from './DavDiscoveryDns.mjs';

const body=Buffer.from('List-Unsubscribe=One-Click','ascii');
const fail=(message,extra={})=>Object.assign(Error(message),{code:'unsubscribe-transport',...extra});
export function oneClickHttpsUri(value){
 if(typeof value!=='string'||value.length>8192||!/^https:\/\//i.test(value)||/[^\x21-\x7e]|[\\#]/.test(value))throw fail('Das originale Abmeldeziel ist keine hier unterstützte HTTPS-Adresse.');
 let url;try{url=new URL(value)}catch{throw fail('Die originale HTTPS-Adresse ist ungültig.')}
 if(url.protocol!=='https:'||url.username||url.password||url.port&&url.port!=='443'||isIP(url.hostname)||!publicDiscoveryDomain(url.hostname))throw fail('Das originale HTTPS-Abmeldeziel ist nicht zulässig.');
 const original=value.match(/^https:\/\/[^/\?#]+(.*)$/i)?.[1]||'/';
 if((original.startsWith('?')?'/'+original:original)!==url.pathname+url.search)throw fail('Die originale Adresse wird nicht durch eine andere Pfadangabe ersetzt.');
 return url;
}
function check(assertCurrent,signal){signal?.throwIfAborted();if(typeof assertCurrent!=='function'||assertCurrent()!==true)throw fail('Die ursprüngliche Nachricht oder Freigabe ist nicht mehr aktuell.');}
function matchingPeer(address,expected){
 const normal=value=>value?.toLowerCase().startsWith('::ffff:')?value.slice(7):value;
 address=normal(address);expected=normal(expected);if(!publicDiscoveryAddress(address))return false;
 const family=isIP(address),expectedFamily=isIP(expected);if(!family||family!==expectedFamily)return false;
 const exact=new BlockList();exact.addAddress(expected,family===4?'ipv4':'ipv6');return exact.check(address,family===4?'ipv4':'ipv6');
}

// Trusted construction-time hooks are solely for private fixtures. No HTTP
// caller supplies a resolver, request implementation, target or policy flag.
export async function postOneClick(uri,{assertCurrent,signal}={}, {resolverFactory=()=>new Resolver({timeout:2000,tries:1}),request=https.request,connect=tls.connect,timeout=10000}={}){
 const url=oneClickHttpsUri(uri),deadline=AbortSignal.timeout(timeout),combined=signal?AbortSignal.any([signal,deadline]):deadline;
 check(assertCurrent,combined);const resolver=resolverFactory(),cancel=()=>resolver.cancel();combined.addEventListener('abort',cancel,{once:true});
 let addresses;
 try{
  const absent=error=>['ENODATA','ENOTFOUND'].includes(error?.code);
  const values=await Promise.all([resolver.resolve4(url.hostname),resolver.resolve6(url.hostname)].map(promise=>promise.catch(error=>{if(absent(error))return [];throw fail('Die öffentlichen Adressen des Abmeldeanbieters konnten nicht eindeutig geprüft werden.')})));
  check(assertCurrent,combined);addresses=[...new Set(values.flat())];
  if(values.some(rows=>!Array.isArray(rows)||rows.length>64)||!addresses.length||addresses.length>64||!addresses.every(publicDiscoveryAddress))throw fail('Der Abmeldeanbieter verweist nicht ausschließlich auf öffentliche Adressen.');
 }finally{combined.removeEventListener('abort',cancel);resolver.cancel()}
 const address=addresses[0],family=isIP(address),agent=new https.Agent({keepAlive:false,maxCachedSessions:0,proxyEnv:{}});
 return new Promise((resolve,reject)=>{
  let outgoing,response,connectingSocket,settled=false,dispatched=false;
  const finish=(error,value)=>{if(settled)return;settled=true;combined.removeEventListener('abort',abort);response?.destroy();outgoing?.destroy();connectingSocket?.destroy();agent.destroy();if(error){error.dispatched=dispatched;reject(error)}else resolve(value)};
  const abort=()=>finish(fail(dispatched?'Die Abmeldeanfrage wurde unterbrochen; der Ausgang ist unbekannt. Nicht automatisch wiederholen.':'Die Abmeldeanfrage wurde vor dem Versand abgebrochen.'));
  const lookup=(hostname,options,callback)=>{
   if(typeof options==='function'){callback=options;options={}}
   try{check(assertCurrent,combined);if(hostname!==url.hostname)throw fail('Das Verbindungsziel wurde geändert.');if(options?.all)callback(null,[{address,family}]);else callback(null,address,family)}catch(error){callback(error)}
  };
  combined.addEventListener('abort',abort,{once:true});
  // Hold the socket away from the HTTP agent until TLS and the current source
  // are approved. No request headers/body can leak before that final barrier.
  agent.createConnection=(_options,callback)=>{
   let released=false;const release=(error,socket)=>{if(released)return;released=true;callback(error,socket)};
   try{
    check(assertCurrent,combined);connectingSocket=connect({host:url.hostname,port:443,servername:url.hostname,rejectUnauthorized:true,lookup,family,autoSelectFamily:false,ALPNProtocols:['http/1.1']});
    connectingSocket.once('error',()=>release(fail('Die TLS-Verbindung konnte nicht bestätigt werden.')));
    connectingSocket.once('secureConnect',()=>{try{check(assertCurrent,combined);if(settled||!connectingSocket.authorized||!matchingPeer(connectingSocket.remoteAddress,address))throw fail('Zertifikat oder tatsächliche öffentliche Zieladresse sind nicht bestätigt.');release(null,connectingSocket)}catch(error){release(error);connectingSocket.destroy()}});
   }catch(error){release(error)}
  };
  try{
   check(assertCurrent,combined);
   outgoing=request(url,{method:'POST',agent,servername:url.hostname,rejectUnauthorized:true,lookup,family,autoSelectFamily:false,
    headers:{'Content-Type':'application/x-www-form-urlencoded','Content-Length':String(body.length),'Accept-Encoding':'identity'}},res=>{
     response=res;if(settled){res.destroy();return}
     if(!Number.isInteger(res.statusCode)||res.statusCode<200||res.statusCode>599){finish(fail('Die HTTP-Annahme konnte nicht eindeutig beobachtet werden.'));return}
     // Receipt of final status headers is a known HTTP response even if a
     // response body is absent, untrusted, cut off or rejected later.
     finish(null,{dispatched:true,responseObserved:true,httpStatus:res.statusCode,receiverAccepted:res.statusCode>=200&&res.statusCode<300,redirectRefused:res.statusCode>=300&&res.statusCode<400});
    });
   outgoing.once('error',()=>finish(fail(dispatched?'Die Antwort auf die Abmeldeanfrage fehlt. Nicht automatisch wiederholen.':'Die HTTPS-Verbindung ist vor dem Versand fehlgeschlagen.')));
   outgoing.once('socket',socket=>{try{check(assertCurrent,combined);if(!socket.authorized||!matchingPeer(socket.remoteAddress,address))throw fail('Das bestätigte Verbindungsziel wurde geändert.');dispatched=true}catch(error){finish(error)}});
   if(combined.aborted)abort();else outgoing.end(body);
  }catch(error){finish(fail(error.code==='unsubscribe-transport'?error.message:'Die HTTPS-Anfrage konnte nicht sicher begonnen werden.'))}
 });
}
