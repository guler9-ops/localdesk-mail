const prefix='/bridge/mail/smime-compose/';
// Paired manual app only. No generic API actor or bearer can reach a signer.
export function smimeComposeRoutes({service,parseJson,bodyErrorStatus,respond,browserAuthorized,browserOwner}={}){
 if(typeof parseJson!=='function'||typeof respond!=='function'||typeof browserAuthorized!=='function'||typeof browserOwner!=='string'||!/^[a-f0-9]{64}$/.test(browserOwner))throw TypeError('Fixed paired signing route dependencies required');
 return async(req,res)=>{
  const path=new URL(req.url,'http://127.0.0.1');if(!path.pathname.startsWith(prefix))return false;
  if(!browserAuthorized(req)||req.headers.authorization!==undefined){respond(res,403,{error:'Diese private Signaturfunktion gehört ausschließlich zur gekoppelten App.'});return true}
  if(path.search||!['prepare','approve','confirm','status','cancel','pending','availability'].includes(path.pathname.slice(prefix.length))){respond(res,404,{error:'Unbekannter Signaturvorgang.'});return true}
  const action=path.pathname.slice(prefix.length),read=['availability','pending'].includes(action);if(req.method!==(read?'GET':'POST')){respond(res,405,{error:'Diese Signaturaktion benötigt die passende Anfragemethode.'});return true}
  if(!service){respond(res,action==='availability'?200:503,action==='availability'?{available:false,reason:'Die private native Signaturverbindung ist in diesem Startmodus nicht verfügbar.'}:{error:'Starte die native App mit privater Zertifikatunterstützung. Es wurde nicht gesendet.',mailSendRejected:true});return true}
  if(action==='availability'){respond(res,200,service.availability());return true}
  if(action==='pending'){respond(res,200,{items:service.pending({owner:browserOwner})});return true}
  const lifetime=new AbortController();let closed=false;
  const abort=()=>{if(!lifetime.signal.aborted)lifetime.abort(Object.assign(Error('Die manuelle Signaturanfrage wurde geschlossen.'),{name:'AbortError'}))};
  const requestClose=()=>{if(req.aborted||req.complete===false&&!req.readableEnded)abort()};
  const responseClose=()=>{if(!res.writableFinished&&!res.writableEnded){closed=true;abort()}};
  req.once('aborted',abort);req.once('close',requestClose);res.once('close',responseClose);
  if(req.aborted||res.destroyed){closed=true;abort()}
  try{
   const input=await parseJson(req,action==='prepare'?4_000_000:4096);lifetime.signal.throwIfAborted();
   const operation=await service[action](input,{owner:browserOwner,signal:lifetime.signal});
   if(!closed&&!res.destroyed&&!res.writableEnded)respond(res,200,action==='confirm'?{operation,delivery:operation.delivery}:{operation});
  }catch(error){
   if(!closed&&!res.destroyed&&!res.writableEnded){const status=bodyErrorStatus?.(error)||(error instanceof SyntaxError||error instanceof TypeError?400:error.name==='AbortError'?409:409);respond(res,status,{error:status===400?'Die Signaturanfrage ist ungültig.':status===413?'Die Nachricht ist für die Signaturvorbereitung zu groß.':status===415?'Die Signaturanfrage benötigt JSON.':error.message,...(error.mailSendRejected===true||error.smimeSendNotStarted===true||action!=='confirm'?{mailSendRejected:true}:{}),...(['google-reconnect','disconnected'].includes(error.mailReceiveIssue)?{mailReceiveIssue:error.mailReceiveIssue}:{}),...(error.code?{code:error.code}:{})})}
  }finally{req.removeListener('aborted',abort);req.removeListener('close',requestClose);res.removeListener('close',responseClose)}
  return true;
 };
}
