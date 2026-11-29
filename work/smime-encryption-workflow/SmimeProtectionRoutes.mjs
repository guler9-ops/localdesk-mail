const prefix='/bridge/mail/smime-protection/';
export function smimeProtectionRoutes({service,parseJson,bodyErrorStatus,respond,browserAuthorized,browserOwner}={}){
 if(typeof parseJson!=='function'||typeof respond!=='function'||typeof browserAuthorized!=='function'||typeof browserOwner!=='string'||!/^[a-f0-9]{64}$/.test(browserOwner))throw TypeError('Fixed paired protection dependencies required');
 const methods={prepare:'prepare',approve:'approve',confirm:'confirm',cancel:'cancel',status:'status','read-prepare':'readPrepare','read-approve':'readApprove'};
 return async(req,res)=>{
  const url=new URL(req.url,'http://127.0.0.1');if(!url.pathname.startsWith(prefix))return false;
  if(browserAuthorized(req)!==true||req.headers.authorization!==undefined){respond(res,403,{error:'Diese private Verschlüsselungs- und Originalansicht gehört ausschließlich zur gekoppelten App.'});return true}
  const action=url.pathname.slice(prefix.length),read=action==='availability';
  if(url.search||!read&&!Object.hasOwn(methods,action)){respond(res,404,{error:'Unbekannter geschützter Vorgang.'});return true}
  if(req.method!==(read?'GET':'POST')){respond(res,405,{error:'Diese Aktion benötigt die passende Methode.'});return true}
  if(!service){respond(res,read?200:503,read?{available:false,reason:'Die private native Verschlüsselungsverbindung ist in diesem Startmodus nicht verfügbar.'}:{error:'Öffne die native App mit privater Zertifikatunterstützung. Es wurde nicht gesendet und kein Original verändert.',mailSendRejected:true});return true}
  if(read){respond(res,200,service.availability());return true}
  const lifetime=new AbortController();let closed=false;
  const abort=()=>{if(!lifetime.signal.aborted)lifetime.abort(Object.assign(Error('Die geschützte Anfrage wurde geschlossen.'),{name:'AbortError'}))};
  const requestClose=()=>{if(req.aborted||req.complete===false&&!req.readableEnded)abort()},responseClose=()=>{if(!res.writableFinished&&!res.writableEnded){closed=true;abort()}};
  req.once('aborted',abort);req.once('close',requestClose);res.once('close',responseClose);if(req.aborted||res.destroyed){closed=true;abort()}
  try{const input=await parseJson(req,action==='read-prepare'?27_000_000:action==='prepare'?4_000_000:4096);lifetime.signal.throwIfAborted();
   const operation=await service[methods[action]](input,{owner:browserOwner,signal:lifetime.signal});lifetime.signal.throwIfAborted();
   if(!closed&&!res.destroyed&&!res.writableEnded)respond(res,200,action==='confirm'?{operation,delivery:operation.delivery}:{operation});
  }catch(error){if(!closed&&!res.destroyed&&!res.writableEnded){const status=bodyErrorStatus?.(error)||(error instanceof SyntaxError||error instanceof TypeError?400:409);respond(res,status,{error:status===400?'Die geschützte Anfrage ist ungültig.':status===413?'Die Nachricht überschreitet die unterstützte Größe.':status===415?'Die geschützte Anfrage benötigt JSON.':error.message,...(error.mailSendRejected===true||error.smimeSendNotStarted===true||action!=='confirm'?{mailSendRejected:true}:{}),...(error.code?{code:error.code}:{}),...(['google-reconnect','disconnected'].includes(error.mailReceiveIssue)?{mailReceiveIssue:error.mailReceiveIssue}:{})})}return true;
  }finally{req.removeListener('aborted',abort);req.removeListener('close',requestClose);res.removeListener('close',responseClose)}
  return true;
 };
}
