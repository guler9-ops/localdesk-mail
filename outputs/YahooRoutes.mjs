import {yahooCallback} from './YahooOAuth.mjs';

const paths=new Set(['availability','accounts','start','status','finish','cancel','handoff','verify','forget','cleanup-preview','cleanup-remove'].map(action=>'/bridge/mail/yahoo/'+action));
const objectKeys=(value,allowed)=>value&&typeof value==='object'&&!Array.isArray(value)&&Object.keys(value).every(key=>allowed.includes(key));
const invalid=()=>Object.assign(new Error('Ungültige Yahoo-Anmeldedaten.'),{code:'input'});

// Root supplies its existing strict UTF8/media/body-limit parser and paired-app proof.
// No API-client scope or Request-body owner/admin override is supported.
export function yahooRoutes({manager,nativeEnabled=false,owner,browserAuthorized,parseJson,respond,runSasl,bodyErrorStatus=()=>null,mailLifecycle,cleanup,requireMailbox=false}){
 if(typeof browserAuthorized!=='function'||typeof parseJson!=='function'||typeof respond!=='function'||typeof owner!=='string')throw new TypeError('Trusted route dependencies required');
 return async function route(req,res){
  const url=new URL(req.url,'http://127.0.0.1'),path=url.pathname;if(!paths.has(path))return false;
  if(!browserAuthorized(req)||req.headers?.authorization){respond(res,403,{error:'Öffnen Sie die gekoppelte App.'});return true}
  const action=path.split('/').at(-1);
  if(!['GET','POST'].includes(req.method)||!(['availability','accounts','status'].includes(action)?req.method==='GET':req.method==='POST')){respond(res,405,{error:'Methode nicht erlaubt.'});return true}
  const available=!!manager&&nativeEnabled===true&&(!requireMailbox||!!mailLifecycle);
  if(action==='availability'){respond(res,200,{available,...(available?manager.availability():{})});return true}
  if(!available){respond(res,409,{error:'Yahoo-Anmeldung benötigt eine eigene freigegebene Appkonfiguration und den nativen Rücksprung.',code:'not-configured'});return true}
  const controller=new AbortController(),signal=controller.signal;
  let bodyParsed=req.method==='GET';
  const abort=()=>{if(!res.writableFinished)controller.abort()};req.once('aborted',abort);res.once('close',abort);
  try{
   let result;
   if(action==='accounts')result={accounts:await manager.list()};
   else if(action==='status'){
    if([...url.searchParams.keys()].some(key=>key!=='state')||url.searchParams.getAll('state').length!==1)throw invalid();
    result=await (mailLifecycle||manager).status(url.searchParams.get('state'),{owner});
   }else{
    const body=await parseJson(req,action==='handoff'?12_000:4096);bodyParsed=true;signal.throwIfAborted();
    if(action==='cleanup-preview'){
     if(!cleanup||!objectKeys(body,[])||Object.keys(body).length)throw invalid();result=await cleanup.preview({owner,signal});
    }else if(action==='cleanup-remove'){
     if(!cleanup)throw invalid();result=await cleanup.remove(body,{owner,signal});
    }else if(action==='start'){
     if(mailLifecycle){
      if(!objectKeys(body,['email','send','remember','forgetSaved','accountId','accountSource','connectionRevision'])||typeof body.email!=='string'||body.send!==undefined&&typeof body.send!=='boolean'||typeof body.remember!=='boolean'||body.forgetSaved!==undefined&&typeof body.forgetSaved!=='boolean')throw invalid();
      result=await mailLifecycle.start(body,{owner,signal});
     }else{
      if(!objectKeys(body,['email','send','source'])||typeof body.email!=='string'||body.send!==undefined&&typeof body.send!=='boolean')throw invalid();
      result=await manager.start(body.email,{owner,send:body.send===true,...(body.source?{source:body.source}:{})});
     }
    }else if(action==='cancel'||action==='finish'){
     if(!objectKeys(body,['state'])||typeof body.state!=='string')throw invalid();
     if(action==='finish'){if(!mailLifecycle)throw invalid();result=await mailLifecycle.finish(body.state,{owner,signal})}
     else result=(mailLifecycle||manager).cancel(body.state,{owner});
    }else if(action==='handoff'){
     if(!objectKeys(body,['callback'])||typeof body.callback!=='string'||body.callback.length>8192||!body.callback.startsWith(yahooCallback+'?'))throw invalid();
     result=await manager.callback(body.callback,{signal});
    }else if(action==='verify'){
     if(!objectKeys(body,['source','send'])||body.send!==undefined&&typeof body.send!=='boolean'||typeof runSasl!=='function')throw invalid();
     const access=await manager.resolve(body.source,{send:body.send===true,signal});await access.assertCurrent();signal.throwIfAborted();
     result=await runSasl({email:access.email,accessToken:access.accessToken,sendAuthorized:body.send===true&&access.sendAuthorized},{signal});
     signal.throwIfAborted();await access.assertCurrent();
    }else if(action==='forget'){
     if(!objectKeys(body,['source']))throw invalid();if(mailLifecycle?.referenced(body.source))throw Object.assign(new Error('Diese Yahoo-Freigabe gehört zu einem verbundenen Mailkonto. Entfernen Sie zuerst genau dieses Konto.'),{code:'source-in-use'});result=await manager.forget(body.source);
    }
   }
   signal.throwIfAborted();if(!res.destroyed&&!res.writableEnded)respond(res,200,result);
  }catch(error){
   if(!signal.aborted&&!res.destroyed&&!res.writableEnded){
    const bodyStatus=bodyParsed?null:bodyErrorStatus(error),status=bodyStatus||error.status||error.statusCode||(['input','callback-invalid'].includes(error.code)?400:['cleanup-stale','install-conflict','vault-unavailable','state-invalid','source-stale','source-in-use','workflow-conflict','account-commit-unconfirmed','scope-denied','refresh-unconfirmed','vault-invalid','reauth'].includes(error.code)?409:502);
    const known=['input','callback-invalid','cleanup-stale','install-conflict','vault-unavailable','state-invalid','source-stale','source-in-use','workflow-conflict','account-commit-unconfirmed','scope-denied','refresh-unconfirmed','vault-invalid','reauth','identity-denied','scope-unavailable','provider-response','provider-error'];
    respond(res,status,{error:bodyStatus?(status===413?'Die Anfrage ist zu groß.':status===415?'Die Eingaben müssen als JSON gesendet werden.':'Die Eingaben müssen gültiges UTF-8-JSON sein.'):known.includes(error.code)?error.message:'Die Yahoo-Verbindung konnte gerade nicht sicher bestätigt werden.',...(known.includes(error.code)?{code:error.code}:{})});
   }
  }finally{req.removeListener('aborted',abort);res.removeListener('close',abort)}
  return true;
 };
}
