const invalid=()=>Object.assign(new Error('Prüfen Sie die Fastmail-Eingaben.'),{code:'input'});
const exact=(value,keys)=>value&&typeof value==='object'&&!Array.isArray(value)&&Object.keys(value).every(key=>keys.includes(key));
export function fastmailRoutes({oauth,mailbox,lifecycle,cleanup,availability,callbackUrl,owner,browserAuthorized,parseJson,bodyErrorStatus=()=>null,respond}){
 return async function route(req,res){
  const url=new URL(req.url,'http://127.0.0.1'),prefix='/bridge/mail/fastmail/';if(!url.pathname.startsWith(prefix))return false;const action=url.pathname.slice(prefix.length);
  if(!['availability','start','callback','status','finish','cancel','pending','submission-status','submission-review','cleanup-preview','cleanup-remove','folder-prepare','folder-confirm','folder-pending','folder-cancel','folder-clarify','transfer-prepare','transfer-confirm','transfer-pending','transfer-cancel','transfer-clarify'].includes(action)){respond(res,404,{error:'Unbekannte Fastmail-Aktion.'});return true}
  if(action==='callback'){
   res.setHeader?.('Referrer-Policy','no-referrer');res.setHeader?.('Content-Security-Policy',"default-src 'none'; frame-ancestors 'none'; base-uri 'none'");
   if(req.headers?.authorization){respond(res,403,{error:'OAuth-Rücksprünge werden nicht über API-Schlüssel angenommen.'});return true}
   if(req.method!=='GET'||!oauth){respond(res,409,{error:'Diese Fastmail-Anmeldung ist nicht verfügbar.'});return true}
  }else{
   if(!browserAuthorized(req)||req.headers?.authorization){respond(res,403,{error:'Öffnen Sie die gekoppelte App.'});return true}
   if(req.method!==(['availability','status','pending','folder-pending','transfer-pending'].includes(action)?'GET':'POST')){respond(res,405,{error:'Methode nicht erlaubt.'});return true}
   if(action==='availability'){respond(res,200,availability());return true}
   if(!lifecycle){respond(res,409,{error:'Fastmail benötigt eine eigene konfigurierte OAuth-App.',code:'not-configured'});return true}
  }
  const controller=new AbortController(),signal=controller.signal;let parsed=req.method==='GET';const abort=()=>{if(!res.writableFinished)controller.abort()};req.once('aborted',abort);res.once('close',abort);if(req.aborted||res.destroyed||res.writableEnded)controller.abort();
  try{
   let result;
   if(action==='callback'){
    await oauth.callback(new URL(req.url,new URL(callbackUrl).origin).href,{signal});result={outcome:'received',message:'Die Fastmail-Antwort wurde verarbeitet. Kehren Sie zur App zurück und prüfen Sie die Anmeldung.'};
   }else if(action==='status'){
    if([...url.searchParams.keys()].some(key=>key!=='state')||url.searchParams.getAll('state').length!==1)throw invalid();result=await lifecycle.status(url.searchParams.get('state'),{owner});
   }else if(action==='transfer-pending'){if(url.search)throw invalid();result={items:await mailbox.fastmailTransferPending()};
   }else if(action==='folder-pending'){if(url.search)throw invalid();result={items:await mailbox.fastmailFolderPending()};
   }else if(action==='pending'){
    const accounts=mailbox.list();result={items:(await mailbox.fastmailPending()).filter(row=>!['accepted','rejected','observed','reviewed'].includes(row.state)).map(row=>{const matches=accounts.filter(account=>account.fastmailSource?.identity===row.source.identity);const account=matches.length===1?matches[0]:null;return {id:row.id,state:row.state,createdAt:row.createdAt,...(account?{accountId:account.id,accountSource:account.source,connectionRevision:account.connectionRevision,email:account.email}:{}),verificationRequired:true}})};
   }else{
    const body=await parseJson(req,action.startsWith('transfer-')?32768:4096);parsed=true;signal.throwIfAborted();
    if(action==='transfer-prepare'||action==='transfer-confirm'){
     if(!exact(body,['id','accountSource','connectionRevision','operation','intent','folder','source','destination','destinationSource','uids','transferIntent'])||typeof body.id!=='string'||typeof body.accountSource!=='string'||typeof body.connectionRevision!=='string'||!['copy','move'].includes(body.operation)||action==='transfer-prepare'&&body.transferIntent!==undefined)throw invalid();result=action==='transfer-prepare'?await mailbox.fastmailTransferPrepare(body,{signal}):await mailbox.move(body,{copy:body.operation==='copy',signal});
    }else if(action==='transfer-cancel'||action==='transfer-clarify'){
     if(!exact(body,['intentId','intentRevision','confirm','uids'])||!['intentId','intentRevision'].every(key=>typeof body[key]==='string'&&/^[a-f0-9]{64}$/.test(body[key]))||action==='transfer-clarify'&&(body.confirm!==true||!Array.isArray(body.uids)||body.uids.length>25))throw invalid();result=action==='transfer-cancel'?await mailbox.fastmailTransferCancel(body):await mailbox.fastmailTransferClarify(body);
    }else if(action==='folder-prepare'||action==='folder-confirm'){
     if(!exact(body,['id','accountSource','connectionRevision','operation','folder','folderSource','name','parent','folderIntent'])||typeof body.id!=='string'||typeof body.accountSource!=='string'||typeof body.connectionRevision!=='string'||!['create','rename','reparent','delete'].includes(body.operation))throw invalid();if(action==='folder-prepare'&&body.folderIntent!==undefined)throw invalid();result=action==='folder-prepare'?await mailbox.fastmailFolderPrepare(body,{signal}):await mailbox.fastmailFolderConfirm(body,{signal});
    }else if(action==='folder-cancel'||action==='folder-clarify'){
     if(!exact(body,['intentId','intentRevision','confirm'])||!['intentId','intentRevision'].every(key=>typeof body[key]==='string'&&/^[a-f0-9]{64}$/.test(body[key]))||action==='folder-clarify'&&body.confirm!==true)throw invalid();result=action==='folder-cancel'?await mailbox.fastmailFolderCancel(body):await mailbox.fastmailFolderClarify(body);
    }else if(action==='cleanup-preview'){if(!exact(body,[])||Object.keys(body).length)throw invalid();result=await cleanup.preview({owner,signal});
    }else if(action==='cleanup-remove'){result=await cleanup.remove(body,{owner,signal});
    }else if(action==='start'){
     if(!exact(body,['email','send','remember','forgetSaved','accountId','accountSource','connectionRevision'])||typeof body.email!=='string'||typeof body.remember!=='boolean'||body.send!==undefined&&typeof body.send!=='boolean'||body.forgetSaved!==undefined&&typeof body.forgetSaved!=='boolean')throw invalid();result={...await lifecycle.start(body,{owner,signal}),callbackUrl};
    }else if(action==='finish'||action==='cancel'){
     if(!exact(body,['state'])||typeof body.state!=='string')throw invalid();result=action==='finish'?await lifecycle.finish(body.state,{owner,signal}):lifecycle.cancel(body.state,{owner});
    }else if(action==='submission-status'){
     if(!exact(body,['id','accountSource','connectionRevision','statusId'])||typeof body.id!=='string'||typeof body.accountSource!=='string'||typeof body.connectionRevision!=='string'||typeof body.statusId!=='string')throw invalid();result=await mailbox.fastmailSubmissionStatus(body,{signal});
    }else if(action==='submission-review'){
     if(!exact(body,['id','accountSource','connectionRevision','statusId','confirm'])||body.confirm!==true)throw invalid();result=await mailbox.fastmailReviewSubmission(body,{signal});
    }
   }
   signal.throwIfAborted();if(!res.destroyed&&!res.writableEnded)respond(res,200,result);
  }catch(error){if(!signal.aborted&&!res.destroyed&&!res.writableEnded){const bodyStatus=parsed?null:bodyErrorStatus(error),known=['input','callback','cleanup-stale','install-conflict','vault-unavailable','state-invalid','source-stale','scope','identity','capability','refresh-unconfirmed','journal','account-commit-unconfirmed','workflow-conflict','provider-rejected','submission-unconfirmed','capacity'];const sourceFailure=error.mailReceiveIssue==='disconnected';const folderFailure=typeof error.code==='string'&&(error.code.startsWith('folder-')||error.code.startsWith('transfer-'));const status=bodyStatus||(['input','callback'].includes(error.code)?400:known.includes(error.code)||folderFailure||sourceFailure?409:502);respond(res,status,{error:bodyStatus?(status===413?'Die Anfrage ist zu groß.':status===415?'Die Eingaben müssen als JSON gesendet werden.':'Die Eingaben müssen gültiges UTF-8-JSON sein.'):known.includes(error.code)||folderFailure||sourceFailure?error.message:'Die Fastmail-Verbindung konnte gerade nicht sicher bestätigt werden.',...(known.includes(error.code)||folderFailure?{code:error.code}:{}),...(sourceFailure?{mailReceiveIssue:'disconnected'}:{}),...(error.mailFolderUnconfirmed?{mailFolderUnconfirmed:true}:{}),...(['folder-prepare','transfer-prepare'].includes(action)||error.mailFolderNotStarted?{mailFolderNotStarted:true}:{}),...(error.folderIntentId?{folderIntentId:error.folderIntentId}:{})})}}
  finally{req.removeListener('aborted',abort);res.removeListener('close',abort)}return true;
 };
}
