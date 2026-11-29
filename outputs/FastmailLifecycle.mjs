const error=(code,message)=>Object.assign(new Error(message),{code});
const source=account=>Object.fromEntries(['id','provider','generation','identity',...(account.storage==='session'?['storage','instance']:[])].map(key=>[key,account[key]]));
const exactSource=(a,b)=>a&&b&&['id','provider','generation','identity','storage','instance'].every(key=>a[key]===b[key]);

export function fastmailMailLifecycle({oauth,mailbox,now=Date.now}){
 const sessions=new Map();
 const lookup=(state,owner)=>{const session=sessions.get(state);if(!session||session.owner!==owner||session.expires<now())throw error('state-invalid','Diese Fastmail-Einrichtung ist nicht mehr offen. Prüfen Sie die Kontenübersicht und beginnen Sie bei Bedarf erneut.');return session};
 const receiptCurrent=account=>mailbox.list().some(row=>row.id===account.id&&row.source===account.source&&row.connectionRevision===account.connectionRevision&&exactSource(row.fastmailSource,account.fastmailSource));
 return {
  async start(input,{owner,signal}={}){
   signal?.throwIfAborted();
   const intent=await mailbox.fastmailConnectionIntent(input);signal?.throwIfAborted();
   const started=await oauth.start(intent.email,{owner,send:input.send===true,remember:intent.remember,...(intent.oauthSource?{source:intent.oauthSource}:{})});
   if(signal?.aborted){oauth.cancel(started.state,{owner});throw signal.reason}
   const frozen=structuredClone(intent);Object.freeze(frozen.mailConnection);if(frozen.oauthSource)Object.freeze(frozen.oauthSource);Object.freeze(frozen);
   for(const [state,item]of sessions)if(item.expires<now())sessions.delete(state);
   sessions.set(started.state,{owner,intent:frozen,expires:started.expires,phase:'pending',controller:new AbortController()});return started;
  },
  async status(state,{owner}={}){
   const session=lookup(state,owner),authorization=await oauth.status(state,{owner});
   if(session.account)return {outcome:'connected',account:structuredClone(session.account),current:receiptCurrent(session.account)&&authorization.current===true};
   if(session.phase==='connecting')return {outcome:'connecting'};
   if(session.phase==='cancelled')return {outcome:'cancelled'};
   if(session.phase==='uncertain')return {outcome:'uncertain'};
   if(authorization.outcome==='completed')return {outcome:authorization.current?'authorized':'stale',readable:authorization.account.readable===true,sendAuthorized:authorization.account.sendAuthorized===true};
   return {outcome:authorization.outcome};
  },
  async finish(state,{owner,signal}={}){
   const session=lookup(state,owner);signal?.throwIfAborted();
   if(session.account){const authorization=await oauth.status(state,{owner});if(!receiptCurrent(session.account)||authorization.current!==true)throw error('source-stale','Die eingerichtete Fastmail-Verbindung wurde inzwischen geändert. Öffnen Sie die aktuelle Verbindung.');return {outcome:'connected',account:structuredClone(session.account)}}
   if(session.phase==='connecting')throw error('workflow-conflict','Das Fastmail-Konto wird bereits fertig verbunden. Prüfen Sie gleich den Anmeldestand.');
   if(session.phase==='uncertain')throw error('account-commit-unconfirmed','Die Kontospeicherung ist nicht eindeutig bestätigt. Laden Sie die gespeicherten Konten in der Kontenübersicht neu, bevor Sie weiter einrichten.');
   if(session.phase==='cancelled')throw error('state-invalid','Diese Fastmail-Einrichtung wurde abgebrochen.');
   const authorization=await oauth.status(state,{owner});signal?.throwIfAborted();
   if(authorization.outcome!=='completed'||authorization.current!==true)throw error('source-stale','Fastmail hat diese Anmeldung noch nicht eindeutig bestätigt. Prüfen Sie den Anmeldestand.');
   if(session.phase==='connecting'||session.phase==='cancelled')throw error('workflow-conflict','Die Fastmail-Einrichtung wurde inzwischen geändert.');
   session.phase='connecting';const abort=()=>session.controller.abort();signal?.addEventListener('abort',abort,{once:true});
   try{
    const account=await mailbox.connectFastmail({source:source(authorization.account),intent:session.intent},{signal:session.controller.signal});
    // A completed durable account-CAS is authoritative even if the HTTP caller is gone.
    session.account=structuredClone(account);session.phase='connected';return {outcome:'connected',account:structuredClone(account)};
   }catch(failure){session.phase=failure.code==='account-commit-unconfirmed'?'uncertain':session.controller.signal.aborted?'cancelled':'authorized';throw failure}
   finally{signal?.removeEventListener('abort',abort)}
  },
  cancel(state,{owner}={}){
   const session=lookup(state,owner);if(session.account)return {outcome:'connected',account:structuredClone(session.account)};
   const connecting=session.phase==='connecting';session.controller.abort();oauth.cancel(state,{owner});if(!connecting)session.phase='cancelled';
   return {outcome:connecting?'settling':'cancelled'};
  },
  referenced(grantSource){return mailbox.list().some(account=>exactSource(account.fastmailSource,grantSource))}
 };
}
