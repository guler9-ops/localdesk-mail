const base='/bridge/mail/smime-compose/history';
export function signJournalRoutes({operations,startupError,parseJson,bodyErrorStatus,respond,browserAuthorized,browserOwner}={}){
 if(typeof parseJson!=='function'||typeof respond!=='function'||typeof browserAuthorized!=='function'||typeof browserOwner!=='string'||!/^[a-f0-9]{64}$/.test(browserOwner))throw TypeError('Private paired signing history dependencies required');
 return async(req,res)=>{
  const url=new URL(req.url,'http://127.0.0.1');if(url.pathname!==base&&!url.pathname.startsWith(base+'/'))return false;
  if(!browserAuthorized(req)||req.headers.authorization!==undefined){respond(res,403,{error:'Dieser lokale Signaturverlauf gehört ausschließlich zur gekoppelten App.'});return true}
  const action=url.pathname===base?'history':url.pathname.slice(base.length+1);
  if(url.search||!['history','preview','confirm','cancel'].includes(action)){respond(res,404,{error:'Unbekannte Verlaufsaktion.'});return true}
  if(req.method!==(action==='history'?'GET':'POST')){respond(res,405,{error:'Unpassende Anfragemethode.'});return true}
  if(!operations){respond(res,503,{error:startupError?.code==='sign-journal-legacy'?'Ein älterer Testverlauf oder eine alte Sperre wurde gefunden. Nichts wurde verändert. Eine sichere Übernahme ist noch nicht verfügbar.':'Der lokale Signaturverlauf ist nicht verfügbar. Starte die native App und prüfe den freien Speicher.',code:startupError?.code||'sign-history-unavailable'});return true}
  const lifetime=new AbortController();let closed=false;
  const abort=()=>{if(!lifetime.signal.aborted)lifetime.abort(Object.assign(Error('Die Verlaufsanfrage wurde geschlossen.'),{name:'AbortError'}))};
  const reqClose=()=>{if(req.aborted||req.complete===false&&!req.readableEnded)abort()},resClose=()=>{if(!res.writableFinished&&!res.writableEnded){closed=true;abort()}};
  req.once('aborted',abort);req.once('close',reqClose);res.once('close',resClose);if(req.aborted||res.destroyed){closed=true;abort()}
  try{const input=action==='history'?undefined:await parseJson(req,action==='preview'?32768:4096);lifetime.signal.throwIfAborted();const result=action==='history'?operations.history({owner:browserOwner}):operations[action](input,{owner:browserOwner});if(!closed&&!res.destroyed&&!res.writableEnded)respond(res,200,{[action==='history'?'history':action==='preview'?'preview':'result']:result})}
  catch(error){if(!closed&&!res.destroyed&&!res.writableEnded)respond(res,bodyErrorStatus?.(error)||(error.code==='sign-journal-capacity'?507:['sign-history-input','sign-cleanup-input'].includes(error.code)?400:error.code?.startsWith('sign-cleanup')?409:503),{error:error.message,code:error.code||'sign-history-unavailable'})}
  finally{req.removeListener('aborted',abort);req.removeListener('close',reqClose);res.removeListener('close',resClose)}return true;
 };
}
