// The enclosing API must apply its existing paired-browser/loopback checks
// before invoking this route. Managed Bearer/API job dispatch never calls it.
const prefix='/bridge/calendar/google/series-split-exceptions/';
const actions=Object.freeze({read:'read',prepare:'prepare',confirm:'confirm',status:'status',recover:'recover',archive:'archive',discard:'discard','prepare-continuation':'prepareContinuation','confirm-continuation':'confirmContinuation','prepare-cleanup':'prepareCleanup','confirm-cleanup':'confirmCleanup'});
export function createGoogleSplitExceptionsRoutes({getService,owner,readInput,respond,bodyErrorStatus}={}){
 if(typeof getService!=='function'||typeof readInput!=='function'||typeof respond!=='function'||typeof bodyErrorStatus!=='function'||typeof owner!=='string'||!/^[a-f0-9]{64}$/.test(owner))throw Error('Die gepaarte Anbindung für Serienausnahmen fehlt.');
 return async function route(req,res,path){
  if(!path.startsWith(prefix))return false;const name=path.slice(prefix.length);
  if(req.method==='GET'&&name==='pending'){try{const service=await getService();return respond(res,200,{items:await service.pending(owner)}),true}catch(error){return respond(res,409,{error:error.message}),true}}
  if(req.method!=='POST'||!Object.hasOwn(actions,name))return respond(res,404,{error:'Dieser Serienausnahmen-Schritt ist nicht verfügbar.'}),true;
  const controller=new AbortController(),abort=()=>controller.abort(),closed=()=>{if(!res.writableEnded)abort()};req.once?.('aborted',abort);res.once?.('close',closed);let parsed=false;
  try{const input=await readInput(req,name==='prepare'?240000:8192);parsed=true;controller.signal.throwIfAborted();const service=await getService();controller.signal.throwIfAborted();const result=await service[actions[name]](input,owner,controller.signal);if(!controller.signal.aborted)respond(res,200,result)}
  catch(error){if(!controller.signal.aborted)respond(res,bodyErrorStatus(error,parsed),{error:parsed?error.message:'Die Eingaben müssen gültiges UTF-8-JSON sein.'})}
  finally{req.removeListener?.('aborted',abort);res.removeListener?.('close',closed)}return true;
 };
}
