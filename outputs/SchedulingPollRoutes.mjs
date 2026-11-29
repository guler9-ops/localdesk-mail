import {failure} from './ConnectorProtocol.mjs';
export function createSchedulingPollRoutes({manager,parseJson,respond,browserAuthorized,relayAuthorized,providers=null,bodyErrorStatus=()=>400,onConfigure=async()=>{}}){
 return async function route(req,res){
  const url=new URL(req.url,'http://127.0.0.1'),admin=url.pathname.startsWith('/bridge/calendar/polls'),participant=url.pathname.startsWith('/scheduling/v1/');
  if(!admin&&!participant)return false;
  const controller=new AbortController(),abort=()=>controller.abort(),close=()=>{if(!res.writableEnded)abort()};req.once('aborted',abort);res.once('close',close);
  try{
   if((admin?browserAuthorized:relayAuthorized)(req)!==true)throw failure(403,'Diese Abstimmungsroute ist nicht freigegeben.');
   if(url.search)throw failure(400,'URL-Parameter sind hier nicht zugelassen.');
   if(admin&&req.method==='GET'&&url.pathname==='/bridge/calendar/polls'){respond(res,200,await manager.status(controller.signal));return true}
   if(req.method!=='POST')throw failure(404,'Diese Abstimmungsroute ist nicht vorhanden.');
   const providerMethod=admin?({'/bridge/calendar/polls/provider-targets':'targets','/bridge/calendar/polls/provider-prepare':'prepare','/bridge/calendar/polls/provider-confirm':'confirm','/bridge/calendar/polls/provider-status':'status','/bridge/calendar/polls/provider-review':'review','/bridge/calendar/polls/provider-complete-observed':'completeObserved','/bridge/calendar/polls/provider-invitation':'invitation'}[url.pathname]):null;
   const method=providerMethod||(admin?({'/bridge/calendar/polls/configure':'configure','/bridge/calendar/polls/create':'create','/bridge/calendar/polls/read':'read','/bridge/calendar/polls/reauthorize':'reauthorize','/bridge/calendar/polls/invitation':'invitation','/bridge/calendar/polls/revoke':'revoke','/bridge/calendar/polls/cancel':'cancel','/bridge/calendar/polls/finalize':'finalize','/bridge/calendar/polls/acknowledge':'acknowledge'}[url.pathname]):({'/scheduling/v1/view':'publicView','/scheduling/v1/vote':'vote'}[url.pathname]));
   if(!method||providerMethod&&!providers)throw failure(404,'Diese Abstimmungsroute ist nicht vorhanden.');
   let input;try{input=await parseJson(req,32768)}catch(error){throw failure(bodyErrorStatus(error),'Ungültiger oder zu großer JSON-Requestbody.')} controller.signal.throwIfAborted();const result=await (providerMethod?providers:manager)?.[method](input,controller.signal);if(method==='configure')await onConfigure();controller.signal.throwIfAborted();respond(res,200,result);return true;
  }catch(error){if(!controller.signal.aborted)respond(res,error.status||503,{error:error.status?error.message:'Der lokale Ausgang ist unklar. Aktuellen Stand lesen; nicht automatisch erneut ausführen.'});return true}
  finally{req.removeListener('aborted',abort);res.removeListener('close',close)}
 };
}
