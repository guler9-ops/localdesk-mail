import {exact,failure} from './ConnectorProtocol.mjs';
export async function connectorRoute(req,res,{client,respond,readJson}){
 const path=new URL(req.url,'http://127.0.0.1').pathname;
 if(!path.startsWith('/bridge/connector/'))return false;
 const controller=new AbortController(),abort=()=>controller.abort(),closed=()=>{if(!res.writableEnded)abort()};req.once('aborted',abort);res.once('close',closed);
 try{
  if(new URL(req.url,'http://127.0.0.1').search)throw failure(400,'Für diese Einstellung sind keine URL-Parameter vorgesehen.');
  if(req.method==='GET'&&path==='/bridge/connector/status'){respond(res,200,await client.status());return true}
  const actions={setup:['endpoint','code','expectedRevision'],checkSetup:['expectedRevision'],disconnect:['expectedRevision'],configure:['expectedRevision','enabled','whatsapp','clients']};
  const action=path.slice('/bridge/connector/'.length);
  if(req.method!=='POST'||!Object.hasOwn(actions,action))throw failure(404,'Diese Connector-Einstellung ist nicht vorhanden.');
  const input=await readJson(req,12000);controller.signal.throwIfAborted();if(!(exact(input,actions[action])||action==='configure'&&exact(input,[...actions.configure,'metaInbox'])))throw failure(400,'Die Connector-Einstellung ist unvollständig oder enthält unerlaubte Felder.');
  const result=await client[action](input,controller.signal);controller.signal.throwIfAborted();respond(res,200,result);return true;
 }catch(error){if(!controller.signal.aborted)respond(res,error.status||503,{error:error.status?error.message:'Die Connector-Einstellung wurde nicht abgeschlossen. Prüfen Sie den lokalen Status.'});return true}
 finally{req.removeListener('aborted',abort);res.removeListener('close',closed)}
}
