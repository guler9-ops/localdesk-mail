import {endpoint,publicId,idem,exact,failure,limits} from './ConnectorProtocol.mjs';
// Explicit one-shot API client. Neither a key rotation nor a new connection
// generates a new request key or replays an interrupted call.
export function connectorApi({origin,id,bearer,fetch:request=globalThis.fetch}){
 origin=endpoint(origin);if(!publicId(id)||typeof bearer!=='string'||!/^olk_[a-f0-9]{64}$/.test(bearer))throw failure(400,'Verwalteten API-Schlüssel und bestätigte Connector-Adresse angeben.');
 const base=origin+'/c/'+id;
 async function once(path,{body,key,signal}={}){
  if(body!==undefined&&!idem(key))throw failure(400,'Für jeden ausdrücklich neuen Schreibauftrag ist ein bewusst gewählter, dauerhaft gemerkter Idempotency-Key erforderlich.');
  let response;
  try{response=await request(base+path,{method:body===undefined?'GET':'POST',redirect:'error',cache:'no-store',credentials:'omit',headers:{Authorization:'Bearer '+bearer,...(body===undefined?{}:{'Content-Type':'application/json','Idempotency-Key':key})},...(body===undefined?{}:{body:JSON.stringify(body)}),signal})}
  catch{const error=failure(503,body===undefined?'Der Leseaufruf ist unterbrochen.':'Der Schreibausgang ist unbekannt. Nicht mit neuem Schlüssel oder neuem Idempotency-Key automatisch wiederholen.');error.outcome=body===undefined?'unavailable':'unknown';throw error}
  let value;try{
   const reader=response.body.getReader(),parts=[];let length=0;
   try{while(true){const part=await reader.read();if(part.done)break;length+=part.value.byteLength;if(length>limits.response)throw Error('bounded');parts.push(part.value)}}catch(error){await reader.cancel().catch(()=>{});throw error}finally{reader.releaseLock()}
   const bytes=Buffer.concat(parts);if(bytes.subarray(0,3).equals(Buffer.from([239,187,191])))throw Error('bom');value=JSON.parse(new TextDecoder('utf-8',{fatal:true,ignoreBOM:true}).decode(bytes));
  }catch{const error=failure(502,'Die Antwort ist zu groß, ungültig oder unvollständig. Schreibaufrufe nicht automatisch wiederholen.');error.outcome='unknown';throw error}
  const outcome=response.headers.get('x-outlook-connector-outcome')||'unknown',requestId=response.headers.get('x-outlook-connector-request');
  if(!response.ok){const error=failure(response.status,'Der lokale API-Aufruf wurde nicht erfolgreich bestätigt. Originalstatus und Freigaben prüfen; nicht automatisch wiederholen.');error.outcome=outcome;error.requestId=requestId;error.result=value;throw error}
  return {result:value,outcome,requestId};
 }
 return Object.freeze({status:signal=>once('/api/v1/status',{signal}),tools:signal=>once('/api/v1/tools',{signal}),openapi:signal=>once('/api/v1/openapi.json',{signal}),access:(action,signal)=>{if(typeof action!=='string'||!/^[a-z][a-z0-9_.]{0,99}$/.test(action))throw failure(400,'Ungültiger Aktionsname.');return once('/api/v1/access?action='+encodeURIComponent(action),{signal})},call:(body,{idempotencyKey,signal}={})=>{if(!exact(body,['action','input'])||typeof body.action!=='string')throw failure(400,'Aktion und Eingabe ausdrücklich angeben.');return once('/api/v1/call',{body,key:idempotencyKey,signal})}});
}
