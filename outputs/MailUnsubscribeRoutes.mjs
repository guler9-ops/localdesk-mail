import {validateOneClickContext} from './MailUnsubscribeOneClick.mjs';
const prefix='/bridge/mail/unsubscribe/',fail=(status,message)=>Object.assign(Error(message),{status}),exact=(value,keys)=>value&&typeof value==='object'&&!Array.isArray(value)&&Object.keys(value).sort().join(',')===[...keys].sort().join(',');
const decode=bytes=>{try{if(bytes.subarray(0,3).equals(Buffer.from([239,187,191])))throw Error();return JSON.parse(new TextDecoder('utf-8',{fatal:true,ignoreBOM:true}).decode(bytes))}catch{throw fail(400,'Die Abmeldeeingabe ist kein gültiges UTF-8-JSON.')}};
async function raw(req,max,signal){const chunks=[];let size=0;for await(const chunk of req.iterator({destroyOnReturn:false})){signal.throwIfAborted();size+=chunk.length;if(size>max)throw fail(413,'Das vollständige Original ist größer als die zugelassene Prüfgrenze.');chunks.push(chunk)}signal.throwIfAborted();return Buffer.concat(chunks)}
export function createMailUnsubscribeRoutes({getService,owner,browserAuthorized,respond,timeout=15000}){
 let uploads=0,declaredBytes=0;
 return async(req,res)=>{
  const url=new URL(req.url,'http://127.0.0.1');if(!url.pathname.startsWith(prefix))return false;
  if(browserAuthorized(req)!==true){respond(res,403,{error:'Koppeln Sie diesen Browser mit Outlook Lokal.'});return true}
  const controller=new AbortController(),closed=()=>{if(!res.writableEnded)controller.abort()},stopRead=()=>req.destroy?.(),timer=setTimeout(()=>controller.abort(),timeout);timer.unref?.();controller.signal.addEventListener('abort',stopRead,{once:true});req.once('aborted',closed);res.once('close',closed);let size=0,admitted=false;
  try{
   if(req.method!=='POST'||url.search||!['prepare','status','confirm','cancel'].includes(url.pathname.slice(prefix.length)))throw fail(404,'Unbekannte lokale Abmeldeaktion.');
   if(req.headers['content-encoding']&&req.headers['content-encoding']!=='identity')throw fail(415,'Komprimierte Originale werden nicht als bytegenauer Prüfauftrag übernommen.');
   const action=url.pathname.slice(prefix.length);let input;
   if(['prepare','status'].includes(action)){
    if(req.headers['content-type']!=='application/octet-stream')throw fail(415,'Für die Prüfung werden die unveränderten Originalbytes benötigt.');
    const header=req.headers['x-outlook-unsubscribe-context'];if(typeof header!=='string'||header.length>8192||!/^[A-Za-z0-9+/]+={0,2}$/.test(header))throw fail(400,'Der Original- und Leserkontext fehlt.');
    const bytes=Buffer.from(header,'base64');if(bytes.length>4096||bytes.toString('base64')!==header)throw fail(400,'Der Leserkontext ist ungültig oder zu groß.');const metadata=decode(bytes);
    if(!exact(metadata,['context','originalRef']))throw fail(400,'Im Leserkontext sind keine fremden Ziele oder Autoritätsangaben erlaubt.');validateOneClickContext(metadata.context,metadata.originalRef);size=metadata.originalRef.size;
    if(uploads>=4||declaredBytes+size>40_000_000)throw fail(429,'Zu viele gleichzeitige Originalprüfungen.');uploads++;declaredBytes+=size;admitted=true;
    input={...metadata,bytes:await raw(req,size,controller.signal)};if(input.bytes.length!==size)throw fail(409,'Das Original wurde nur teilweise übertragen.');
   }else{
    if(!/^application\/json(?:;\s*charset=utf-8)?$/i.test(req.headers['content-type']||''))throw fail(415,'Die Bestätigung benötigt eine JSON-Eingabe.');input=decode(await raw(req,8192,controller.signal));
    if(action==='cancel'&&(!exact(input,['ticket'])||typeof input.ticket!=='string'))throw fail(400,'Die gebundene Vorbereitung fehlt.');
   }
   controller.signal.throwIfAborted();const service=await getService();controller.signal.throwIfAborted();const result=action==='cancel'?service.cancel(input.ticket,owner):await service[action](input,owner,controller.signal);
   if(!res.destroyed&&!res.writableEnded)respond(res,200,result);return true;
  }catch(error){
   if(!res.destroyed&&!res.writableEnded)respond(res,error.status||503,{error:error.status?error.message:'Die Ein-Klick-Anfrage konnte nicht eindeutig abgeschlossen werden. Prüfen Sie die lokale Quittung; nicht automatisch wiederholen.',...(error.receipt?{receipt:error.receipt}:{})},error.status===413?{Connection:'close'}:{});
   return true;
  }finally{clearTimeout(timer);controller.signal.removeEventListener('abort',stopRead);req.removeListener('aborted',closed);res.removeListener('close',closed);if(admitted){uploads--;declaredBytes-=size}}
 };
}
