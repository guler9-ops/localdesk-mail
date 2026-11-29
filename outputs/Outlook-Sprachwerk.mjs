import {randomBytes,randomUUID,createHash,timingSafeEqual} from 'node:crypto';

const digest=value=>createHash('sha256').update(value).digest();
const textLimit=120000;
export function dictationManager({port,launch,now=Date.now,ttl=300000}={}){
 if(!Number.isInteger(port)||port<1024||port>65535)throw new Error('Ungültiger lokaler Port.');
 const sessions=new Map();
 const close=(session,status)=>{clearTimeout(session.timer);session.status=status;session.text=undefined;session.secret=undefined;session.launchController?.abort()};
 const refresh=session=>{if(now()>=session.expiresAt&&!['consumed','cancelled','expired'].includes(session.status))close(session,'expired');return session};
 const snapshot=session=>({v:1,id:session.id,status:session.status,expiresAt:session.expiresAt,...(session.status==='ready'?{text:session.text}:{})});
 const fail=(status,message)=>Object.assign(new Error(message),{status});
 const lookup=id=>{const session=sessions.get(id);if(!session)throw fail(410,'Diese Diktat-Verbindung ist nicht mehr verfügbar. Bitte neu öffnen.');return refresh(session)};
 return {
  async start({signal}={}){
   if(signal?.aborted)throw fail(503,'Die Diktatanfrage wurde abgebrochen.');
   for(const session of sessions.values())if(['waiting','ready'].includes(refresh(session).status))close(session,'cancelled');
   while(sessions.size>=32)sessions.delete(sessions.keys().next().value);
   const token=randomBytes(32).toString('hex'),id=randomUUID();
   const session={id,status:'waiting',expiresAt:now()+ttl,secret:digest(token),launchController:new AbortController()};
   session.timer=setTimeout(()=>{if(['waiting','ready'].includes(session.status))close(session,'expired')},ttl);
   session.timer.unref?.();
   sessions.set(id,session);
   const abort=()=>close(session,'cancelled');
   signal?.addEventListener('abort',abort,{once:true});
   const url='sprachwerk-outlook://dictation?v=1&port='+port+'&id='+id+'&token='+token;
   let opened=false;
   try{opened=await launch(url,session.launchController.signal)}catch{}
   finally{signal?.removeEventListener('abort',abort)}
   if(signal?.aborted)abort();
   refresh(session);
   if(!opened||!['waiting','ready'].includes(session.status)){
    close(session,session.status==='expired'?'expired':'cancelled');
    throw fail(503,'Für die sichere Rückgabe wird eine passende Sprachwerk-Version benötigt. Nutzen Sie bis dahin „Sprachwerk öffnen“ und „Sprachwerk-Text einfügen“.');
   }
   return {...snapshot(session),opened:true};
  },
  status(id){return snapshot(lookup(id))},
  cancel(id){const session=lookup(id);if(session.status!=='consumed')close(session,'cancelled');return snapshot(session)},
  consume(id){
   const session=lookup(id);
   if(session.status!=='ready')throw fail(409,'Dieses Diktat kann nicht übernommen werden. Bitte die Verbindung neu öffnen.');
   const text=session.text;close(session,'consumed');return {...snapshot(session),text};
  },
  native(id,token){
   const session=lookup(id);
   if(!session.secret||typeof token!=='string'||!timingSafeEqual(digest(token),session.secret))
    throw fail(410,'Diese Diktat-Verbindung ist abgelaufen oder beendet.');
   return {v:1,id:session.id,status:session.status,expiresAt:session.expiresAt};
  },
  submit(id,token,input){
   this.native(id,token);const session=lookup(id);
   if(session.status!=='waiting')throw fail(409,'Dieses Diktat wurde bereits zurückgegeben.');
   if(!input||input.v!==1||Object.keys(input).some(key=>!['v','text'].includes(key))||
      typeof input.text!=='string'||!input.text.trim()||Buffer.byteLength(input.text,'utf8')>textLimit||input.text.includes('\0'))
    throw fail(400,'Der Diktattext ist leer, ungültig oder zu lang.');
   session.text=input.text;session.status='ready';
   return {v:1,id:session.id,status:'ready',expiresAt:session.expiresAt};
  },
  nativeCancel(id,token){this.native(id,token);return this.cancel(id)}
 };
}

// Call only after Outlook's existing Host/Origin validation. Control routes
// additionally require its browser pairing key; native routes use one capability.
export async function dictationRoute(req,res,{manager,browserAuthorized}={}){
 const url=new URL(req.url,'http://127.0.0.1');
 const control=url.pathname.match(/^\/bridge\/sprachwerk\/dictation\/(start|[a-f0-9-]{36})(?:\/(consume|cancel))?$/);
 const native=url.pathname.match(/^\/sprachwerk\/v1\/dictation\/([a-f0-9-]{36})(?:\/(result|cancel))?$/);
 if(!control&&!native)return false;
 const respond=(status,value)=>{if(res.destroyed||res.writableEnded)return;res.writeHead(status,{'Content-Type':'application/json; charset=utf-8','Cache-Control':'no-store'});res.end(JSON.stringify(value))};
 const body=async()=>{
  let count=0,parts=[];
  const stream=typeof req.iterator==='function'?req.iterator({destroyOnReturn:false}):req;
  for await(const chunk of stream){count+=chunk.length;if(count>786432)throw Object.assign(new Error('Der Diktattext ist zu lang.'),{status:413});parts.push(chunk)}
  try{return JSON.parse(new TextDecoder('utf-8',{fatal:true,ignoreBOM:true}).decode(Buffer.concat(parts)))}catch{throw Object.assign(new Error('Ungültige Diktatanfrage.'),{status:400})}
 };
 try{
  if(url.search)throw Object.assign(new Error('Ungültige Diktatanfrage.'),{status:400});
  if(control){
   if(!browserAuthorized)throw Object.assign(new Error('Outlook zuerst mit diesem Browser koppeln.'),{status:403});
   const [,id,action]=control;
   if(id==='start'&&!action&&req.method==='POST'){
    const input=await body();if(input?.v!==1||Object.keys(input).length!==1)throw Object.assign(new Error('Ungültige Diktatversion.'),{status:400});
    const controller=new AbortController();
    const aborted=()=>{if(!res.writableEnded)controller.abort()};
    res.once?.('close',aborted);
    try{
     const result=await manager.start({signal:controller.signal});
     if(controller.signal.aborted){manager.cancel(result.id);throw Object.assign(new Error('Die Diktatanfrage wurde abgebrochen.'),{status:503})}
     respond(200,result);
    }finally{res.removeListener?.('close',aborted)}
   }else if(id!=='start'&&!action&&req.method==='GET')respond(200,manager.status(id));
   else if(id!=='start'&&req.method==='POST'&&['consume','cancel'].includes(action)){
    const input=await body();if(input?.v!==1||Object.keys(input).length!==1)throw Object.assign(new Error('Ungültige Diktatversion.'),{status:400});
    respond(200,manager[action](id));
   }else respond(405,{error:'Diese Diktataktion ist nicht verfügbar.'});
  }else{
   const [,id,action]=native;const token=req.headers['x-sprachwerk-token'];
   if(req.headers.origin)throw Object.assign(new Error('Die Diktatrückgabe ist nur für die lokale Sprachwerk-App bestimmt.'),{status:403});
   if(!action&&req.method==='GET')respond(200,manager.native(id,token));
   else if(action==='result'&&req.method==='POST')respond(200,manager.submit(id,token,await body()));
   else if(action==='cancel'&&req.method==='POST')respond(200,manager.nativeCancel(id,token));
   else respond(405,{error:'Diese Diktataktion ist nicht verfügbar.'});
  }
 }catch(error){respond(error.status||500,{error:error.status?error.message:'Die lokale Diktatverbindung ist nicht verfügbar.'})}
 return true;
}
