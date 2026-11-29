import {execFile} from 'node:child_process';
import {fileURLToPath} from 'node:url';

const helper=fileURLToPath(new URL('./Outlook-DAV.py',import.meta.url));
const davErrors={
 discovery:'Der Server hat keinen Kalender oder kein Adressbuch gemeldet. Geben Sie die Adresse der Sammlung direkt ein.',
 settings:'Geben Sie die HTTPS-Adresse der Sammlung, Ihren Benutzernamen und Ihr Passwort ein.',
 auth:'Die Anmeldung wurde abgelehnt. Prüfen Sie den Benutzernamen und das DAV-Passwort oder App-Passwort.',
 redirect:'Der Anbieter leitet die Adresse um. Geben Sie die endgültige HTTPS-Adresse der Sammlung ein.',
 certificate:'Das Zertifikat des Servers konnte nicht geprüft werden.',
 connection:'Die Verbindung zum DAV-Server ist fehlgeschlagen.',
 collection_type:'An dieser Adresse wurde keine Sammlung des ausgewählten Typs gefunden.',
 window:'Wählen Sie einen Zeitraum von höchstens einem Jahr.',
 invalid_xml:'Der Server hat keine lesbare DAV-Antwort geliefert.',
 limit:'Die Antwort ist zu groß. Wählen Sie einen kürzeren Zeitraum oder eine kleinere Sammlung.',
 partial:'Der Server hat einen Teil der Sammlung nicht freigegeben. Der Import wurde abgebrochen.',
 response:'Der Anbieter hat den Abruf der Sammlung abgelehnt.',
 runtime:'Der DAV-Transport konnte nicht gestartet werden.'
};

export function requestDav(request,signal){
 return new Promise(resolve=>{
  const processHandle=execFile(process.env.OUTLOOK_PYTHON||'python3',['-B',helper],{
   timeout:24000,maxBuffer:12_000_000,signal
  },(error,stdout)=>{
   if(error){
    resolve({ok:false,kind:error.code==='ENOENT'?'runtime':'connection'});
    return;
   }
   try{resolve(JSON.parse(stdout))}catch{resolve({ok:false,kind:'response'})}
  });
  processHandle.stdin.on('error',()=>{});
  processHandle.stdin.end(JSON.stringify(request));
 });
}

function davDate(value){
 if(typeof value!=='string'||!/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.000)?Z$/.test(value))return null;
 const stamp=Date.parse(value);
 if(!Number.isFinite(stamp))return null;
 const iso=new Date(stamp).toISOString();
 const normalized=value.length===20?value.slice(0,-1)+'.000Z':value;
 if(iso!==normalized)return null;
 return iso.replace(/[-:]/g,'').replace('.000','');
}

export async function davBridge(action,input,signal,run=requestDav){
 const fail=kind=>({
  status:kind==='runtime'?503:['settings','window'].includes(kind)?400:422,
  result:{error:Object.hasOwn(davErrors,kind)?davErrors[kind]:davErrors.response,
   code:Object.hasOwn(davErrors,kind)?kind:'response'}
 });
 const {kind,url,username,password}=input||{};
 if(!['check','read','discover'].includes(action)||!['caldav','carddav'].includes(kind)||
  ![url,username,password].every(value=>typeof value==='string'&&value.length&&value.length<=2048))
  return fail('settings');
 const request={action:action==='check'?'verify':action,config:{kind,url,username,password}};
 if(action==='discover'&&input.directContext===true)request.directContext=true;
 if(kind==='caldav'&&action==='read'){
  request.start=davDate(input.start);
  request.end=davDate(input.end);
  if(!request.start||!request.end||request.start>=request.end)return fail('window');
 }
 signal?.throwIfAborted();
 const result=await run(request,signal);
 signal?.throwIfAborted();
 if(!result?.ok){
  if(result?.kind==='confirmation_required'){
   let destination;
   try{destination=new URL(result.url)}catch{}
   if(destination?.protocol==='https:'&&!destination.username&&!destination.password&&!destination.search&&!destination.hash&&destination.href.length<=2048)
    return {status:409,result:{error:'Der Anbieter nennt einen anderen Server. Prüfen Sie die Adresse '+destination.href+' und tragen Sie sie bei Bedarf selbst ein.'}};
  }
  return fail(result?.kind);
 }
 if(action==='check')return {status:200,result:{name:result.name||''}};
 if(action==='discover'){
  if(!Array.isArray(result.collections)||result.collections.length>100)return fail('response');
  const collections=[];
  let anchor;
  try{anchor=new URL(url)}catch{return fail('settings')}
  for(const entry of result.collections){
   if(typeof entry?.url!=='string'||entry.url.length>2048||typeof entry.name!=='string')continue;
   let target;
   try{target=new URL(entry.url)}catch{continue}
   if(target.protocol!=='https:'||target.origin!==anchor.origin||target.username||target.password||target.search||target.hash)continue;
   collections.push({url:target.href,name:entry.name.slice(0,300)});
  }
  return {status:200,result:{collections}};
 }
 if(!Array.isArray(result.records))return fail('response');
 return {status:200,result:{items:result.records}};
}
