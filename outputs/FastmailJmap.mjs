import {domainToASCII} from 'node:url';
import {createHash} from 'node:crypto';
export const capabilities=Object.freeze({core:'urn:ietf:params:jmap:core',mail:'urn:ietf:params:jmap:mail',submission:'urn:ietf:params:jmap:submission'});
export const fastmailUrls=Object.freeze({session:'https://api.fastmail.com/jmap/session',authorize:'https://api.fastmail.com/oauth/authorize',token:'https://api.fastmail.com/oauth/refresh'});
const fail=(code,message)=>Object.assign(new Error(message),{code});
const id=value=>typeof value==='string'&&/^[A-Za-z0-9_-]{1,255}$/.test(value);
const object=value=>value&&typeof value==='object'&&!Array.isArray(value);
const address=value=>{if(typeof value!=='string'||value.length>254||!/^[^\s@<>\x00-\x1f\x7f]+@[^\s@<>.]+(?:\.[^\s@<>.]+)+$/.test(value))return null;const split=value.lastIndexOf('@'),domain=domainToASCII(value.slice(split+1));const canonical=value.slice(0,split).toLowerCase()+'@'+domain.toLowerCase();return domain&&canonical.length<=254?canonical:null};
const sha=value=>createHash('sha256').update(value).digest('hex');
export const mailUid=(accountId,emailId)=>{if(!id(accountId)||!id(emailId))throw fail('id','Ungültige Fastmail-Nachrichtenkennung.');return 'jmap:'+Buffer.from(JSON.stringify([accountId,emailId])).toString('base64url')};
export function decodeMailUid(uid,accountId){try{if(typeof uid!=='string'||!/^jmap:[A-Za-z0-9_-]{1,700}$/.test(uid))throw Error();const raw=uid.slice(5),value=JSON.parse(Buffer.from(raw,'base64url').toString('utf8'));if(!Array.isArray(value)||value.length!==2||value[0]!==accountId||!id(value[1])||mailUid(...value)!==uid)throw Error();return value[1]}catch{throw fail('id','Die Nachricht gehört nicht zu diesem Fastmail-Konto.')}}
function endpoint(raw,kind){
 let url;try{url=new URL(raw)}catch{throw fail('endpoint','Fastmail hat keine gültige Serveradresse geliefert.')}
 const origins=kind==='download'?['https://api.fastmail.com','https://www.fastmailusercontent.com']:['https://api.fastmail.com'];
 if(!origins.includes(url.origin)||url.username||url.password||url.hash||!url.pathname.startsWith('/jmap/')||url.pathname.includes('%')||url.pathname.includes('..'))throw fail('endpoint','Die Fastmail-Serveradresse konnte nicht sicher bestätigt werden.');
 return url.href;
}
function template(raw,kind,values){
 if(typeof raw!=='string'||raw.length>1500)throw fail('endpoint','Fastmail hat keine gültige Übertragungsadresse geliefert.');
 const required=kind==='upload'?['accountId']:['accountId','blobId','name','type'];
 if(required.some(key=>(raw.match(new RegExp('\\{'+key+'\\}','g'))||[]).length!==1)||[...raw.matchAll(/\{([^}]+)\}/g)].some(match=>!required.includes(match[1])))throw fail('endpoint','Die Fastmail-Übertragungsadresse wird nicht unterstützt.');
 // Validate both the trusted template shape and its expanded endpoint without allowing encoded path separators from identifiers.
 const safe=raw.replace(/\{[^}]+\}/g,'PLACEHOLDER');endpoint(safe,kind);
 const value=raw.replace(/\{([^}]+)\}/g,(_,key)=>encodeURIComponent(values[key]));const url=new URL(value);
 if(url.username||url.password||url.hash)throw fail('endpoint','Ungültige Übertragungsadresse.');return url.href;
}
export function fastmailJmap({http=fetch,now=Date.now}={}){
 async function bytes(url,{accessToken,signal,method='GET',headers={},body,max=4_000_000,onDispatch,beforeDispatch}={}){
  if(typeof accessToken!=='string'||!/^[\x21-\x7e]{1,8192}$/.test(accessToken))throw fail('token','Die Fastmail-Freigabe ist ungültig.');signal?.throwIfAborted();
  const combined=signal?AbortSignal.any([signal,AbortSignal.timeout(10_000)]):AbortSignal.timeout(10_000);beforeDispatch?.();onDispatch?.();const response=await http(url,{method,headers:{...headers,Authorization:'Bearer '+accessToken},body,signal:combined,redirect:'error'});
  if(!response.ok)throw fail(response.status===401?'reauth':'provider','Fastmail konnte den Vorgang nicht bestätigen.');
  const reader=response.body?.getReader();if(!reader)throw fail('response','Fastmail hat keine lesbare Antwort geliefert.');const chunks=[];let count=0;
  try{for(;;){const item=await reader.read();if(item.done)break;combined.throwIfAborted();count+=item.value.byteLength;if(count>max)throw fail('limit','Die Fastmail-Antwort ist zu groß.');chunks.push(item.value)}}finally{try{await reader.cancel()}catch{}reader.releaseLock()}
  combined.throwIfAborted();return Buffer.concat(chunks);
 }
 async function json(url,options){const raw=await bytes(url,options);let data;try{data=JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(raw))}catch{throw fail('response','Fastmail hat keine gültige JSON-Antwort geliefert.')}if(!object(data))throw fail('response','Fastmail hat eine ungültige Antwort geliefert.');return data}
 async function session(accessToken,{signal,send=false,expected,clientBinding}={}){
  const value=await json(fastmailUrls.session,{accessToken,signal,max:256_000});const accountId=value.primaryAccounts?.[capabilities.mail],account=value.accounts?.[accountId];
  if(!address(value.username)||!id(accountId)||!object(account)||account.isPersonal!==true||!object(value.capabilities?.[capabilities.core])||!object(value.capabilities?.[capabilities.mail])||!object(account.accountCapabilities?.[capabilities.mail]))throw fail('capability','Fastmail hat kein nutzbares persönliches Mailkonto bestätigt.');
  if(send&&(!object(value.capabilities?.[capabilities.submission])||value.primaryAccounts?.[capabilities.submission]!==accountId||!object(account.accountCapabilities?.[capabilities.submission])||account.isReadOnly!==false))throw fail('scope','Fastmail hat für dieses Konto keinen Versandzugriff bestätigt.');
  const core=value.capabilities[capabilities.core];for(const key of ['maxSizeUpload','maxSizeRequest','maxObjectsInGet','maxObjectsInSet','maxCallsInRequest'])if(core[key]!==undefined&&(!Number.isSafeInteger(core[key])||core[key]<1))throw fail('capability','Fastmail hat ungültige Protokollgrenzen geliefert.');
  const limits=Object.freeze({request:Math.min(core.maxSizeRequest||4_000_000,4_000_000),upload:Math.min(core.maxSizeUpload||3_000_000,3_000_000),sealedUpload:Math.min(core.maxSizeUpload||3_000_000,8_000_000),get:Math.min(core.maxObjectsInGet||25,25),set:Math.min(core.maxObjectsInSet||50,50)});
  const identity=sha(JSON.stringify(['fastmail-jmap-identity-v1',clientBinding,address(value.username),accountId]));if(expected&&expected!==identity)throw fail('identity','Die Fastmail-Anmeldung gehört nicht zum bisherigen Konto.');
  return Object.freeze({username:address(value.username),accountId,identity,apiUrl:endpoint(value.apiUrl,'api'),uploadUrl:value.uploadUrl,downloadUrl:value.downloadUrl,limits,accountReadOnly:account.isReadOnly!==false,sendCapable:object(value.capabilities[capabilities.submission])&&value.primaryAccounts[capabilities.submission]===accountId&&object(account.accountCapabilities[capabilities.submission])&&account.isReadOnly===false,raw:value});
 }
 async function call(context,name,args,{signal,submission=false,onDispatch}={}){
  await context.assertCurrent?.();signal?.throwIfAborted();
  const using=[capabilities.core,capabilities.mail,...(submission?[capabilities.submission]:[])];
  const body=JSON.stringify({using,methodCalls:[[name,{accountId:context.accountId,...args},'call']]});
  if(Buffer.byteLength(body)>(context.limits?.request||4_000_000)||Array.isArray(args.ids)&&args.ids.length>(context.limits?.get||25)||name.endsWith('/set')&&Object.keys(args.create||{}).length+Object.keys(args.update||{}).length+(args.destroy?.length||0)>(context.limits?.set||50))throw fail('limit','Der Vorgang überschreitet eine von Fastmail gemeldete Protokollgrenze.');
  const value=await json(context.apiUrl,{accessToken:context.accessToken,signal,method:'POST',headers:{'Content-Type':'application/json'},body,onDispatch,beforeDispatch:context.assertDispatch});
  const implicit=name==='EmailSubmission/set'&&args.onSuccessUpdateEmail;
  if(!Array.isArray(value.methodResponses)||value.methodResponses.length<1||value.methodResponses.length>(implicit?2:1))throw fail('response','Fastmail hat keine eindeutige Methoden-Antwort geliefert.');const [method,result,tag]=value.methodResponses[0];
  if(tag!=='call'||!object(result))throw fail('response','Fastmail hat eine fremde Methoden-Antwort geliefert.');if(method==='error')throw Object.assign(fail('method','Fastmail hat die gewünschte Aktion nicht bestätigt.'),{methodError:result.type});if(method!==name||result.accountId!==context.accountId)throw fail('response','Die Fastmail-Antwort gehört nicht zum gewählten Konto.');
  if(!name.endsWith('/set'))await context.assertCurrent?.();
  if(implicit){const extra=value.methodResponses[1];if(extra&&(!Array.isArray(extra)||extra[2]!==tag||!['Email/set','error'].includes(extra[0])||!object(extra[1])||extra[0]==='Email/set'&&extra[1].accountId!==context.accountId))throw fail('response','Fastmail hat eine ungültige Serverkopie-Antwort geliefert.');return {...result,implicitEmailResult:extra?.[0]==='Email/set'?extra[1]:null}}
  return result;
 }
 async function mailboxes(context,{signal}={}){
  const result=await call(context,'Mailbox/get',{ids:null,properties:['id','name','parentId','role','sortOrder','myRights']},{signal});if(!Array.isArray(result.list)||result.list.length>1000||result.list.some(row=>!id(row.id)||typeof row.name!=='string'||row.name.length>1000||!object(row.myRights)))throw fail('response','Fastmail hat keine gültige Ordnerliste geliefert.');if(new Set(result.list.map(item=>item.id)).size!==result.list.length)throw fail('response','Fastmail hat mehrdeutige Ordnerkennungen geliefert.');return result.list;
 }
 async function folder(context,mailbox,options){const list=await mailboxes(context,options);const matches=mailbox==='INBOX'?list.filter(item=>item.role==='inbox'):list.filter(item=>item.id===mailbox);if(matches.length!==1||matches[0].myRights.mayReadItems!==true)throw fail('folder','Dieser Fastmail-Ordner ist nicht lesbar.');return matches[0]}
 async function identities(context,{signal}={}){const result=await call(context,'Identity/get',{ids:null},{signal,submission:true});if(!Array.isArray(result.list)||result.list.length>1000||result.list.some(item=>!id(item.id)||!address(item.email)))throw fail('response','Fastmail hat keine gültigen Absender geliefert.');return result.list}
 async function receive(context,{known=[],mailbox='INBOX',before,signal}={}){
  if(!Array.isArray(known)||known.length>1000)throw fail('input','Ungültige bekannte Nachrichten.');known.forEach(uid=>decodeMailUid(uid,context.accountId));const box=await folder(context,mailbox,{signal});
  const pageLimit=context.limits?.get||25,result=await call(context,'Email/query',{filter:{inMailbox:box.id},sort:[{property:'receivedAt',isAscending:false}],limit:pageLimit,...(before&&before!=='start'?{anchor:decodeMailUid(before,context.accountId),anchorOffset:1}:{})},{signal});
  if(!Array.isArray(result.ids)||result.ids.length>pageLimit||result.ids.some(value=>!id(value))||new Set(result.ids).size!==result.ids.length)throw fail('response','Fastmail hat keine gültigen Nachrichtenkennungen geliefert.');
  const details=result.ids.length?await call(context,'Email/get',{ids:result.ids,properties:['id','blobId','keywords','size']},{signal}):{list:[]};if(!Array.isArray(details.list)||details.list.some(item=>!id(item.id)||!result.ids.includes(item.id)||!id(item.blobId)||!Number.isSafeInteger(item.size)||item.size<0||!object(item.keywords))||new Set(details.list.map(item=>item.id)).size!==details.list.length)throw fail('response','Fastmail hat keine gültigen Nachrichtendaten geliefert.');
  const missing=details.notFound||[];if(!Array.isArray(missing)||missing.some(value=>!result.ids.includes(value))||new Set(missing).size!==missing.length||result.ids.some(value=>!details.list.some(item=>item.id===value)&&!missing.includes(value))||details.list.some(item=>missing.includes(item.id)))throw fail('response','Fastmail hat keine vollständige Nachrichtenantwort geliefert.');
  const messages=[],flags=[];let skipped=missing.length,budget=20_000_000;
  for(const row of details.list){const uid=mailUid(context.accountId,row.id);flags.push({uid,unread:row.keywords.$seen!==true,flagged:row.keywords.$flagged===true});if(known.includes(uid))continue;if(row.size>20_000_000||row.size>budget){skipped++;continue}const content=await download(context,row.blobId,{signal,max:Math.min(20_000_000,budget)});budget-=content.length;const partial=Math.max(row.size,content.length)>1_000_000;let preview=content;if(partial){let end=content.indexOf(Buffer.from('\r\n\r\n')),separator=4;if(end<0){end=content.indexOf(Buffer.from('\n\n'));separator=2}if(end<0||end>65_536){skipped++;continue}preview=content.subarray(0,end+separator)}messages.push({uid,id:uid,eml:preview.toString('base64'),unread:row.keywords.$seen!==true,flagged:row.keywords.$flagged===true,...(partial?{remoteSize:Math.max(row.size,content.length)}:{})})}
  return {ok:true,messages,flags,skipped,olderCursor:result.ids.length===pageLimit?mailUid(context.accountId,result.ids.at(-1)):null};
 }
 async function download(context,blobId,{signal,max=20_000_000}={}){if(!id(blobId))throw fail('id','Ungültige Fastmail-Dateikennung.');return bytes(template(context.downloadUrl,'download',{accountId:context.accountId,blobId,name:'message.eml',type:'message/rfc822'}),{accessToken:context.accessToken,signal,max,beforeDispatch:context.assertDispatch})}
 async function upload(context,data,type,{signal,onDispatch}={}){if(!Buffer.isBuffer(data)||data.length>(context.limits?.upload||3_000_000)||typeof type!=='string'||!/^[\w.+-]+\/[\w.+-]+$/.test(type))throw fail('input','Die Anlage ist ungültig oder zu groß.');const result=await json(template(context.uploadUrl,'upload',{accountId:context.accountId}),{accessToken:context.accessToken,signal,method:'POST',headers:{'Content-Type':type},body:data,max:16_000,onDispatch,beforeDispatch:context.assertDispatch});if(result.accountId!==context.accountId||!id(result.blobId)||result.size!==data.length)throw fail('response','Fastmail hat das Hochladen nicht eindeutig bestätigt.');return result}
 async function uploadExactMessage(context,data,{signal,onDispatch}={}){if(!Buffer.isBuffer(data)||!data.length||data.length>(context.limits?.sealedUpload||3_000_000)||data.length>8_000_000)throw fail('input','Das signierte Original überschreitet die von Fastmail bestätigte Uploadgrenze.');const result=await json(template(context.uploadUrl,'upload',{accountId:context.accountId}),{accessToken:context.accessToken,signal,method:'POST',headers:{'Content-Type':'message/rfc822'},body:data,max:16_000,onDispatch,beforeDispatch:context.assertDispatch});if(result.accountId!==context.accountId||!id(result.blobId)||result.size!==data.length)throw fail('response','Fastmail hat das unveränderte Original nicht eindeutig hochgeladen.');return result}
 return Object.freeze({session,call,mailboxes,folder,identities,receive,download,upload,uploadExactMessage});
}
