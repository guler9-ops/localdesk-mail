import {createHash,createPrivateKey,createPublicKey,sign,verify} from 'node:crypto';
import {isIP,BlockList} from 'node:net';

export const limits=Object.freeze({apiBody:2680000,callbackBody:1048576,response:3145728,wire:4400000,queue:16,workers:2});
export const uuid=value=>typeof value==='string'&&/^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/.test(value);
export const publicId=value=>typeof value==='string'&&/^[A-Za-z0-9_-]{24,64}$/.test(value);
export const idem=value=>typeof value==='string'&&/^[A-Za-z0-9_-]{16,128}$/.test(value);
export const plain=value=>!!value&&typeof value==='object'&&!Array.isArray(value)&&Object.getPrototypeOf(value)===Object.prototype;
export const exact=(value,keys)=>plain(value)&&Object.keys(value).length===keys.length&&keys.every(key=>Object.hasOwn(value,key));
export const sha=bytes=>createHash('sha256').update(bytes).digest('hex');
export const failure=(status,message)=>Object.assign(Error(message),{status});
const deny=()=>{throw failure(400,'Diese Route ist für die öffentliche Verbindung nicht zugelassen.');};
const ipv6Global=new BlockList(),ipv6Excluded=new BlockList();
ipv6Global.addSubnet('2000::',3,'ipv6');
for(const [address,prefix] of [['2001::',23],['2001:db8::',32],['2002::',16]])ipv6Excluded.addSubnet(address,prefix,'ipv6');
export function endpoint(value){
 if(typeof value!=='string'||value.length>300||/[\s\\]/.test(value))throw failure(400,'Geben Sie die öffentliche HTTPS-Adresse Ihres eigenen Connectors ein.');
 let url;try{url=new URL(value)}catch{throw failure(400,'Die Connector-Adresse ist ungültig.');}
 if(url.protocol!=='https:'||url.username||url.password||url.hash||url.search||url.pathname!=='/'||url.port||isIP(url.hostname)||
  !/^(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+[a-z]{2,63}$/.test(url.hostname)||/(?:^|\.)(?:localhost|local|internal|test|invalid)$/.test(url.hostname))
  throw failure(400,'Verwenden Sie eine öffentliche HTTPS-Domain ohne Pfad, Zusatzport oder Zugangsdaten.');
 return url.origin;
}
export function publicAddress(address){
 if(isIP(address)===4){
  const parts=address.split('.').map(Number),[a,b,c]=parts;
  return !(a===0||a===10||a===127||a>=224||a===100&&b>=64&&b<=127||a===169&&b===254||a===172&&b>=16&&b<=31||
   a===192&&(b===168||b===0||b===88&&c===99)||a===198&&(b===18||b===19||b===51&&c===100)||a===203&&b===0&&c===113);
 }
 if(isIP(address)===6){
  return ipv6Global.check(address,'ipv6')&&!ipv6Excluded.check(address,'ipv6');
 }
 return false;
}
export function route(id,method,raw){
 if(!publicId(id)||typeof raw!=='string'||raw.length>8192||!raw.startsWith('/')||/[\x00-\x20\x7f\\#]/.test(raw))deny();
 let parsed;try{parsed=new URL(raw,'https://connector.invalid')}catch{deny()}
 if(raw!==parsed.pathname+parsed.search||parsed.pathname.includes('%')||parsed.pathname.includes('//'))deny();
 const prefix='/c/'+id;if(!parsed.pathname.startsWith(prefix+'/'))deny();
 const path=parsed.pathname.slice(prefix.length),query=parsed.searchParams;
 if(['/webhooks/v1/whatsapp','/webhooks/v1/facebook-messenger','/webhooks/v1/instagram-messaging'].includes(path)){
  const kind=path==='/webhooks/v1/whatsapp'?'whatsapp':'metaInbox';
  if(method==='POST'&&!parsed.search)return {kind,path,bodyLimit:limits.callbackBody};
  const keys=['hub.mode','hub.challenge','hub.verify_token'];
  if(method==='GET'&&[...query.keys()].length===3&&keys.every(key=>query.getAll(key).length===1)&&query.get('hub.mode')==='subscribe')
   return {kind,path:path+parsed.search,bodyLimit:0};
  deny();
 }
 if(!parsed.search&&((method==='GET'&&path==='/scheduling/v1/page')||(method==='POST'&&['/scheduling/v1/view','/scheduling/v1/vote'].includes(path))))return {kind:'scheduling',path,bodyLimit:method==='POST'?32768:0,page:method==='GET'};
 if(method==='POST'&&path==='/api/v1/call'&&!parsed.search)return {kind:'api',path,bodyLimit:limits.apiBody};
 if(method==='GET'&&['/api/v1/status','/api/v1/tools','/api/v1/openapi.json'].includes(path)&&!parsed.search)return {kind:'api',path,bodyLimit:0};
 if(method==='GET'&&path==='/api/v1/access'&&[...query.keys()].length===1&&query.getAll('action').length===1&&/^[a-z][a-z0-9_]{0,99}$/.test(query.get('action')))
  return {kind:'api',path:path+parsed.search,bodyLimit:0};
 deny();
}
export function headersFor(kind,method,headers){
 if(!plain(headers)||Object.keys(headers).some(key=>key!==key.toLowerCase()||typeof headers[key]!=='string'||/[\r\n\0]/.test(headers[key])))deny();
 if(headers['content-encoding']&&headers['content-encoding'].toLowerCase()!=='identity')throw failure(415,'Komprimierte Connector-Anfragen werden nicht übernommen.');
 const hop=(headers.connection||'').toLowerCase().split(',').map(value=>value.trim());
 if(['authorization','content-type','idempotency-key','x-hub-signature-256'].some(key=>hop.includes(key)))deny();
 const result={};
 if(kind==='api'){
  if(!/^Bearer [!-~]{1,4096}$/i.test(headers.authorization||''))throw failure(401,'Ein verwalteter lokaler API-Schlüssel ist erforderlich.');
  result.authorization=headers.authorization;
  if(method==='POST'){
   if(!idem(headers['idempotency-key']))throw failure(400,'Für diesen Aufruf ist ein stabiler Idempotency-Key erforderlich.');
   result['idempotency-key']=headers['idempotency-key'];
  }
 }else if(kind!=='scheduling'&&method==='POST'){
  if(!/^sha256=[a-f0-9]{64}$/i.test(headers['x-hub-signature-256']||''))throw failure(403,'Die Meta-Signatur fehlt oder ist ungültig.');
  result['x-hub-signature-256']=headers['x-hub-signature-256'];
 }
 if(method==='POST'){
  if(!/^application\/json(?:;\s*charset=utf-8)?$/i.test(headers['content-type']||''))throw failure(415,'JSON in UTF-8 ist erforderlich.');
  result['content-type']=headers['content-type'];
 }
 return result;
}
export function requestFrame(value,id,now=Date.now()){
 if(!exact(value,['v','id','method','path','headers','body','expiresAt'])||value.v!==1||!uuid(value.id)||!['GET','POST'].includes(value.method)||
  typeof value.body!=='string'||value.body.length>3600000||!Number.isSafeInteger(value.expiresAt)||value.expiresAt<=now||value.expiresAt>now+120000)
  throw failure(400,'Der Connector-Auftrag ist ungültig oder abgelaufen.');
 const allowed=route(id,value.method,'/c/'+id+value.path),headers=headersFor(allowed.kind,value.method,value.headers),bytes=Buffer.from(value.body,'base64');
 if(bytes.toString('base64')!==value.body||bytes.length>allowed.bodyLimit||Object.keys(headers).sort().join(',')!==Object.keys(value.headers).sort().join(','))
  throw failure(400,'Die Connector-Originaldaten oder Header sind ungültig.');
 return {...allowed,id:value.id,method:value.method,headers,bytes,expiresAt:value.expiresAt};
}
export function callDigest(request){return sha(Buffer.concat([Buffer.from(request.method+'\0'+request.path+'\0'+(request.headers['content-type']||'')+'\0'),request.bytes]));}
const controls=new Set(['/connector/v1/pair','/connector/v1/connect','/connector/v1/poll','/connector/v1/result','/connector/v1/disconnect']);
function signingInput({method,path,peer,counter,body}){
 if(method!=='POST'||!controls.has(path)||!uuid(peer)||typeof counter!=='string'||!(/^[1-9]\d{0,15}$/.test(counter))||BigInt(counter)>BigInt(Number.MAX_SAFE_INTEGER)||!Buffer.isBuffer(body)||body.length>limits.wire)
  throw failure(400,'Ungültiger signierter Connector-Aufruf.');
 return Buffer.from('OUTLOOK-CONNECTOR-V1\0'+method+'\0'+path+'\0'+peer+'\0'+counter+'\0'+sha(body));
}
export function publicKey(value){
 if(typeof value!=='string'||value.length>200)throw failure(400,'Der Geräteschlüssel ist ungültig.');
 let key;try{const bytes=Buffer.from(value,'base64');if(bytes.toString('base64')!==value)throw Error();key=createPublicKey({key:bytes,format:'der',type:'spki'});}catch{throw failure(400,'Der Geräteschlüssel ist ungültig.');}
 if(key.asymmetricKeyType!=='ed25519')throw failure(400,'Ein Ed25519-Geräteschlüssel ist erforderlich.');return key;
}
export function signFrame(input,privatePem){
 const key=createPrivateKey(privatePem);if(key.asymmetricKeyType!=='ed25519')throw failure(400,'Der lokale Geräteschlüssel ist ungültig.');
 return sign(null,signingInput(input),key).toString('base64url');
}
export function verifyFrame(input,signature,pub){
 if(typeof signature!=='string'||!(/^[A-Za-z0-9_-]{86}$/.test(signature)))return false;
 const bytes=Buffer.from(signature,'base64url');return bytes.length===64&&bytes.toString('base64url')===signature&&verify(null,signingInput(input),publicKey(pub),bytes);
}
export function remoteOpenApi(document,base,id){
 const origin=endpoint(base);if(!publicId(id)||!plain(document)||!/^3\.1\.\d+$/.test(document.openapi||'')||!plain(document.paths))throw failure(502,'Der lokale OpenAPI-Export ist ungültig.');
 const output=structuredClone(document);output.servers=[{url:origin+'/c/'+id}];
 const call=output.paths['/api/v1/call']?.post;if(!plain(call))throw failure(502,'Der lokale OpenAPI-Aufruf fehlt.');
 call.parameters=[...(call.parameters||[]),{name:'Idempotency-Key',in:'header',required:true,description:'Für diesen einen Aufruf dauerhaft beibehalten. Bei unklarem Ausgang niemals automatisch mit einem neuen Schlüssel wiederholen.',schema:{type:'string',pattern:'^[A-Za-z0-9_-]{16,128}$'}}];
 return output;
}
