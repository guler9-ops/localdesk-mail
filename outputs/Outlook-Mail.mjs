import {canonicalMailAddress,mailAddressRequiresUtf8,mailAddressKey,mailAddressEqual} from './MailMimeEnvelope.mjs';
import {validateInlineMailAssets} from './MailInlineAssets.mjs';
import {consumeEncryptionSendGrant} from './NativeProtectionClient.mjs';
import {createSmimeProtectionMimeTools} from './SmimeProtectedMime.mjs';
import {scanMailMimeEnvelope,classifySmimeEnvelope} from './MailMimeEnvelope.mjs';
const protectionMime=createSmimeProtectionMimeTools({scanMailMimeEnvelope,classifySmimeEnvelope});
import {consumeNativeSendGrant} from './NativeSigningClient.mjs';
import {consumeSignDispatchClaim,signingDigest} from './SignDispatchJournal.mjs';
import {createSmimeMimeSnapshot} from './SmimeMimeSnapshot.mjs';
const privatePreparedSmime=new WeakMap();
import {createNativeAccountState,bindNativeAccountAuthority,assertNativeAccountMetadataBudget} from './NativeIdentityAccountAuthority.mjs';
import {spawn} from 'node:child_process';
import {storeFolderListSnapshot,readFolderListSnapshot} from './FolderListPage.mjs';
import {fastmailFolderName} from './FastmailFolderTree.mjs';
import {domainToASCII,fileURLToPath} from 'node:url';
import {accessSync,constants} from 'node:fs';
import {createHash,randomUUID,randomBytes,X509Certificate} from 'node:crypto';
import {Resolver} from 'node:dns/promises';

const hostPattern=/^(?:[a-z\d](?:[a-z\d-]{0,61}[a-z\d])?\.)+[a-z\d](?:[a-z\d-]{0,61}[a-z\d])?$/i;
const mailTld=/^(?:[a-z]{2,}|xn--[a-z\d-]+)$/i;
function text(value,max){
 if(typeof value!=='string'||value.length>max||/[\x00-\x1f\x7f]/.test(value))throw new Error('Prüfen Sie Ihre Kontodaten.');
 return value.trim();
}
function asciiMailHost(value){
 if(!/^[\p{L}\p{M}\p{N}.\-。．｡]+$/u.test(value))return '';
 const host=domainToASCII(value);
 return host.length<=253&&hostPattern.test(host)?host:'';
}
function address(value){
 const email=text(value,254);
 if(/^\.|\.$|\.\./.test(email.split('@')[0]))throw new Error('Vor dem @ darf kein Punkt am Anfang, am Ende oder doppelt hintereinander stehen. Prüfen Sie die E-Mail-Adresse.');
 const result=canonicalMailAddress(email);
 if(!result)throw new Error('Prüfen Sie die E-Mail-Adresse.');
 return result;
}
function bridgeTrust(input){
 const invalid=()=>{throw Object.assign(new Error('Wählen Sie das öffentliche TLS-Zertifikat aus Proton Mail Bridge aus. Der private Schlüssel wird nicht benötigt.'),{mailCheck:{stage:'imap',kind:'settings',field:'bridgeCertificatePem'}})};
 if(input.transportType===undefined){if(Object.hasOwn(input,'bridgeCertificatePem')||Object.hasOwn(input,'bridgeCertificateSha256'))invalid();return {}}
 if(input.transportType!=='proton-bridge'||input.incomingProtocol&&input.incomingProtocol!=='imap')invalid();
 const pem=input.bridgeCertificatePem;
 if(typeof pem!=='string'||Buffer.byteLength(pem,'utf8')>16384||!/^\s*-----BEGIN CERTIFICATE-----[\r\n]+[A-Za-z0-9+/=\r\n]+-----END CERTIFICATE-----\s*$/.test(pem))invalid();
 try{
  const cert=new X509Certificate(pem),encoded=pem.replace(/-----BEGIN CERTIFICATE-----|-----END CERTIFICATE-----|\s/g,'');
  if(cert.raw.toString('base64')!==encoded||Date.now()<Date.parse(cert.validFrom)||Date.now()>Date.parse(cert.validTo))invalid();
  const digest=createHash('sha256').update(cert.raw).digest('hex');
  if(Object.hasOwn(input,'bridgeCertificateSha256')&&input.bridgeCertificateSha256!==digest)invalid();
  for(const kind of ['imap','smtp'])if(!['127.0.0.1','::1'].includes(input[kind+'Host'])||!cert.checkIP(input[kind+'Host']))throw Object.assign(new Error('Das gewählte Bridge-Zertifikat passt nicht zur lokalen Adresse. Verwenden Sie die Adresse aus Bridge, normalerweise 127.0.0.1.'),{mailCheck:{stage:kind,kind:'certificate',field:kind+'Host'}});
  return {transportType:'proton-bridge',bridgeCertificatePem:cert.toString(),bridgeCertificateSha256:digest};
 }catch(error){if(error.mailCheck)throw error;invalid()}
}
function side(input,kind){
 const invalid=(field,label)=>{
  const sideLabel=kind==='smtp'?'Postausgang':'Posteingang';
  throw Object.assign(new Error(sideLabel+': '+label),{mailCheck:{stage:kind,kind:'settings',field:kind+field}});
 };
 let host;
 try{host=input.transportType==='proton-bridge'&&['imap','smtp'].includes(kind)&&['127.0.0.1','::1'].includes(input[kind+'Host'])?input[kind+'Host']:asciiMailHost(text(input[kind+'Host'],254).replace(/[.。．｡]$/,''))}catch{}
 if(!host)invalid('Host','Geben Sie einen gültigen Servernamen ein.');
 const port=Number(input[kind+'Port']);
 if(!Number.isInteger(port)||port<1||port>65535)invalid('Port','Geben Sie einen Port zwischen 1 und 65535 ein.');
 const security=input[kind+'Security'];
 if(!['tls','starttls'].includes(security))invalid('Security','Wählen Sie SSL/TLS oder STARTTLS.');
 const rawUsername=input[kind+'User'];
 let username;
 try{username=rawUsername===undefined?'':text(rawUsername,254)}catch{invalid('User','Prüfen Sie den Benutzernamen.')}
 return {[kind+'Host']:host,[kind+'Port']:port,[kind+'Security']:security,
  [kind+'User']:!username?input.email:username===input.originalEmail&&/[^\x00-\x7f]/.test(username)?input.email:username};
}
function smtpSide(input){
 const fields=['smtpHost','smtpPort','smtpSecurity','smtpUser'];
 if(input.receiveOnly===true&&input.transportType===undefined&&!fields.some(key=>Object.hasOwn(input,key))){
  if(Object.hasOwn(input,'smtpPassword')||input.separateSmtpPassword===true)throw new Error('Ohne Postausgang dürfen keine Versandzugangsdaten übernommen werden.');
  return {};
 }
 return side(input,'smtp');
}
const representationModes=['legacy-v1','utf8-v1'];
const representationUuid=/^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/;
const exactKeys=(value,keys)=>value&&typeof value==='object'&&!Array.isArray(value)&&Object.keys(value).length===keys.length&&keys.every(key=>Object.hasOwn(value,key));
function passwordRepresentation(input){
 const fail=()=>{throw new Error('Die gespeicherte Nachrichtenfassung ist ungültig. Es wurde nichts geändert.');};
 if(!exactKeys(input,['auth','profile','receiveRepresentation'])||input.auth!=='password-representation-v1')fail();
 const marker=input.receiveRepresentation;
 if(!exactKeys(marker,['version','mode','generation'])||marker.version!==1||!representationModes.includes(marker.mode)||!representationUuid.test(marker.generation))fail();
 const profile=input.profile;
 if(!profile||typeof profile!=='object'||Array.isArray(profile)||Object.keys(profile).some(key=>!['email','password','smtpPassword','incomingProtocol','providerDomain','receiveOnly','sendCapabilityGeneration','transportType','bridgeCertificatePem','bridgeCertificateSha256',...['imap','pop3','smtp'].flatMap(kind=>['Host','Port','Security','User'].map(suffix=>kind+suffix))].includes(key)))fail();
 const config=mailConfig(profile,{stored:true});
 if(mailAddressRequiresUtf8(config.email)&&marker.mode!=='utf8-v1')fail();
 return {...config,receiveRepresentationMode:marker.mode,receiveRepresentation:{...marker}};
}
function representationBinding(config){
 const protocol=config.incomingProtocol||'imap';
 return JSON.stringify([config.email,protocol,...[protocol,'smtp'].flatMap(kind=>['Host','Port','Security','User'].map(suffix=>config[kind+suffix]??null)),config.transportType||'',config.bridgeCertificateSha256||'']);
}
export function mailConfig(input,{stored=false}={}){
 if(!input||typeof input!=='object'||Array.isArray(input))throw new Error('Prüfen Sie Ihre Kontodaten.');
 if(stored&&input.auth==='password-representation-v1')return passwordRepresentation(input);
 if(Object.hasOwn(input,'receiveRepresentation')||Object.hasOwn(input,'receiveRepresentationGeneration')||input.receiveRepresentationMode!==undefined&&!representationModes.includes(input.receiveRepresentationMode)||stored&&input.receiveRepresentationMode!==undefined)throw new Error('Die Nachrichtenfassung muss über die aktuelle Kontoeinrichtung gewählt werden.');
 if(input.receiveOnly!==undefined&&typeof input.receiveOnly!=='boolean'||input.sendCapabilityGeneration!==undefined&&(typeof input.sendCapabilityGeneration!=='string'||!/^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/.test(input.sendCapabilityGeneration))||stored&&input.receiveOnly===true&&!input.sendCapabilityGeneration)throw new Error('Die gespeicherte Empfangs-/Versandfreigabe ist ungültig.');
 const email=address(input?.email);
 if(mailAddressRequiresUtf8(email)&&input.transportType==='proton-bridge'&&input.imapHost==='::1')throw new Error('Für internationale Postfachnamen ist diese Bridge-Serverkombination noch nicht eingerichtet. Verwenden Sie eine unterstützte Verbindung; es wurde nichts gespeichert.');
 if(mailAddressRequiresUtf8(email)&&!stored&&input.receiveRepresentationMode!=='utf8-v1')throw new Error('Wählen Sie für dieses Postfach ausdrücklich „Internationale Nachrichten vollständig laden“.');
 const bridge=bridgeTrust(input);
 const password=input.password;
 if(typeof password!=='string'||!password||password.length>2048||/[\x00\r\n]/.test(password))
  throw Object.assign(new Error('Geben Sie ein gültiges Passwort oder App-Passwort ein.'),
   {mailCheck:{stage:input.incomingProtocol==='pop3'?'pop3':'imap',kind:'settings',field:'password'}});
 const smtpPassword=input.smtpPassword??'';
 if(typeof smtpPassword!=='string'||smtpPassword.length>2048||/[\x00\r\n]/.test(smtpPassword))
  throw Object.assign(new Error('Geben Sie ein gültiges Passwort für den Postausgang ein.'),
   {mailCheck:{stage:'smtp',kind:'settings',field:'smtpPassword'}});
 const settings={...input,originalEmail:input.email.trim(),email};
 const providerDomain=typeof input.providerDomain==='string'&&/^[a-z0-9][a-z0-9.-]{0,252}$/.test(input.providerDomain)
  ?input.providerDomain:'';
 const protocol=input.incomingProtocol??'imap';
 if(!['imap','pop3'].includes(protocol))throw new Error('Wählen Sie IMAP oder POP3 für den Posteingang.');
 return {email,password,...(input.receiveRepresentationMode?{receiveRepresentationMode:input.receiveRepresentationMode}:{}),...(smtpPassword?{smtpPassword}:{}),...side(settings,protocol),...smtpSide(settings),
  ...(protocol==='pop3'?{incomingProtocol:protocol}:{}),
  ...(providerDomain?{providerDomain}:{}),...(input.receiveOnly===true?{receiveOnly:true}:{}),...(input.sendCapabilityGeneration?{sendCapabilityGeneration:input.sendCapabilityGeneration}:{}),...bridge};
}
export async function discoverMail(domain,http=fetch,{signal}={}){
 if(typeof domain!=='string'||domain.length>253||!hostPattern.test(domain))throw new Error('Ungültige E-Mail-Domain.');
 if(signal?.aborted)return null;
 try{
  const response=await http('https://autoconfig.thunderbird.net/v1.1/'+domain.toLowerCase(),{redirect:'error',signal:signal||AbortSignal.timeout(6000)});
  if(!response.ok)return null;
  const reader=response.body.getReader(),chunks=[];
  let size=0;
  while(true){
   if(signal?.aborted){await reader.cancel();return null}
   const {done,value}=await reader.read();
   if(signal?.aborted){await reader.cancel();return null}
   if(done)break;
   size+=value.length;
   if(size>120000){await reader.cancel();return null}
   chunks.push(value);
  }
  return signal?.aborted?null:Buffer.concat(chunks).toString('utf8');
 }catch{return null}
}
export async function discoverMailSrv(domain,resolver=new Resolver({timeout:1800,tries:1}),{signal}={}){
 if(typeof domain!=='string'||domain.length>253||!hostPattern.test(domain))throw new Error('Ungültige E-Mail-Domain.');
 if(signal?.aborted)return null;
 const cancel=()=>{try{resolver.cancel?.()}catch{}};
 signal?.addEventListener('abort',cancel,{once:true});
 try{
 const lookup=async service=>{
  try{
   const records=await resolver.resolveSrv(service+'.'+domain.toLowerCase());
   return records.map(record=>({...record,name:record.name.toLowerCase().replace(/\.$/,'')}))
    .filter(record=>record.name.length<=253&&hostPattern.test(record.name)&&
     Number.isInteger(record.port)&&record.port>0&&record.port<=65535)
    .sort((a,b)=>a.priority-b.priority||b.weight-a.weight)[0]||null;
  }catch{return null}
 };
 const [secureImap,starttlsImap,secureSmtp,starttlsSmtp,securePop,starttlsPop]=await Promise.all([
  lookup('_imaps._tcp'),lookup('_imap._tcp'),lookup('_submissions._tcp'),lookup('_submission._tcp'),
  lookup('_pop3s._tcp'),lookup('_pop3._tcp')
 ]);
 if(signal?.aborted)return null;
 const imap=secureImap||starttlsImap;
 const smtp=secureSmtp||starttlsSmtp;
 const pop=securePop||starttlsPop;
 if(!imap&&!smtp&&!pop)return null;
 return {name:domain.toLowerCase(),source:'dns',
  ...(imap?{imapHost:imap.name,imapPort:imap.port,imapSecurity:secureImap?'tls':'starttls'}:{}),
  ...(pop?{pop3Host:pop.name,pop3Port:pop.port,pop3Security:securePop?'tls':'starttls'}:{}),
  ...(smtp?{smtpHost:smtp.name,smtpPort:smtp.port,smtpSecurity:secureSmtp||smtp.port===465?'tls':'starttls'}:{})};
 }finally{signal?.removeEventListener('abort',cancel)}
}
const hostedMailMx={
 'plsmtp1.hushmail.com':'hushmail.com','plsmtp2.hushmail.com':'hushmail.com',
 'mx01.kolabnow.com':'kolabnow.com','mx02.kolabnow.com':'kolabnow.com',
 'smtp1.mailfence.com':'mailfence.com','smtp2.mailfence.com':'mailfence.com',
 'mx1.forwardemail.net':'forwardemail','mx2.forwardemail.net':'forwardemail',
 'mx1.mail.hostpoint.ch':'hostpoint',
 'mx364.umbler.com':'umbler','mx128.umbler.in':'umbler',
 'mx783.umbler.com.br':'umbler','mx240.umbler.co.uk':'umbler',
 'smtp.google.com':'gmail.com','aspmx.l.google.com':'gmail.com',
 'alt1.aspmx.l.google.com':'gmail.com','alt2.aspmx.l.google.com':'gmail.com',
 'alt3.aspmx.l.google.com':'gmail.com','alt4.aspmx.l.google.com':'gmail.com',
 'in1-smtp.messagingengine.com':'fastmail.com','in2-smtp.messagingengine.com':'fastmail.com',
 'mx.zoho.com':'zoho-organization','mx2.zoho.com':'zoho-organization','mx3.zoho.com':'zoho-organization',
 'mx.zoho.in':'zoho-organization-in','mx2.zoho.in':'zoho-organization-in','mx3.zoho.in':'zoho-organization-in',
 'mx.zoho.eu':'zoho-organization-eu','mx2.zoho.eu':'zoho-organization-eu','mx3.zoho.eu':'zoho-organization-eu',
 'mx.zoho.com.au':'zohomail.com.au','mx2.zoho.com.au':'zohomail.com.au','mx3.zoho.com.au':'zohomail.com.au',
 'mx.zoho.jp':'zoho.jp','mx2.zoho.jp':'zoho.jp','mx3.zoho.jp':'zoho.jp',
 'mx.runbox.com':'runbox.com',
 'mx1.startmail.com':'startmail.com','mx2.startmail.com':'startmail.com',
 'mx.hover.com.cust.hostedemail.com':'hover',
 'aspmx1.migadu.com':'migadu','aspmx2.migadu.com':'migadu',
 'mailserver.purelymail.com':'purelymail.com',
 'mx1.privateemail.com':'namecheap','mx2.privateemail.com':'namecheap',

 'mx00.ionos.de':'ionos.de','mx01.ionos.de':'ionos.de',
 'mx00.kundenserver.de':'ionos.de','mx01.kundenserver.de':'ionos.de',
 'smtpin.rzone.de':'strato','mta-gw.infomaniak.ch':'infomaniak',
 'mx1.hostinger.com':'hostinger','mx2.hostinger.com':'hostinger',
 'mx1.titan.email':'titan','mx2.titan.email':'titan',
 'mx0101.titan.email':'titan-eu','mx0102.titan.email':'titan-eu',
 'spool.mail.gandi.net':'gandi','fb.mail.gandi.net':'gandi',
 'mx1.dreamhost.com':'dreamhost','mx2.dreamhost.com':'dreamhost',
 'mx.poczta.onet.pl':'onet.pl',
 'mx01.servicehoster.ch':'green','mx02.servicehoster.ch':'green',
 'mxext1.mailbox.org':'mailbox.org','mxext2.mailbox.org':'mailbox.org',
 'mxext3.mailbox.org':'mailbox.org','mxext4.mailbox.org':'mailbox.org'
};
const hostedMailSuggestions={
 'mx1.agenturserver.de':'mittwald','mx2.agenturserver.de':'mittwald',
 'mx3.agenturserver.de':'mittwald','mx4.agenturserver.de':'mittwald',
 'mx10.websupport.sk':'websupport','mx20.websupport.sk':'websupport',
 'mailin.mx-hub.net':'webglobe-sk','mailin.mx-hub.eu':'webglobe-sk',
 'mailin.mx-hub.cz':'webglobe-sk','mailin.mx-hub.sk':'webglobe-sk',
 'mx.uhserver.com':'uolhost',
 'mx001.suite.uol':'uolhost-premium','mx002.suite.uol':'uolhost-premium',
 'mx003.suite.uol':'uolhost-premium','mx004.suite.uol':'uolhost-premium',
 'mx1.spacemail.com':'spacemail','mx2.spacemail.com':'spacemail',
 'mx0001.neo.space':'neo','mx0002.neo.space':'neo',
 'mx.domeneshop.no':'domeneshop',
 'mx.simply.com':'simplycom',
 'mailcluster.loopia.se':'loopia','mail2.loopia.se':'loopia',
 'mx01.easyname.eu':'easyname','mx02.easyname.eu':'easyname',
 'mx00.udag.de':'udag','mx01.udag.de':'udag',
 'mx0.mail.ovh.net':'ovhcloud','mx1.mail.ovh.net':'ovhcloud','mx2.mail.ovh.net':'ovhcloud',
 'mx3.mail.ovh.net':'ovhcloud','mx4.mail.ovh.net':'ovhcloud',
 'mx0.mail.ovh.ca':'ovhcloud-ca','mx1.mail.ovh.ca':'ovhcloud-ca','mx2.mail.ovh.ca':'ovhcloud-ca',
 'mx3.mail.ovh.ca':'ovhcloud-ca','mx4.mail.ovh.ca':'ovhcloud-ca',
 'mx1.emailsrvr.com':'rackspace','mx2.emailsrvr.com':'rackspace'
};
export async function discoverMailMx(domain,resolver=new Resolver({timeout:1800,tries:1}),{signal}={}){
 if(typeof domain!=='string'||domain.length>253||!hostPattern.test(domain))throw new Error('Ungültige E-Mail-Domain.');
 if(signal?.aborted)return {hostedProvider:null};
 const cancel=()=>{try{resolver.cancel?.()}catch{}};
 signal?.addEventListener('abort',cancel,{once:true});
 try{
  const normalizedDomain=domain.toLowerCase();
  const records=await resolver.resolveMx(normalizedDomain);
  if(signal?.aborted)return {hostedProvider:null};
  if(records.length===1&&records[0].priority===0&&['','.'].includes(records[0].exchange))
   return {acceptsMail:false,hostedProvider:null};
  const exchanges=records.map(({exchange,priority})=>({host:exchange.toLowerCase().replace(/\.$/,''),priority}));
  const bestPriority=Math.min(...exchanges.map(record=>record.priority));
  const primary=exchanges.filter(record=>record.priority===bestPriority).map(record=>record.host);
  const uolProfiles=new Set(exchanges.map(({host})=>hostedMailSuggestions[host])
   .filter(profile=>profile==='uolhost'||profile==='uolhost-premium'));
  const providers=new Set(primary.map(host=>{
   if(Object.hasOwn(hostedMailMx,host))return hostedMailMx[host];
   const ionosRegion=host.match(/^mx(?:00|01)\.(?:ionos|1and1)\.(com|co\.uk|fr|es)$/)?.[1];
   if(ionosRegion)return 'ionos.'+ionosRegion;
   if(host===normalizedDomain+'.mx.one.com'||/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.mx\.service\.one$/.test(host))return 'one';
   return null;
  }));
  const hostedProvider=providers.size===1?[...providers][0]:null;
  const suggestions=new Set(primary.map(host=>{
   if(uolProfiles.size>1&&uolProfiles.has(hostedMailSuggestions[host]))return null;
   if(Object.hasOwn(hostedMailSuggestions,host))return hostedMailSuggestions[host];
   if(/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.kasserver\.com$/.test(host))return 'allinkl';
   if(/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.mxrouting\.net$/.test(host))return 'mxroute';
   if(/^(?:lx\d{1,12}\.hoststar\.hosting|login-\d{1,12}\.hoststar\.ch)$/.test(host))return 'hoststar';
   if(/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.your-server\.de$/.test(host))return 'hetzner';
   return null;
  }));
  const hostedSuggestion=suggestions.size===1?[...suggestions][0]:null;
  const suggestedServer=['allinkl','hoststar'].includes(hostedSuggestion)&&new Set(primary).size===1?primary[0]:null;
  return {hostedProvider,...(!hostedProvider&&hostedSuggestion?{hostedSuggestion}:{}),
   ...(suggestedServer?{suggestedServer}:{})};
 }catch{return {hostedProvider:null}}finally{signal?.removeEventListener('abort',cancel)}
}
function runMail(request,signal){
 return new Promise(resolve=>{
  const child=spawn(process.env.OUTLOOK_PYTHON||'python3',['-B',fileURLToPath(new URL('./Outlook-Mail.py',import.meta.url))],{stdio:['pipe','pipe','ignore'],signal});
  let output='';
  const finish=value=>{clearTimeout(timeout);resolve(value)};
  const downloading=request.action==='download';
  const maxOutput=downloading?26700000:(request.action==='prepare-smime'||request.action==='send'&&request.captureSentWire===true)?11000000:2900000;
  const timeout=setTimeout(()=>{child.kill();finish({ok:false,kind:'connection'})},downloading?90000:24000);
  child.on('error',()=>finish({ok:false,kind:'runtime'}));
  child.stdout.setEncoding('utf8');
  child.stdout.on('data',chunk=>{output+=chunk;if(output.length>maxOutput)child.kill()});
  child.on('close',()=>{try{finish(JSON.parse(output))}catch{finish({ok:false,kind:'connection'})}});
  child.stdin.on('error',()=>{});
  child.stdin.end(JSON.stringify(request));
 });
}
function readableError(result,setup=false){
 const stage=['imap','pop3'].includes(result.stage)?'Posteingang':result.stage==='smtp'?'Postausgang':'';
 if(result.kind==='folder_list_limit')return 'Die vollständige Ordnerliste überschreitet 10000 Ordner oder 2 MiB. Es wurde keine Teilliste übernommen.';
 if(result.kind==='move_unsupported')return 'Dieser Mailanbieter unterstützt weder IMAP MOVE noch das gezielte Entfernen über UIDPLUS.';
 if(result.kind==='copy_unknown')return 'Der Anbieter hat das Kopieren nicht bestätigt. Prüfen Sie den Zielordner vor einem erneuten Versuch.';
 if(result.kind==='move_unknown')return 'Der Anbieter hat das Verschieben nicht bestätigt. Prüfen Sie beide Ordner, bevor Sie es erneut versuchen.';
 if(result.kind==='stale')return 'Der Serverordner hat sich geändert. Rufen Sie die Nachrichten erneut ab.';
 if(result.kind==='search_unsupported')return 'Der Anbieter hat die Suche mit diesem Begriff nicht unterstützt.';
 if(result.kind==='download_size')return 'Diese E-Mail ist größer als 20 MB. Laden Sie sie direkt beim Anbieter herunter.';
 if(result.kind==='download_missing')return 'Diese Nachricht ist auf dem Mailserver nicht mehr verfügbar.';
 if(result.kind==='download_failed')return 'Die Originaldatei konnte nicht vollständig geladen werden.';
 if(result.kind==='folder_name')return 'Der Serverordnername ist zu lang.';
 if(result.kind==='folder_create')return 'Der Anbieter hat den Ordnernamen abgelehnt. Prüfen Sie, ob der Ordner bereits existiert oder der Name Sonderregeln unterliegt.';
 if(result.kind==='folder_rename')return 'Der Anbieter hat das Umbenennen abgelehnt. Prüfen Sie, ob der Zielname bereits verwendet wird.';
 if(result.kind==='folder_separator')return 'Der Name enthält das Ordnertrennzeichen des Anbieters.';
 if(result.kind==='folder_protected')return 'Dieser Serverordner ist geschützt oder nicht mehr verfügbar.';
 if(result.kind==='folder_children')return 'Der Serverordner enthält Unterordner.';
 if(result.kind==='folder_not_empty')return 'Der Serverordner enthält Nachrichten. Verschieben Sie sie zuerst in einen anderen Ordner.';
 if(result.kind==='folder_delete')return 'Der Anbieter hat das Löschen des Ordners nicht bestätigt.';
 if(result.kind==='scope')return 'Dieses Konto ist nur zum Empfangen eingerichtet. Aktivieren Sie den Versand ausdrücklich in Verbindung bearbeiten.';
 if(result.kind==='runtime')return 'Python 3 ist auf diesem Rechner nicht verfügbar.';
 if(result.kind==='recipient')return 'Der Mailserver hat die Empfänger abgelehnt.';
 if(result.kind==='auth')return stage+': Die Anmeldung wurde abgelehnt. Prüfen Sie Benutzername, Passwort oder App-Passwort.';
 if(result.kind==='certificate')return stage+': Das Zertifikat des Mailservers konnte nicht bestätigt werden. Prüfen Sie den Servernamen.';
 if(result.kind==='tls')return stage+': Die sichere TLS-Verbindung konnte nicht bestätigt werden. Vergleichen Sie Servername, Port und Verschlüsselung mit der Anbieteranleitung.';
 if(result.kind==='starttls')return stage+': Der Mailserver hat STARTTLS abgelehnt. Prüfen Sie den Port und die Verschlüsselung in der Anbieteranleitung.';
 if(result.kind==='mailbox')return stage+': Die Anmeldung war erfolgreich, der Server hat den Posteingang aber nicht geöffnet. Prüfen Sie, ob der Posteingang im Webmail verfügbar und für E-Mail-Programme freigegeben ist.';
 if(['imap_utf8','pop_utf8'].includes(result.kind))return 'Die gewählte Nachrichtenfassung konnte nicht geöffnet werden. Wählen Sie unter „Verbindung bearbeiten“ bewusst „Internationale Nachrichten vollständig laden“ und prüfen Sie den Posteingang erneut. Falls dies bereits gewählt ist, unterstützt der Anbieter diese Fassung noch nicht. Es wurde nichts verändert.';
 if(result.kind==='smtputf8')return 'Der Postausgang unterstützt internationale E-Mail-Adressen nicht (SMTPUTF8 und 8BITMIME erforderlich). Es wurde keine Nachricht gesendet. Wählen Sie einen anderen sicheren Postausgang oder richten Sie nur den Empfang ein.';
 if(result.kind==='eai_protected_unsupported')return 'Geschützter Versand mit internationalen Adressen ist noch nicht freigegeben. Es wird nicht ungeschützt gesendet.';
 if(result.kind==='pop3_uidl')return stage+': Die POP3-Anmeldung war erfolgreich, aber der Server hat keine gültigen Nachrichtenkennungen (UIDL) geliefert. Wählen Sie IMAP, falls Ihr Anbieter es unterstützt.';
 if(setup&&stage&&result.kind==='connection')return stage+': Verbindung fehlgeschlagen. Prüfen Sie Servername, Port und Verschlüsselung.';
 return 'Der Mailserver hat den Vorgang nicht bestätigt. Prüfen Sie Ihre Verbindung bzw. den Versandstatus.';
}
function eaiMessage(config,message){return [config.email,message.replyTo||'',...message.to,...message.cc,...message.bcc].some(mailAddressRequiresUtf8)}
function sameYahooMailbox(a,b){return a.email.toLowerCase()===b.email.toLowerCase()&&a.imapHost==='imap.mail.yahoo.com'&&b.imapHost==='imap.mail.yahoo.com'&&a.imapUser===b.imapUser}
function accountIdentity(config){
 const legacy=baseAccountIdentity(config);
 const base=config.receiveRepresentation?createHash('sha256').update(JSON.stringify(['mail-representation-source-v1',legacy,config.receiveRepresentation.mode,config.receiveRepresentation.generation])).digest('hex').slice(0,32):legacy;
 return config.sendCapabilityGeneration?createHash('sha256').update(JSON.stringify(['mail-send-capability-v1',base,config.sendCapabilityGeneration,config.receiveOnly===true])).digest('hex').slice(0,32):base;
}
function baseAccountIdentity(config){
 if(mailAddressRequiresUtf8(config.email))return createHash('sha256').update(JSON.stringify(['mail-eai-source-v1',config.email,config.incomingProtocol||'imap',...((config.incomingProtocol==='pop3')?[config.pop3Host,config.pop3Port,config.pop3Security,config.pop3User]:[config.imapHost,config.imapPort,config.imapSecurity,config.imapUser]),config.smtpHost||'',config.smtpPort??null,config.smtpSecurity||'',config.smtpUser||'',config.transportType||'',config.bridgeCertificateSha256||''])).digest('hex').slice(0,32);
 if(config.transportType==='proton-bridge')return createHash('sha256').update(JSON.stringify(['proton-bridge-mail-v1',config.email.toLowerCase(),config.imapHost,config.imapPort,config.imapSecurity,config.imapUser,config.smtpHost,config.smtpPort,config.smtpSecurity,config.smtpUser,config.bridgeCertificateSha256])).digest('hex').slice(0,32);
 if(config.fastmailSource)return createHash('sha256').update(JSON.stringify(['fastmail-jmap-mail-v1',config.email.toLowerCase(),config.fastmailSource.identity,config.fastmailSessionBinding||'persistent'])).digest('hex').slice(0,32);
 if(config.yahooSource?.storage==='session')return createHash('sha256').update(JSON.stringify(['yahoo-session-mail-v1',config.email.toLowerCase(),config.yahooSessionBinding])).digest('hex').slice(0,32);
 const identity=config.incomingProtocol==='pop3'
  ?[config.email.toLowerCase(),'pop3',config.pop3Host.toLowerCase(),config.pop3User]
  :[config.email.toLowerCase(),config.imapHost.toLowerCase(),config.imapUser];
 return createHash('sha256').update(JSON.stringify(identity)).digest('hex').slice(0,32);
}
function folderValue(key,maximum=250){
 if(key==null||key==='')return 'INBOX';
 if(typeof key!=='string'||!/^[A-Za-z0-9_-]{1,340}$/.test(key))throw new Error('Ungültiger Serverordner.');
 const buffer=Buffer.from(key,'base64url');
 const value=buffer.toString('latin1');
 if(buffer.toString('base64url')!==key||(!/^[ -~]+$/.test(value)||value.length>maximum))throw new Error('Ungültiger Serverordner.');
 return value;
}
function folderSource(config,mailbox){
 const account=accountIdentity(config);
 return mailbox.toUpperCase()==='INBOX'?account:createHash('sha256').update(account+'|'+mailbox).digest('hex').slice(0,32);
}
function folderName(value){
 const name=typeof value==='string'?value.trim():'';
 if(!name||[...name].length>45||/[\p{Cc}\p{Cs}]/u.test(name)||name.toUpperCase()==='INBOX')
  throw new Error('Geben Sie einen Ordnernamen mit bis zu 45 Zeichen ein. INBOX ist reserviert.');
 return name;
}
export function macMailVault(port,scope){
 if(process.platform!=='darwin')return null;
 const path=fileURLToPath(new URL('./Outlook-Schluesselbund',import.meta.url));
 try{accessSync(path,constants.X_OK)}catch{return null}
 function invoke(action,payload){
  return new Promise((resolve,reject)=>{
   const child=spawn(path,[action,String(port),...(scope?[scope]:[])],{stdio:['pipe','pipe','ignore']});
   let output='';
   const fail=()=>reject(new Error('Der macOS-Schlüsselbund ist gerade nicht verfügbar.'));
   const timeout=setTimeout(()=>{child.kill();fail()},60000);
   child.stdout.setEncoding('utf8');
   child.stdout.on('data',chunk=>{output+=chunk;if(output.length>250000)child.kill()});
   child.on('error',()=>{clearTimeout(timeout);fail()});
   child.on('close',code=>{
    clearTimeout(timeout);
    if(action==='compare-and-swap'&&code===4){reject(new Error('Die gespeicherten Konten wurden inzwischen geändert. Laden Sie die gespeicherten Konten in der Kontenübersicht neu, bevor Sie Änderungen erneut speichern.'));return}
    if(code!==0){fail();return}
    if(action!=='read'){resolve();return}
    try{resolve(JSON.parse(output))}catch{fail()}
   });
   child.stdin.on('error',()=>{});
   child.stdin.end(payload===undefined?undefined:JSON.stringify(payload));
  });
 }
 return {read:()=>invoke('read'),write:accounts=>invoke(accounts.length?'write':'clear',accounts.length?accounts:undefined),
  compareAndSwap:(expected,replacement)=>invoke('compare-and-swap',{expected,replacement})};
}
function googleMailConfig(email,googleKey,googleGrant){
 if(mailAddressRequiresUtf8(email))throw new Error('Diese Anbieteranmeldung unterstützt internationale Postfachnamen in diesem Profil noch nicht.');
 return {email:address(email),googleKey,googleGrant,imapHost:'imap.gmail.com',imapPort:993,imapSecurity:'tls',imapUser:email,
  smtpHost:'smtp.gmail.com',smtpPort:465,smtpSecurity:'tls',smtpUser:email};
}
function yahooMailConfig(email,source,owner,scopes){
 if(mailAddressRequiresUtf8(email))throw new Error('Diese Anbieteranmeldung unterstützt internationale Postfachnamen in diesem Profil noch nicht.');
 const session=source?.storage==='session',allowed=['id','provider','generation','identity',...(session?['storage','instance']:[])];
 const validSource=source&&typeof source==='object'&&!Array.isArray(source)&&Object.keys(source).every(key=>allowed.includes(key))&&source.provider==='yahoo'&&(!session||/^[a-f0-9]{64}$/.test(source.instance))&&
  /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/i.test(source.id)&&['generation','identity'].every(key=>/^[a-f0-9]{64}$/.test(source[key]));
 if(!validSource||!/^[a-f0-9]{64}$/.test(owner)||!Array.isArray(scopes)||!scopes.includes('mail-r')||scopes.some(scope=>!['mail-r','mail-w'].includes(scope))||new Set(scopes).size!==scopes.length)throw new Error('Die Yahoo-Kontoverknüpfung ist ungültig. Melden Sie sich erneut an.');
 return {email:address(email),yahooSource:Object.freeze({...source}),yahooOwner:owner,yahooScopes:[...scopes],...(session?{yahooSessionBinding:randomBytes(32).toString('hex')}:{}) ,
  imapHost:'imap.mail.yahoo.com',imapPort:993,imapSecurity:'tls',imapUser:address(email),
  smtpHost:'smtp.mail.yahoo.com',smtpPort:465,smtpSecurity:'tls',smtpUser:address(email)};
}
function fastmailMailConfig(email,source,owner,sendAuthorized){
 if(mailAddressRequiresUtf8(email))throw new Error('Diese Anbieteranmeldung unterstützt internationale Postfachnamen in diesem Profil noch nicht.');
 const session=source?.storage==='session',allowed=['id','provider','generation','identity',...(session?['storage','instance']:[])];
 if(!source||typeof source!=='object'||Array.isArray(source)||Object.keys(source).some(key=>!allowed.includes(key))||source.provider!=='fastmail'||!/^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/i.test(source.id)||!['generation','identity'].every(key=>/^[a-f0-9]{64}$/.test(source[key]))||session&&!/^[a-f0-9]{64}$/.test(source.instance)||!/^[a-f0-9]{64}$/.test(owner)||typeof sendAuthorized!=='boolean')throw new Error('Die Fastmail-Kontoverknüpfung ist ungültig.');
 return {email:address(email),mailTransport:'jmap',incomingProtocol:'jmap',fastmailSource:Object.freeze({...source}),fastmailOwner:owner,fastmailSendAuthorized:sendAuthorized,...(session?{fastmailSessionBinding:randomBytes(32).toString('hex')}:{})};
}
function validatedOutgoingMessage(input){
   const recipients=key=>{
    if(!Array.isArray(input[key])||input[key].length>50)throw new Error('Prüfen Sie die Empfänger.');
    return input[key].map(address);
   };
   const to=recipients('to'),cc=recipients('cc'),bcc=recipients('bcc');
   if(!to.length&&!cc.length&&!bcc.length)throw new Error('Geben Sie einen Empfänger ein.');
   const subject=text(input.subject,998);
   const senderName=input.senderName===undefined?'':text(input.senderName,120);
   const {importance='normal',sensitivity='normal',requestReadReceipt=false,requestDeliveryReceipt=false}=input;
   if(typeof requestReadReceipt!=='boolean'||typeof requestDeliveryReceipt!=='boolean')throw new Error('Ungültige Einstellung für die Versandbestätigung.');
   if(!['normal','high','low'].includes(importance)||!['normal','personal','private','confidential'].includes(sensitivity))
    throw new Error('Prüfen Sie Wichtigkeit und Vertraulichkeit der Nachricht.');
   const replyTo=input.replyTo?address(input.replyTo):'';
   const reply={};
   if(input.inReplyTo!==undefined||input.references!==undefined){
    const validId=value=>typeof value==='string'&&/^<[\x21-\x3B\x3D\x3F-\x7E]{1,500}>$/.test(value);
    if(!validId(input.inReplyTo)||!Array.isArray(input.references)||input.references.length>20||!input.references.every(validId)){
     throw new Error('Die Nachrichtenreferenzen sind ungültig.');
    }
    Object.assign(reply,{inReplyTo:input.inReplyTo,references:input.references});
   }
   if(typeof input.body!=='string'||input.body.length>50000||typeof input.html!=='string'||input.html.length>100000)throw new Error('Die Nachricht ist zu lang.');
   if(!Array.isArray(input.files)||input.files.length>30)throw new Error('Zu viele Anlagen.');
   let bytes=0;
   const files=input.files.map(file=>{
    const name=text(file.name,240);
    const match=String(file.data||'').match(/^data:([\w.+-]+\/[\w.+-]+)?;base64,([\w+/]*={0,2})$/);
    if(!match||!name||(bytes+=match[2].length)>2800000)throw new Error('Die Anlagen sind ungültig oder zu groß.');
    return {name,type:match[1]||'application/octet-stream',content:match[2],...(Object.hasOwn(file,'cid')?{cid:file.cid}:{}),...(Object.hasOwn(file,'disposition')?{disposition:file.disposition}:{})};
   });
   validateInlineMailAssets(input.html,files);
   const message={to,cc,bcc,subject,body:input.body,html:input.html,files,...(senderName?{senderName}:{}),
    ...(importance!=='normal'?{importance}:{}),...(sensitivity!=='normal'?{sensitivity}:{}),
    ...(replyTo?{replyTo}:{}),...(requestReadReceipt?{requestReadReceipt}:{}),...(requestDeliveryReceipt?{requestDeliveryReceipt}:{}),...reply};
   return {message,senderName,replyTo};
}
export function mailManager(run=runMail,vault=null,google=null,yahoo=null,fastmail=null,{nativeIdentityContextSink}={}){
 const ordinaryRun=run;run=(request,signal)=>{if(!request.config?.fastmailSource)return ordinaryRun(request,signal);const config=request.config,revision=connectionRevision(config),staged=String(request.action).startsWith('verify');const assertMailConnection=()=>{if(!staged&&(![...accounts.values()].includes(config)||connectionRevision(config)!==revision||config.fastmailNeedsReconnect))throw changedConnection();};assertMailConnection();return fastmail?.perform({...request,assertMailConnection},signal)||Promise.reject(new Error('Fastmail ist nicht konfiguriert.'));};

 const yahooBindings=new WeakMap();
 const yahooReadActions=new Set(['read','receive','search','search-open','download','folders','verify-imap','check']);
 const assertYahooConnection=async connection=>{try{await yahooBindings.get(connection)?.()}catch(error){error.mailReceiveIssue='disconnected';throw error}};
 const googleReauthError=message=>Object.assign(new Error(message),{mailReceiveIssue:'google-reconnect'});
 async function accountConnection(config,action='read',signal){
  if(config.receiveOnly===true&&['send','archive-sent'].includes(action))throw Object.assign(new Error('Dieses Konto ist nur zum Empfangen eingerichtet. Aktivieren Sie den Versand ausdrücklich in Verbindung bearbeiten.'),{mailSendRejected:true,code:'receive-only'});
  if(config.fastmailSource){if(!fastmail||config.fastmailOwner!==fastmail.referenceOwner()||config.fastmailNeedsReconnect)throw Object.assign(new Error('Melden Sie das Fastmail-Konto erneut an.'),{mailReceiveIssue:'disconnected',...(action==='send'?{mailSendRejected:true}:{})});return config;}
  if(config.yahooSource){
   const write=!yahooReadActions.has(action);
   try{
    if(!yahoo||config.yahooOwner!==yahoo.referenceOwner()||config.yahooNeedsReconnect)throw new Error('Melden Sie das Yahoo-Konto mit derselben Appkonfiguration erneut an.');
    if(write&&!config.yahooScopes.includes('mail-w'))throw Object.assign(new Error('Diese Yahoo-Anmeldung erlaubt nur das Lesen. Erteilen Sie die Versand- und Änderungsfreigabe ausdrücklich erneut.'),{code:'scope-denied'});
    const access=await yahoo.resolve(config.yahooSource,{send:write,signal});
    if(access.email.toLowerCase()!==config.email.toLowerCase())throw new Error('Die Yahoo-Kontoverknüpfung passt nicht zur Adresse.');
    const {yahooSource,yahooOwner,yahooScopes,yahooNeedsReconnect,yahooSessionBinding,...ordinary}=config;
    const connection={...ordinary,oauthToken:access.accessToken,oauthMechanism:'OAUTHBEARER',oauthProvider:'yahoo',yahooReadOnly:!config.yahooScopes.includes('mail-w')};
    yahooBindings.set(connection,access.assertCurrent);return connection;
   }catch(error){
    if(error.code!=='scope-denied')config.yahooNeedsReconnect=true;
    throw Object.assign(error,{mailReceiveIssue:'disconnected',...(action==='send'?{mailSendRejected:true}:{})});
   }
  }
  if(config.googleGrant&&!config.googleKey)
   throw googleReauthError('Melden Sie das Google-Konto mit dem zugehörigen Google-OAuth-Client erneut an.');
  if(config.googleNeedsReconnect)throw googleReauthError('Google verlangt eine erneute Anmeldung.');
  if(!config.googleKey)return config;
  const {googleKey,googleGrant,googleConnectionId,googleNeedsReconnect,...connection}=config;
  try{
   const oauthToken=await google.access(googleKey);
   return {...connection,oauthToken};
  }catch(error){
   if(!error.googleReauthRequired)throw error;
   config.googleNeedsReconnect=true;
   throw googleReauthError(error.message);
  }
 }
 async function runAccount(action,config,options={},signal){
  signal?.throwIfAborted();
  const connection=await accountConnection(config,action,signal);
  signal?.throwIfAborted();await assertYahooConnection(connection);
  const result=await run({action,config:connection,...options},signal);
  try{await assertYahooConnection(connection)}catch(error){if(!yahooReadActions.has(action))error.mailFolderUnconfirmed=true;throw error}
  signal?.throwIfAborted();
  return result;
 }
 const nativeAccountState=createNativeAccountState(typeof nativeIdentityContextSink==='function');
 const accounts=nativeAccountState.accounts,remembered=new Set();
 const folderListSnapshots=new Map();
 const revisions=new WeakMap();
 const connectionRevision=config=>{
  if(!revisions.has(config))revisions.set(config,randomUUID());
  return revisions.get(config);
 };
 const fastmailTransferSource=(id,config)=>({accountId:id,accountSource:accountIdentity(config),revision:connectionRevision(config),identity:config.fastmailSource.identity,email:config.email});
 function fastmailTransferInput(input,config,operation){
  const allowed=['id','accountSource','connectionRevision','operation','intent','folder','source','destination','destinationSource','uids','transferIntent'];
  if(!input||Object.keys(input).some(key=>!allowed.includes(key))||!['copy','move'].includes(operation)||input.operation!==operation||!['copy','move','archive','trash'].includes(input.intent)||operation==='copy'&&input.intent!=='copy'||operation==='move'&&input.intent==='copy')throw Object.assign(new Error('Ungültige Fastmail-Transferabsicht.'),{code:'transfer-input',mailFolderNotStarted:true});
  if(typeof input.accountSource!=='string'||typeof input.connectionRevision!=='string')throw Object.assign(changedConnection(),{mailFolderNotStarted:true});checkRemovalBinding(input.id,input);
  const mailbox=folderValue(input.folder,255),destination=folderValue(input.destination,255);
  if(input.source!==folderSource(config,mailbox)||input.destinationSource!==folderSource(config,destination)||input.source===input.destinationSource)throw Object.assign(new Error('Quelle oder Ziel passen nicht zu dieser bestätigten Verbindung.'),{code:'transfer-input',mailFolderNotStarted:true});
  if(!Array.isArray(input.uids)||!input.uids.length||input.uids.length>25||new Set(input.uids).size!==input.uids.length||input.uids.some(uid=>!messageUid(config,uid)))throw Object.assign(new Error('Wählen Sie bewusst 1 bis 25 eindeutige JMAP-Nachrichten; eine größere Auswahl wird nicht automatisch verkürzt.'),{code:'transfer-limit',mailFolderNotStarted:true});
  return {mailbox,destination,fromSource:input.source,toSource:input.destinationSource,operation,intent:input.intent,uids:[...input.uids],...(input.transferIntent?{transferIntent:input.transferIntent}:{})};
 }
 const changedConnection=()=>Object.assign(new Error('Die Kontoverbindung wurde geändert oder getrennt.'),{mailReceiveIssue:'disconnected'});
 const checkRemovalBinding=(id,binding)=>{
  if(binding.accountSource===undefined&&binding.connectionRevision===undefined)return;
  const config=accounts.get(id);
  if(!config||binding.accountSource!==accountIdentity(config)||binding.connectionRevision!==connectionRevision(config))throw changedConnection();
 };
 async function withCurrentAccount(id,config,operation){
  if(accounts.get(id)!==config)throw changedConnection();
  try{return await operation()}
  finally{if(accounts.get(id)!==config)throw changedConnection()}
 }
 async function runCurrentAccount(id,action,config,options,signal){
  return withCurrentAccount(id,config,()=>runAccount(action,config,options,signal));
 }
 async function runFolderMutation(input,config,action,options,signal){
  const check=()=>{
   if(config.fastmailSource&&(typeof input.accountSource!=='string'||typeof input.connectionRevision!=='string'))throw Object.assign(changedConnection(),{mailFolderNotStarted:true});
   if(accounts.get(input.id)!==config||
    input.accountSource!==undefined&&(input.accountSource!==accountIdentity(config)||input.connectionRevision!==connectionRevision(config))||
    input.connectionRevision!==undefined&&input.connectionRevision!==connectionRevision(config))throw changedConnection();
  };
  if(config.fastmailSource){const allowed=['id','accountSource','connectionRevision','operation','folderIntent',...(action==='folder-create'?['name','parent']:action==='folder-rename'?['folder','folderSource','name']:action==='folder-reparent'?['folder','folderSource','parent']:['folder','folderSource'])];if(Object.keys(input).some(key=>!allowed.includes(key))||input.operation!==undefined&&input.operation!==action.slice(7))throw Object.assign(new Error('Ungültige Eingaben für die bestätigte Fastmail-Ordneraktion.'),{code:'folder-input',mailFolderNotStarted:true});if(action!=='folder-create'&&input.folderSource!==undefined&&input.folderSource!==folderSource(config,options.mailbox))throw Object.assign(new Error('Der bestätigte Serverordner gehört zu einer anderen Quelle.'),{code:'folder-input',mailFolderNotStarted:true})}
  check();signal?.throwIfAborted();
  if(config.fastmailSource){await fastmail.folderPreflight({intent:input.folderIntent,source:{accountId:input.id,accountSource:accountIdentity(config),revision:connectionRevision(config),identity:config.fastmailSource.identity,email:config.email},operation:action.slice(7),mailbox:options.mailbox,name:options.name,parentMailbox:options.parentMailbox});check();signal?.throwIfAborted()}
  const connection=await withCurrentAccount(input.id,config,()=>accountConnection(config,action,signal));
  check();await assertYahooConnection(connection);
  let mutationFailure;
  try{
   const result=await run({action,config:connection,...options,...(config.fastmailSource?{folderIntent:input.folderIntent,folderAccount:{accountId:input.id,accountSource:accountIdentity(config),revision:connectionRevision(config),identity:config.fastmailSource.identity,email:config.email}}:{})},signal);
   try{await assertYahooConnection(connection)}catch(error){error.mailFolderUnconfirmed=true;throw error}
   return result;
  }catch(error){mutationFailure=error;throw error}finally{
   if(accounts.get(input.id)!==config)
    throw Object.assign(new Error(mutationFailure?.mailFolderNotStarted?'Die Kontoverbindung wurde vor der Ordneränderung geändert. Es wurde keine neue Serveränderung begonnen.':'Die Kontoverbindung wurde während der Ordneränderung geändert oder getrennt. Die Änderung kann bereits ausgeführt sein. Prüfen Sie die Serverordner, bevor Sie es erneut versuchen.'),
     {mailReceiveIssue:'disconnected',...(mutationFailure?.mailFolderNotStarted?{mailFolderNotStarted:true}:{mailFolderUnconfirmed:true})});
  }
 }
 let loaded=false,loadError='',loading=null,updates=Promise.resolve(),repairPlan=null,restoreConflict=false,restoreConflictAccounts=[],sessionRestoreSuppressed=false;
 let storedRows=[];
 async function saveRows(rows){
  // Built-in Keychain vaults compare and write inside the native process lock.
  // Preserve the injectable read/write interface for non-Keychain adapters.
  if(typeof vault.compareAndSwap==='function')await vault.compareAndSwap(storedRows,rows);
  else await vault.write(rows);
  storedRows=JSON.parse(JSON.stringify(rows));
 }
 function serial(action){
  const request=updates.then(action);
  updates=request.catch(()=>{});
  return request;
 }
 async function restore(force=false){
  if(sessionRestoreSuppressed&&!force)return;
  if(force)sessionRestoreSuppressed=false;
  if(!vault||loaded&&!force)return;
  if(loading)return loading;
  loading=(async()=>{
   const staged=[];
   let committed=false;
   try{
    const rows=await vault.read();
    if(!Array.isArray(rows)||rows.length>20)throw new Error();
    const valid=[];
    const validRows=[];
    const ids=new Set();
    let rejected=0;
    for(const row of rows){
     try{
     if(!row||typeof row!=='object')throw new Error();
     if(typeof row.id!=='string'||!/^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i.test(row.id))throw new Error();
     if(ids.has(row.id))throw new Error();
     let config;
     if(row.config?.auth==='fastmail'){
      if(row.config.source?.storage!==undefined)throw new Error('Temporary Fastmail reference cannot be restored');
      config=fastmailMailConfig(row.config.email,row.config.source,row.config.owner,row.config.sendAuthorized);
      if(!fastmail||config.fastmailOwner!==fastmail.referenceOwner()){config.fastmailNeedsReconnect=true;config.fastmailSendAuthorized=false}else{try{const grant=await fastmail.describe(config.fastmailSource);if(grant.email.toLowerCase()!==config.email.toLowerCase())throw new Error('Fastmail reference mismatch');config.fastmailSendAuthorized=grant.sendAuthorized===true;config.fastmailNeedsReconnect=grant.needsReconnect===true}catch{config.fastmailNeedsReconnect=true;config.fastmailSendAuthorized=false}}
     }else if(row.config?.auth==='yahoo'){
      if(row.config.source?.storage!==undefined)throw new Error('Temporary grant reference cannot be restored from the vault');
      if(Object.keys(row.config).some(key=>!['auth','email','source','owner','scopes'].includes(key)))throw new Error();
      config=yahooMailConfig(row.config.email,row.config.source,row.config.owner,row.config.scopes);
      if(!yahoo||config.yahooOwner!==yahoo.referenceOwner())config.yahooNeedsReconnect=true;
     }else if(row.config?.auth==='google'){
      const {email,grant}=row.config;
      if(!grant||typeof grant.clientBinding!=='string'||!/^[a-f0-9]{64}$/.test(grant.clientBinding)||
         typeof grant.refresh!=='string'||!/^[!-~]{1,5000}$/.test(grant.refresh))throw new Error();
      config=googleMailConfig(email,null,grant);
     }else config=mailConfig(row.config,{stored:true});
     ids.add(row.id);
     valid.push([row.id,config]);
     validRows.push(row);
     }catch{rejected++}
    }
    const conflicts=[...accounts].filter(([activeId,active])=>!(force&&remembered.has(activeId))&&valid.some(([id,config])=>
     (activeId!==id||!remembered.has(activeId))&&(activeId===id||(accountIdentity(active)===accountIdentity(config)||(active.yahooSource?.storage==='session'&&config.yahooSource&&sameYahooMailbox(active,config)||active.fastmailSource?.storage==='session'&&config.fastmailSource&&active.email.toLowerCase()===config.email.toLowerCase()))))).map(([id])=>id);
    if(conflicts.length)
     throw Object.assign(new Error('Ein gespeichertes Postfach ist bereits vorübergehend verbunden. Trennen Sie zuerst die markierte temporäre Verbindung in dieser Kontenübersicht. Danach wird das gespeicherte Konto wiederhergestellt. Die gespeicherten Zugangsdaten bleiben erhalten.'),{restoreConflict:true,accounts:conflicts});
    assertNativeAccountMetadataBudget([...new Map([...accounts].filter(([id])=>!force||!remembered.has(id)).concat(valid))],accountIdentity);
    for(const [id,config] of valid){
     if(config.googleGrant)config.googleKey=google?.resume(config.googleGrant)||null;
     staged.push([id,config]);
    }
    if(force){
     for(const id of remembered){
      const previous=accounts.get(id);
      if(previous?.googleKey)google?.clear(previous.googleKey);
      accounts.delete(id);
     }
     remembered.clear();
    }
    for(const [id,config] of staged){
     accounts.set(id,config);
     remembered.add(id);
    }
    committed=true;
    loaded=true;loadError=rejected?'Einige gespeicherte Konten sind beschädigt. Die übrigen Konten wurden wiederhergestellt. Änderungen an gespeicherten Konten sind zum Schutz der Originaldaten gesperrt.':'';
    repairPlan=rejected?{token:randomUUID(),damagedCount:rejected,original:JSON.stringify(rows),rows:validRows}:null;
    storedRows=JSON.parse(JSON.stringify(rows));
    restoreConflict=false;
    restoreConflictAccounts=[];
   }catch(error){
    if(!committed)for(const [,config] of staged){
     if(config.googleKey)google?.clear(config.googleKey);
    }
    restoreConflict=error?.restoreConflict===true;
    restoreConflictAccounts=restoreConflict?error.accounts:[];
    loadError=restoreConflict?error.message:'Gespeicherte Konten konnten nicht aus dem Schlüsselbund geladen werden.';
   }
   finally{loading=null}
  })();
  return loading;
 }
 const summary=(id,config)=>{
  const auth=config.fastmailSource?'fastmail':config.yahooSource?'yahoo':config.googleKey||config.googleGrant?'google':'password';
  return {id,email:config.email,source:accountIdentity(config),connectionRevision:connectionRevision(config),remembered:remembered.has(id),auth,
   needsReconnect:config.fastmailNeedsReconnect===true||config.yahooNeedsReconnect===true||config.googleNeedsReconnect===true||!!config.googleGrant&&!config.googleKey,
   ...(auth==='fastmail'?{sendAuthorized:config.fastmailSendAuthorized,temporary:config.fastmailSource.storage==='session',fastmailSource:{...config.fastmailSource}}:{}),
   ...(auth==='yahoo'?{sendAuthorized:config.yahooScopes.includes('mail-w'),temporary:config.yahooSource.storage==='session',yahooSource:{...config.yahooSource}}:{}),
   ...(config.googleConnectionId?{connectionId:config.googleConnectionId}:{}),
   ...(auth==='password'&&config.receiveOnly?{receiveOnly:true,sendAuthorized:false}:{}),
   ...(auth==='password'?{settings:{...side(config,config.incomingProtocol||'imap'),...smtpSide(config),
    ...(config.transportType==='proton-bridge'?{transportType:config.transportType,bridgeCertificateSha256:config.bridgeCertificateSha256}:{}),
    ...(config.incomingProtocol?{incomingProtocol:config.incomingProtocol}:{}),...(config.receiveRepresentation?{receiveRepresentationMode:config.receiveRepresentation.mode}:{}),...(config.receiveOnly?{receiveOnly:true}:{}),
    ...(config.smtpPassword?{separateSmtpPassword:true}:{}),
    ...(config.providerDomain?{providerDomain:config.providerDomain}:{})}}:{})};
 };
 const persisted=(id,config)=>{if(config.fastmailSource?.storage==='session'||config.fastmailSessionBinding||config.yahooSource?.storage==='session'||config.yahooSessionBinding)throw new Error('Eine vorübergehende Yahoo-Freigabe darf nicht gespeichert werden.');return {id,config:config.fastmailSource?{auth:'fastmail',email:config.email,source:{...config.fastmailSource},owner:config.fastmailOwner,sendAuthorized:config.fastmailSendAuthorized}:config.yahooSource?{auth:'yahoo',email:config.email,source:{...config.yahooSource},owner:config.yahooOwner,scopes:[...config.yahooScopes]}:config.googleKey||config.googleGrant?
  {auth:'google',email:config.email,grant:config.googleKey?google.exportGrant(config.googleKey):config.googleGrant}:config.receiveRepresentation?{auth:'password-representation-v1',profile:Object.fromEntries(Object.entries(config).filter(([key])=>!['receiveRepresentation','receiveRepresentationMode'].includes(key))),receiveRepresentation:{...config.receiveRepresentation}}:config}};
 const snapshot=()=>[...remembered].filter(id=>accounts.has(id)).map(id=>persisted(id,accounts.get(id)));
 const checkServers=async (config,signal)=>Object.fromEntries(await Promise.all(['imap','smtp'].map(async stage=>{
  if(stage==='smtp'&&config.receiveOnly)return [stage,{ok:false,kind:'scope',reason:'Nur Empfang eingerichtet. Versand kann unter Verbindung bearbeiten ausdrücklich aktiviert werden.'}];
  if(stage==='smtp'&&config.fastmailSource&&!config.fastmailSendAuthorized)return [stage,{ok:false,kind:'scope',reason:'Diese Fastmail-Verbindung wird in der App nur zum Lesen verwendet. Erteilen Sie Versandrechte ausdrücklich bei einer neuen Anmeldung.'}];
  if(stage==='smtp'&&config.yahooReadOnly)return [stage,{ok:false,kind:'scope',reason:'Diese Yahoo-Anmeldung erlaubt nur den Empfang. Versand muss ausdrücklich freigegeben werden.'}];
  await assertYahooConnection(config);
  const action=stage==='imap'&&config.incomingProtocol==='pop3'?'verify-pop3':'verify-'+stage;
  const response=await run({action,config},signal);
  signal?.throwIfAborted();
  return [stage,response.ok?{ok:true}:{ok:false,kind:response.kind,reason:readableError({...response,stage},true)}];
 })));
 const isPop=config=>config.incomingProtocol==='pop3';
 const messageUid=(config,uid)=>typeof uid==='string'&&
  (config.fastmailSource?/^jmap:[A-Za-z0-9_-]{1,700}$/:isPop(config)?/^pop3:[a-f0-9]{64}$/:/^\d{1,20}:\d{1,20}$/).test(uid);
 const requireImap=config=>{
  if(isPop(config))throw new Error('POP3-Nachrichten und Ordner verwalten Sie lokal in Outlook Lokal.');
 };
 const vaultState=()=>({available:!!vault,error:loadError,...(restoreConflict?{restoreConflict:true,restoreConflictAccounts:[...restoreConflictAccounts]}:{}),...(repairPlan?{repair:{token:repairPlan.token,damagedCount:repairPlan.damagedCount}}:{})});
 if(nativeIdentityContextSink!==undefined)bindNativeAccountAuthority(nativeIdentityContextSink,{state:nativeAccountState,identity:accountIdentity,revision:connectionRevision});
 return {
  list:()=>[...accounts].map(([id,config])=>summary(id,config)),
  async restore(){
   await restore();
   return vaultState();
  },
  async reload(){
   return serial(async()=>{
    if(!vault)throw new Error('Der macOS-Schlüsselbund ist nicht verfügbar.');
    if(loading)await loading;
    await restore(true);
    return {accounts:[...accounts].map(([id,config])=>summary(id,config)),vault:vaultState()};
   });
  },
  async repair(input){
   return serial(async()=>{
    if(!repairPlan||input?.confirm!==true||input.token!==repairPlan.token)
     throw new Error('Öffnen Sie die Kontenübersicht und bestätigen Sie die Reparatur erneut.');
    if(typeof vault.compareAndSwap!=='function')
     throw new Error('Für eine sichere Reparatur muss Outlook Lokal mit dem aktualisierten Schlüsselbundhelfer neu gestartet werden.');
    await vault.compareAndSwap(JSON.parse(repairPlan.original),repairPlan.rows);
    storedRows=JSON.parse(JSON.stringify(repairPlan.rows));
    repairPlan=null;loadError='';
    return {available:!!vault,error:''};
   });
  },
  async unremember(id,binding={}){
   return serial(async()=>{
    checkRemovalBinding(id,binding);
    const config=accounts.get(id);
    if(!config)throw new Error('Das E-Mail-Konto ist nicht mehr verbunden.');
    if(config.fastmailSource)throw new Error('Wählen Sie bei Fastmail-Anmeldung erneuern ausdrücklich nur diese Sitzung. Dafür ist eine neue Anmeldung nötig.');
    if(config.yahooSource)throw new Error('Wählen Sie bei Yahoo-Freigabe erneuern ausdrücklich nur diese Sitzung. Dafür ist eine frische Yahoo-Anmeldung nötig; Tokens werden nicht zwischen Speicherarten kopiert.');
    if(remembered.has(id)){
     if(loadError)throw new Error(loadError);
     await saveRows(snapshot().filter(item=>item.id!==id));
     remembered.delete(id);
     nativeAccountState.invalidate(id);
     revisions.set(config,randomUUID());
    }
    return summary(id,config);
   });
  },
  async forget(id,binding={}){
   return serial(async()=>{
    checkRemovalBinding(id,binding);
    if(remembered.has(id)){
     if(loadError)throw new Error(loadError);
     await saveRows(snapshot().filter(item=>item.id!==id));
     remembered.delete(id);
    }
    const config=accounts.get(id);
    if(config?.googleKey)google?.clear(config.googleKey);
    const removed=accounts.delete(id);
    if(config?.fastmailSource){try{await fastmail.forget(config.fastmailSource)}catch{return {removed,warning:'Das Mailkonto ist entfernt. Eine lokale Fastmail-Freigabe konnte noch nicht entfernt werden.'}}}
    if(config?.yahooSource){if(!yahoo)return {removed,warning:'Das Mailkonto ist entfernt. Die zugehörige Yahoo-Appkonfiguration fehlt; die gespeicherte Yahoo-Freigabe muss nach Wiederherstellung dieser Konfiguration separat entfernt werden.'};try{await yahoo.forget(config.yahooSource)}catch{return {removed,warning:'Das Mailkonto ist entfernt. Die Yahoo-Freigabe konnte noch nicht aus der lokalen Anmeldungsspeicherung entfernt werden.'}}}
    return removed;
   });
  },
  async connect(input,{verifyOnly=false,signal}={}){
   signal?.throwIfAborted();
   if(!input||typeof input!=='object'||Array.isArray(input))throw new Error('Prüfen Sie Ihre Kontodaten.');
   if(Object.hasOwn(input,'receiveRepresentation')||Object.hasOwn(input,'receiveRepresentationGeneration')||Object.hasOwn(input,'auth')||Object.hasOwn(input,'profile'))throw new Error('Die gespeicherte Nachrichtenfassung darf nicht aus fremden Einstellungsdaten übernommen werden.');
   if(Object.hasOwn(input,'sendCapabilityGeneration')||input.enableSending!==undefined&&typeof input.enableSending!=='boolean'||input.enableSending===true&&input.receiveOnly===true)throw new Error('Die Versandfreigabe kann nicht aus fremden Einstellungsdaten übernommen werden.');
   const config=mailConfig(input),remember=input.remember===true;
   const bound=input.accountSource!==undefined||input.connectionRevision!==undefined;
   const checkEdit=()=>{
    if(!bound)return undefined;
    const existing=accounts.get(input.accountId);
    if(!existing||!mailAddressEqual(existing.email,config.email)||
     input.accountSource!==accountIdentity(existing)||input.connectionRevision!==connectionRevision(existing))throw changedConnection();
    return existing;
   };
   checkEdit();
   const assertRepresentationEdit=old=>{
    if(!old)return;
    const previous=old.receiveRepresentation?.mode||'legacy-v1',desired=input.receiveRepresentationMode??previous;
    if((previous!==desired||old.receiveRepresentation&&representationBinding(old)!==representationBinding(config))&&!bound)throw changedConnection();
    config.receiveRepresentationMode=desired;
   };
   if(bound)assertRepresentationEdit(checkEdit());
   const whileEditing=async operation=>{try{return await operation()}finally{checkEdit()}};
   if(!verifyOnly&&remember&&!vault)throw new Error('Der macOS-Schlüsselbund ist in dieser Installation nicht verfügbar.');
   if(verifyOnly){
    const checks=await whileEditing(()=>checkServers(config,signal));
    return {verified:config.receiveOnly===true?checks.imap.ok:checks.imap.ok&&checks.smtp.ok,checks};
   }
   const connectionTarget=()=>{
    const sameAddress=[...accounts].filter(([,account])=>mailAddressEqual(account.email,config.email));
    const old=input.accountId?sameAddress.find(([id])=>id===input.accountId):input.newConnection===true?undefined:sameAddress[0];
    if(input.accountId&&!old)throw new Error('Das E-Mail-Konto wurde inzwischen getrennt oder geändert.');
    if(!input.accountId&&input.newConnection!==true&&sameAddress.length>1)
     throw new Error('Wählen Sie die Verbindung aus, die Sie bearbeiten möchten.');
    if([...accounts].some(([id,account])=>id!==old?.[0]&&baseAccountIdentity(account)===baseAccountIdentity(config)))
     throw new Error('Dieses Postfach ist bereits mit demselben Posteingangsserver und Benutzernamen verbunden.');
    if(!old&&accounts.size>=20)throw new Error('Es sind bereits 20 Konten verbunden.');
    return old;
   };
   let verifiedTarget;
   await serial(async()=>{
    signal?.throwIfAborted();
    await restore(remember&&sessionRestoreSuppressed);
    signal?.throwIfAborted();
    checkEdit();
    if(remember&&!loaded)throw new Error(loadError);
    const old=connectionTarget();
    assertRepresentationEdit(old?.[1]);
    verifiedTarget=old?.[1];
    assertNativeAccountMetadataBudget([...new Map([...accounts].concat([[(old?.[0]||randomUUID()),config]]))],accountIdentity);
    if(old?.[1].receiveOnly&&input.enableSending!==true)config.receiveOnly=true;
    if(config.receiveOnly&&old&&!Object.hasOwn(config,'smtpHost')&&old[1].smtpHost){
     // Preserve an existing private endpoint only after the exact old-source binding.
     if(!bound)throw changedConnection();Object.assign(config,side(old[1],'smtp'));
    }
    if(config.receiveOnly&&config.smtpHost&&input.smtpPassword===undefined&&old?.[1].smtpPassword)config.smtpPassword=old[1].smtpPassword;
    if(old&&((config.receiveOnly===true)!==(old[1].receiveOnly===true)||input.enableSending===true)&&!bound)throw changedConnection();
    if(input.enableSending===true&&!old?.[1].receiveOnly)throw new Error('Öffnen Sie ein aktuelles Nur-Empfang-Konto zum Aktivieren des Versands.');
   });
   const result=await whileEditing(()=>run({action:config.receiveOnly?(config.incomingProtocol==='pop3'?'verify-pop3':'verify-imap'):'verify',config},signal));
   signal?.throwIfAborted();
   if(!result.ok){
    const error=new Error(readableError(result,true));
    if(['imap','pop3','smtp'].includes(result.stage)&&['auth','connection','certificate','starttls','tls','mailbox','pop3_uidl','imap_utf8','pop_utf8'].includes(result.kind)){
     error.mailCheck={stage:result.stage,kind:result.kind};
     if(['starttls','tls'].includes(result.kind))error.mailCheck.field=result.stage+'Security';
     if(result.kind==='pop3_uidl')error.mailCheck.field='incomingProtocol';
     if(['imap_utf8','pop_utf8'].includes(result.kind))error.mailCheck.field='receiveUtf8';
    }
    throw error;
   }
   return serial(async()=>{
    signal?.throwIfAborted();
    await restore();
    signal?.throwIfAborted();
    checkEdit();
    if(remember&&!loaded)throw new Error(loadError);
    const old=connectionTarget();
    if(old?.[1].receiveOnly&&input.enableSending!==true&&!config.receiveOnly)throw changedConnection();
    if(old&&(config.receiveOnly===true)!==(old[1].receiveOnly===true)&&!bound)throw changedConnection();
    if(old?.[1]!==verifiedTarget)throw changedConnection();
    assertRepresentationEdit(old?.[1]);
    const previousRepresentation=old?.[1].receiveRepresentation;
    const desired=config.receiveRepresentationMode||'legacy-v1';
    if(previousRepresentation||desired==='utf8-v1'){
     const stable=previousRepresentation&&previousRepresentation.mode===desired&&representationBinding(old[1])===representationBinding(config);
     config.receiveRepresentation={version:1,mode:desired,generation:stable?previousRepresentation.generation:randomUUID()};
     config.receiveRepresentationMode=desired;
    }else delete config.receiveRepresentationMode;
    if(config.receiveOnly||old?.[1].sendCapabilityGeneration){
     config.sendCapabilityGeneration=old?.[1].receiveOnly===config.receiveOnly&&old?.[1].sendCapabilityGeneration||randomUUID();
    }
    const id=old?.[0]||randomUUID();
    assertNativeAccountMetadataBudget([...new Map([...accounts].concat([[id,config]]))],accountIdentity);
    if(remember||remembered.has(id)){
     if(loadError)throw new Error(loadError);
     const rows=snapshot().filter(item=>item.id!==id);
     if(remember)rows.push(persisted(id,config));
     await saveRows(rows);
     if(remember)remembered.add(id);else remembered.delete(id);
    }
    if(old?.[1].googleKey)google?.clear(old[1].googleKey);
    accounts.set(id,config);
    return summary(id,config);
   });
  },
  async yahooCleanupReferences(){
   return serial(async()=>{
    if(!vault)throw new Error('Die gespeicherten Kontoreferenzen sind hier nicht verfügbar. Es wurde nichts entfernt.');
    const rows=await vault.read();
    if(!Array.isArray(rows)||rows.length>20||rows.some(row=>!row||typeof row.id!=='string'||!row.config||typeof row.config!=='object'||Array.isArray(row.config)))throw new Error('Die gespeicherten Konten müssen zuerst geprüft werden. Es wurde nichts entfernt.');
    const sources=[...accounts.values()].flatMap(config=>config.yahooSource?[{...config.yahooSource}]:[]);
    for(const row of rows){
     if(row.config.auth==='yahoo'){
      const source=row.config.source;
      if(!source||Object.keys(source).some(key=>!['id','provider','generation','identity'].includes(key))||source.provider!=='yahoo'||typeof source.id!=='string'||!['generation','identity'].every(key=>/^[a-f0-9]{64}$/.test(source[key])))throw new Error('Eine gespeicherte Yahoo-Kontoreferenz ist unklar. Es wurde nichts entfernt.');
      sources.push({...source});
     }else if(row.config.auth==='fastmail'){fastmailMailConfig(row.config.email,row.config.source,row.config.owner,row.config.sendAuthorized)}else if(row.config.source||row.config.yahooSource)throw new Error('Eine gespeicherte Kontoreferenz ist unklar. Es wurde nichts entfernt.');
    }
    return sources;
   });
  },
  async fastmailCleanupReferences(){return serial(async()=>{if(!vault)throw new Error('Die gespeicherten Kontoreferenzen sind nicht verfügbar. Es wurde nichts entfernt.');const rows=await vault.read();if(!Array.isArray(rows)||rows.length>20||rows.some(row=>!row||typeof row.id!=='string'||!row.config||typeof row.config!=='object'||Array.isArray(row.config)))throw new Error('Die gespeicherten Konten müssen zuerst geprüft werden.');const sources=[...accounts.values()].flatMap(config=>config.fastmailSource?[{...config.fastmailSource}]:[]);for(const row of rows){if(row.config.auth==='fastmail'){fastmailMailConfig(row.config.email,row.config.source,row.config.owner,row.config.sendAuthorized);if(row.config.source.storage)throw new Error('Eine gespeicherte Sitzungsreferenz ist unklar.');sources.push({...row.config.source});}else if(row.config.source&&row.config.source.provider!=='yahoo'||row.config.fastmailSource)throw new Error('Eine gespeicherte Kontoreferenz ist unklar. Es wurde nichts entfernt.');}return sources;});},
  async fastmailCleanupReferences(){return serial(async()=>{if(!vault)throw new Error('Die gespeicherten Kontoreferenzen sind nicht verfügbar. Es wurde nichts entfernt.');const rows=await vault.read();if(!Array.isArray(rows)||rows.length>20||rows.some(row=>!row||typeof row.id!=='string'||!row.config||typeof row.config!=='object'||Array.isArray(row.config)))throw new Error('Die gespeicherten Konten müssen zuerst geprüft werden.');const sources=[...accounts.values()].flatMap(config=>config.fastmailSource?[{...config.fastmailSource}]:[]);for(const row of rows){if(row.config.auth==='fastmail'){fastmailMailConfig(row.config.email,row.config.source,row.config.owner,row.config.sendAuthorized);if(row.config.source.storage)throw new Error('Eine gespeicherte Sitzungsreferenz ist unklar.');sources.push({...row.config.source});}else if(row.config.source&&row.config.source.provider!=='yahoo'||row.config.fastmailSource)throw new Error('Eine gespeicherte Kontoreferenz ist unklar. Es wurde nichts entfernt.');}return sources;});},
  async fastmailConnectionIntent(input){
   if(typeof input.remember!=='boolean'||!fastmail)throw new Error('Wählen Sie die Fastmail-Speicherdauer ausdrücklich aus.');
   const email=address(input.email);
   if(input.remember){
    if(!vault)throw new Error('Die gespeicherte Fastmail-Nutzung benötigt den Schlüsselbund. Wählen Sie nur diese Sitzung.');
    const force=sessionRestoreSuppressed;sessionRestoreSuppressed=false;await restore(force);
    if(!loaded||loadError)throw new Error(loadError||'Die gespeicherten Konten konnten nicht geladen werden.');
   }else if(!loaded)sessionRestoreSuppressed=true;
   const probe={email};
   if(input.accountId!==undefined){
    const config=accounts.get(input.accountId);
    if(!config||config.email.toLowerCase()!==email.toLowerCase()||input.accountSource!==accountIdentity(config)||input.connectionRevision!==connectionRevision(config)||
       !(config.fastmailSource||config.imapHost==='imap.fastmail.com'&&config.smtpHost==='smtp.fastmail.com'))throw changedConnection();
    const removeSaved=!input.remember&&remembered.has(input.accountId);
    if(removeSaved&&(input.forgetSaved!==true||!vault||!loaded||loadError))throw new Error('Bestätigen Sie den Wechsel zur Sitzung ausdrücklich. Die bisher gespeicherte Verbindung muss nach erfolgreicher Prüfung sicher entfernt werden können.');
    if(input.remember&&input.forgetSaved===true)throw new Error('Wählen Sie die gewünschte Speicherdauer erneut.');
    const target={accountId:input.accountId,accountSource:accountIdentity(config),connectionRevision:connectionRevision(config)};
    return {email,remember:input.remember,removeSaved,mailConnection:target,...(config.fastmailSource?{oauthSource:{...config.fastmailSource}}:{})};
   }
   if(input.accountSource!==undefined||input.connectionRevision!==undefined||input.forgetSaved===true)throw changedConnection();
   if([...accounts.values()].some(config=>config.fastmailSource&&config.email.toLowerCase()===probe.email.toLowerCase()))throw new Error('Dieses Fastmail-Postfach ist bereits verbunden. Öffnen Sie die bestehende Verbindung.');
   if(accounts.size>=20)throw new Error('Es sind bereits 20 Konten verbunden.');
   return {email,remember:input.remember,removeSaved:false,mailConnection:{newConnection:true}};
  },
  async connectFastmail({source,intent},{signal}={}){
   if(!fastmail||typeof intent?.remember!=='boolean'||typeof intent.email!=='string'||(source?.storage==='session')===intent.remember)
    throw new Error('Die Fastmail-Speicherdauer passt nicht zu dieser Freigabe. Beginnen Sie die Einrichtung erneut.');
   if(intent.remember&&!vault)throw new Error('Die gespeicherte Fastmail-Nutzung ist hier nicht verfügbar.');
   signal?.throwIfAborted();
   if(intent.remember)await restore();
   const early=intent.mailConnection;if(early?.newConnection===true&&Object.keys(early).length===1){if(accounts.size>=20||[...accounts.values()].some(config=>config.fastmailSource&&config.email.toLowerCase()===intent.email.toLowerCase()))throw changedConnection();}else{const previous=early&&accounts.get(early.accountId);if(!previous||Object.keys(early).some(key=>!['accountId','accountSource','connectionRevision'].includes(key))||previous.email.toLowerCase()!==intent.email.toLowerCase()||accountIdentity(previous)!==early.accountSource||connectionRevision(previous)!==early.connectionRevision||previous.fastmailSource&&previous.fastmailSource.identity!==source.identity)throw changedConnection();}
   const installation=await fastmail.beginInstall?.(source);let accountCommitted=false;
   try{
   const access=await fastmail.resolve(source,{signal});
   let config=fastmailMailConfig(access.email,source,fastmail.referenceOwner(),access.sendAuthorized===true);
   const target=()=>{
    if(intent.email.toLowerCase()!==config.email.toLowerCase())throw changedConnection();
    const binding=intent.mailConnection;
    if(binding?.newConnection===true&&Object.keys(binding).length===1){
     if([...accounts.values()].some(account=>account.fastmailSource&&mailAddressEqual(account.email,config.email)))throw changedConnection();
     if(accounts.size>=20)throw new Error('Es sind bereits 20 Konten verbunden.');
     if(intent.removeSaved)throw changedConnection();
     return null;
    }
    if(!binding||Object.keys(binding).some(key=>!['accountId','accountSource','connectionRevision'].includes(key)))throw changedConnection();
    const previous=accounts.get(binding.accountId);
    if(!previous||previous.email.toLowerCase()!==config.email.toLowerCase()||previous.fastmailSource&&previous.fastmailSource.identity!==source.identity||accountIdentity(previous)!==binding.accountSource||connectionRevision(previous)!==binding.connectionRevision)throw changedConnection();
    if(!intent.remember&&remembered.has(binding.accountId)&&intent.removeSaved!==true)throw changedConnection();
    return [binding.accountId,previous];
   };
   const first=target();
   if(source.storage==='session'&&first?.[1].fastmailSource?.storage==='session'&&first[1].fastmailSource.instance===source.instance)
    config={...config,fastmailSessionBinding:first[1].fastmailSessionBinding};
   await access.assertCurrent();signal?.throwIfAborted();
   const verified=await runAccount(config.fastmailSendAuthorized?'verify':'verify-imap',config,{},signal);
   if(!verified.ok)throw new Error(readableError(verified,true));
   const result=await serial(async()=>{
    signal?.throwIfAborted();if(intent.remember)await restore();const old=target();await access.assertCurrent();signal?.throwIfAborted();
    const id=old?.[0]||randomUUID(),writeVault=intent.remember||remembered.has(id);
    if(writeVault){
     if(!vault||!loaded||loadError)throw new Error(loadError||'Die Kontospeicherung ist nicht verfügbar. Die bisherige Verbindung bleibt erhalten.');
     const rows=snapshot().filter(item=>item.id!==id);if(intent.remember)rows.push(persisted(id,config));
     const priorRows=structuredClone(storedRows);
     try{await saveRows(rows)}catch(error){
      let fresh;try{fresh=await vault.read()}catch{}
      const canonical=value=>JSON.stringify(value,(_key,item)=>item&&typeof item==='object'&&!Array.isArray(item)?Object.fromEntries(Object.keys(item).sort().map(key=>[key,item[key]])):item);
      if(Array.isArray(fresh)&&canonical(fresh)===canonical(rows))storedRows=structuredClone(fresh);
      else{
       if(!Array.isArray(fresh)||canonical(fresh)!==canonical(priorRows)){
        error.code='account-commit-unconfirmed';error.message='Die Kontospeicherung ist nicht eindeutig bestätigt. Laden Sie die gespeicherten Konten in der Kontenübersicht neu, bevor Sie weiter einrichten.';
       }
       throw error;
      }
     }
    }
    // Publish only after the required persistent-ref commit/removal is acknowledged.
    if(intent.remember)remembered.add(id);else remembered.delete(id);
    accounts.set(id,config);accountCommitted=true;
    return {account:summary(id,config),oldSource:old?.[1].fastmailSource};
   });
   try{await fastmail.settleInstall?.(installation,{installed:true})}catch{return {...result.account,fastmailCleanupWarning:'Das Konto ist verbunden. Die lokale Einrichtungsmarkierung bleibt vorsichtshalber geschützt.'}}
   if(result.oldSource&&result.oldSource.id!==source.id){
    try{const retired=await fastmail.retire(result.oldSource,{protectedSources:[...accounts.values()].flatMap(config=>config.fastmailSource?[config.fastmailSource]:[]).concat(storedRows.flatMap(row=>row.config?.auth==='fastmail'?[row.config.source]:[]))});if(!retired.removed)throw new Error('Protected old grant')}catch{return {...result.account,fastmailCleanupWarning:'Das Konto ist verbunden. Eine alte Fastmail-Freigabe konnte noch nicht vollständig entfernt werden.'}}
   }
   return result.account;
   }catch(error){try{await fastmail.settleInstall?.(installation,{installed:accountCommitted,uncertain:error.code==='account-commit-unconfirmed'})}catch{}throw error}
  },
  async yahooConnectionIntent(input){
   if(typeof input.remember!=='boolean'||!yahoo)throw new Error('Wählen Sie die Yahoo-Speicherdauer ausdrücklich aus.');
   const email=address(input.email);
   if(input.remember){
    if(!vault)throw new Error('Die gespeicherte Yahoo-Nutzung benötigt den Schlüsselbund. Wählen Sie nur diese Sitzung.');
    const force=sessionRestoreSuppressed;sessionRestoreSuppressed=false;await restore(force);
    if(!loaded||loadError)throw new Error(loadError||'Die gespeicherten Konten konnten nicht geladen werden.');
   }else if(!loaded)sessionRestoreSuppressed=true;
   const probe={email,imapHost:'imap.mail.yahoo.com',smtpHost:'smtp.mail.yahoo.com',imapUser:email};
   if(input.accountId!==undefined){
    const config=accounts.get(input.accountId);
    if(!config||config.email.toLowerCase()!==email.toLowerCase()||input.accountSource!==accountIdentity(config)||input.connectionRevision!==connectionRevision(config)||
       !(config.yahooSource||config.imapHost==='imap.mail.yahoo.com'&&config.smtpHost==='smtp.mail.yahoo.com'))throw changedConnection();
    const removeSaved=!input.remember&&remembered.has(input.accountId);
    if(removeSaved&&(input.forgetSaved!==true||!vault||!loaded||loadError))throw new Error('Bestätigen Sie den Wechsel zur Sitzung ausdrücklich. Die bisher gespeicherte Verbindung muss nach erfolgreicher Prüfung sicher entfernt werden können.');
    if(input.remember&&input.forgetSaved===true)throw new Error('Wählen Sie die gewünschte Speicherdauer erneut.');
    const target={accountId:input.accountId,accountSource:accountIdentity(config),connectionRevision:connectionRevision(config)};
    return {email,remember:input.remember,removeSaved,mailConnection:target,...(config.yahooSource?{oauthSource:{...config.yahooSource}}:{})};
   }
   if(input.accountSource!==undefined||input.connectionRevision!==undefined||input.forgetSaved===true)throw changedConnection();
   if([...accounts.values()].some(config=>sameYahooMailbox(config,probe)))throw new Error('Dieses Yahoo-Postfach ist bereits verbunden. Öffnen Sie die bestehende Verbindung.');
   if(accounts.size>=20)throw new Error('Es sind bereits 20 Konten verbunden.');
   return {email,remember:input.remember,removeSaved:false,mailConnection:{newConnection:true}};
  },
  async connectYahoo({source,intent},{signal}={}){
   if(!yahoo||typeof intent?.remember!=='boolean'||typeof intent.email!=='string'||(source?.storage==='session')===intent.remember)
    throw new Error('Die Yahoo-Speicherdauer passt nicht zu dieser Freigabe. Beginnen Sie die Einrichtung erneut.');
   if(intent.remember&&!vault)throw new Error('Die gespeicherte Yahoo-Nutzung ist hier nicht verfügbar.');
   signal?.throwIfAborted();
   if(intent.remember)await restore();
   const installation=await yahoo.beginInstall?.(source);let accountCommitted=false;
   try{
   const access=await yahoo.resolve(source,{signal});
   let config=yahooMailConfig(access.email,source,yahoo.referenceOwner(),access.scopes.filter(scope=>['mail-r','mail-w'].includes(scope)));
   const target=()=>{
    if(intent.email.toLowerCase()!==config.email.toLowerCase())throw changedConnection();
    const binding=intent.mailConnection;
    if(binding?.newConnection===true&&Object.keys(binding).length===1){
     if([...accounts.values()].some(account=>sameYahooMailbox(account,config)))throw changedConnection();
     if(accounts.size>=20)throw new Error('Es sind bereits 20 Konten verbunden.');
     if(intent.removeSaved)throw changedConnection();
     return null;
    }
    if(!binding||Object.keys(binding).some(key=>!['accountId','accountSource','connectionRevision'].includes(key)))throw changedConnection();
    const previous=accounts.get(binding.accountId);
    if(!previous||previous.email.toLowerCase()!==config.email.toLowerCase()||previous.yahooSource&&previous.yahooSource.identity!==source.identity||accountIdentity(previous)!==binding.accountSource||connectionRevision(previous)!==binding.connectionRevision)throw changedConnection();
    if(!intent.remember&&remembered.has(binding.accountId)&&intent.removeSaved!==true)throw changedConnection();
    return [binding.accountId,previous];
   };
   const first=target();
   if(source.storage==='session'&&first?.[1].yahooSource?.storage==='session'&&first[1].yahooSource.instance===source.instance)
    config={...config,yahooSessionBinding:first[1].yahooSessionBinding};
   await access.assertCurrent();signal?.throwIfAborted();
   const verified=await runAccount(config.yahooScopes.includes('mail-w')?'verify':'verify-imap',config,{},signal);
   if(!verified.ok)throw new Error(readableError(verified,true));
   const result=await serial(async()=>{
    signal?.throwIfAborted();if(intent.remember)await restore();const old=target();await access.assertCurrent();signal?.throwIfAborted();
    const id=old?.[0]||randomUUID(),writeVault=intent.remember||remembered.has(id);
    if(writeVault){
     if(!vault||!loaded||loadError)throw new Error(loadError||'Die Kontospeicherung ist nicht verfügbar. Die bisherige Verbindung bleibt erhalten.');
     const rows=snapshot().filter(item=>item.id!==id);if(intent.remember)rows.push(persisted(id,config));
     const priorRows=structuredClone(storedRows);
     try{await saveRows(rows)}catch(error){
      let fresh;try{fresh=await vault.read()}catch{}
      const canonical=value=>JSON.stringify(value,(_key,item)=>item&&typeof item==='object'&&!Array.isArray(item)?Object.fromEntries(Object.keys(item).sort().map(key=>[key,item[key]])):item);
      if(Array.isArray(fresh)&&canonical(fresh)===canonical(rows))storedRows=structuredClone(fresh);
      else{
       if(!Array.isArray(fresh)||canonical(fresh)!==canonical(priorRows)){
        error.code='account-commit-unconfirmed';error.message='Die Kontospeicherung ist nicht eindeutig bestätigt. Laden Sie die gespeicherten Konten in der Kontenübersicht neu, bevor Sie weiter einrichten.';
       }
       throw error;
      }
     }
    }
    // Publish only after the required persistent-ref commit/removal is acknowledged.
    if(intent.remember)remembered.add(id);else remembered.delete(id);
    accounts.set(id,config);accountCommitted=true;
    return {account:summary(id,config),oldSource:old?.[1].yahooSource};
   });
   try{await yahoo.settleInstall?.(installation,{installed:true})}catch{return {...result.account,yahooCleanupWarning:'Das Konto ist verbunden. Die lokale Einrichtungsmarkierung bleibt vorsichtshalber geschützt.'}}
   if(result.oldSource&&result.oldSource.id!==source.id){
    try{await yahoo.forget(result.oldSource)}catch{return {...result.account,yahooCleanupWarning:'Das Konto ist verbunden. Eine alte Yahoo-Freigabe konnte noch nicht vollständig entfernt werden.'}}
   }
   return result.account;
   }catch(error){try{await yahoo.settleInstall?.(installation,{installed:accountCommitted,uncertain:error.code==='account-commit-unconfirmed'})}catch{}throw error}
  },
  async fastmailSubmissionStatus(input,{signal}={}){const config=accounts.get(input?.id);if(!config?.fastmailSource)throw changedConnection();const check=()=>{if(accounts.get(input.id)!==config)throw changedConnection();checkRemovalBinding(input.id,input);};check();const result=await fastmail.submissionStatus(config.fastmailSource,input.statusId,{signal,assertCurrent:check});check();return result;},
  async fastmailReviewSubmission(input,{signal}={}){const config=accounts.get(input?.id);if(!config?.fastmailSource)throw changedConnection();const check=()=>{if(accounts.get(input.id)!==config)throw changedConnection();checkRemovalBinding(input.id,input);};check();const result=await fastmail.reviewSubmission(config.fastmailSource,input.statusId,{confirm:input.confirm,assertCurrent:check,signal});check();return result;},
  async fastmailPending(){return fastmail?fastmail.pending():[]},
  async connectGoogle(result){
   if(!google)throw new Error('Google-Anmeldung ist nicht eingerichtet.');
   const email=address(result.email),remember=result.remember===true;
   const config={...googleMailConfig(email,result.key),googleConnectionId:randomUUID()};
   const intent=result.mailConnection;
   const target=()=>{
    if(typeof result.authorizationCurrent==='function'&&!result.authorizationCurrent())throw changedConnection();
    if(!intent)return undefined;
    const matches=[...accounts].filter(([,account])=>(account.googleKey||account.googleGrant)&&account.email.toLowerCase()===email.toLowerCase());
    if(intent.newConnection===true){if(matches.length)throw changedConnection();return undefined}
    const old=matches.find(([id,account])=>id===intent.accountId&&connectionRevision(account)===intent.connectionRevision);
    if(!old)throw changedConnection();
    return old;
   };
   if(remember&&!vault){google.clear(result.key);throw new Error('Der macOS-Schlüsselbund ist nicht verfügbar.')}
   try{
    target();
    const verification=await runAccount('verify',config);
    if(!verification.ok)throw new Error(readableError(verification,true));
    return await serial(async()=>{
     await restore(remember&&sessionRestoreSuppressed);
     const old=intent?target():[...accounts].find(([,account])=>(account.googleKey||account.googleGrant)&&
      account.email.toLowerCase()===email.toLowerCase());
     if([...accounts].some(([id,account])=>id!==old?.[0]&&accountIdentity(account)===accountIdentity(config)))
      throw new Error('Dieses Google-Postfach ist bereits verbunden.');
     if(remember&&!loaded)throw new Error(loadError);
     if(!old&&accounts.size>=20)throw new Error('Es sind bereits 20 Konten verbunden.');
     const id=old?.[0]||randomUUID();
     if(typeof result.authorizationCommit==='function')result.authorizationCommit();
     if(remember||remembered.has(id)){
      if(loadError)throw new Error(loadError);
      const rows=snapshot().filter(item=>item.id!==id);
      if(remember)rows.push(persisted(id,config));
      await saveRows(rows);
      if(remember)remembered.add(id);else remembered.delete(id);
     }
     if(old?.[1].googleKey)google.clear(old[1].googleKey);
     accounts.set(id,config);
     return summary(id,config);
    });
   }catch(error){google.clear(result.key);throw error}
  },
  async checkConnection(input,{signal}={}){
   signal?.throwIfAborted();
   await restore();
   signal?.throwIfAborted();
   checkRemovalBinding(input?.id,input||{});
   const config=accounts.get(input?.id);
   if(!config)throw new Error('Verbinden Sie das E-Mail-Konto erneut.');
   return withCurrentAccount(input.id,config,async()=>{
    const connection=await accountConnection(config,'check',signal);
    signal?.throwIfAborted();await assertYahooConnection(connection);
    return checkServers(connection,signal);
   });
  },
  fastmailFolderParent(input,config){
   if(input.parent===undefined){if(input.operation==='reparent')throw new Error('Wählen Sie den übergeordneten Ordner ausdrücklich.');return undefined}
   if(!['create','reparent'].includes(input.operation))throw new Error('Diese Ordneraktion darf keinen neuen übergeordneten Ordner enthalten.');
   if(input.parent===null)return null;
   if(!input.parent||typeof input.parent!=='object'||Array.isArray(input.parent)||Object.keys(input.parent).sort().join(',')!=='key,source'||typeof input.parent.key!=='string'||!input.parent.key||typeof input.parent.source!=='string')throw new Error('Wählen Sie einen bestätigten übergeordneten Serverordner.');
   const mailbox=folderValue(input.parent.key,255);if(input.parent.source!==folderSource(config,mailbox))throw changedConnection();return mailbox;
  },
  async fastmailFolderPrepare(input,{signal}={}){
   const config=accounts.get(input?.id);if(!config?.fastmailSource)throw Object.assign(new Error('Wählen Sie eine aktuelle Fastmail-Verbindung.'),{code:'folder-input'});
   if(typeof input.accountSource!=='string'||typeof input.connectionRevision!=='string')throw changedConnection();checkRemovalBinding(input.id,input);
   if(!['create','rename','reparent','delete'].includes(input.operation))throw new Error('Ungültige Ordneraktion.');
   if(input.operation==='create'&&(input.folder!==undefined||input.folderSource!==undefined))throw new Error('Erstellen Sie einen einzelnen Ordner auf oberster Ebene.');
   const mailbox=input.operation==='create'?undefined:folderValue(input.folder,255);if(input.operation!=='create'&&input.folderSource!==folderSource(config,mailbox))throw Object.assign(new Error('Wählen Sie einen bestätigten Ordner aus dieser Verbindung.'),{code:'folder-input'});
   return runCurrentAccount(input.id,'folder-prepare',config,{operation:input.operation,...(mailbox?{mailbox}:{}),...(['create','rename'].includes(input.operation)?{name:fastmailFolderName(typeof input.name==='string'?input.name.trim():input.name,undefined,{nfc:false})}:{}),parentMailbox:this.fastmailFolderParent(input,config),folderAccount:{accountId:input.id,accountSource:accountIdentity(config),revision:connectionRevision(config),identity:config.fastmailSource.identity,email:config.email}},signal);
  },
  async fastmailFolderConfirm(input,{signal}={}){
   const config=accounts.get(input?.id);if(!config?.fastmailSource||typeof input.accountSource!=='string'||typeof input.connectionRevision!=='string')throw changedConnection();checkRemovalBinding(input.id,input);
   if(input.operation==='reparent'){const mailbox=folderValue(input.folder,255),parentMailbox=this.fastmailFolderParent(input,config);const result=await runFolderMutation(input,config,'folder-reparent',{mailbox,parentMailbox},signal);return {...result,renamed:result.renamed.map(({previous,key,name})=>({previousSource:folderSource(config,folderValue(previous,255)),source:folderSource(config,folderValue(key,255)),key,name}))}}
   if(input.operation==='create')return this.createFolder(input,{signal});if(input.operation==='rename')return this.renameFolder(input,{signal});if(input.operation==='delete')return this.deleteFolder(input,{signal});throw new Error('Ungültige Ordneraktion.');
  },
  async fastmailFolderPending(){return fastmail?.folderPending()||[]},
  async fastmailFolderCancel(input){return fastmail.folderCancel(input.intentId,input.intentRevision)},
  async fastmailFolderClarify(input){return fastmail.folderClarify(input.intentId,input.intentRevision,{confirm:input.confirm===true})},
  async folders(input){
   const config=accounts.get(input?.id);
   if(!config)throw new Error('Verbinden Sie das E-Mail-Konto erneut.');
   checkRemovalBinding(input.id,input);
   requireImap(config);
   if(input.folderListMode!==undefined){
    if(input.folderListMode!=='pages-v1'||Object.keys(input).some(key=>!['id','accountSource','connectionRevision','folderListMode','folderCursor'].includes(key))||typeof input.accountSource!=='string'||typeof input.connectionRevision!=='string'||input.folderCursor!==undefined&&typeof input.folderCursor!=='string')throw new Error('Ungültige Eingaben für die vollständige Ordnerliste.');
    const binding={accountId:input.id,accountSource:accountIdentity(config),connectionRevision:connectionRevision(config)};
    if(input.folderCursor!==undefined){checkRemovalBinding(input.id,input);return readFolderListSnapshot(folderListSnapshots,binding,input.folderCursor,Date.now(),config);}
    const result=await runCurrentAccount(input.id,'folders',config,{completeFolders:true});
    checkRemovalBinding(input.id,input);
    if(!result.ok)throw new Error(readableError(result));
    if(!config.fastmailSource&&result.foldersComplete!==true)throw new Error('Die vollständige Ordnerliste wurde nicht bestätigt.');
    const rows=result.folders.map(folder=>({...folder,source:folderSource(config,folderValue(folder.key,config.fastmailSource?255:250))}));
    return storeFolderListSnapshot(folderListSnapshots,rows,binding,Date.now(),config);
   }
   const result=await runCurrentAccount(input.id,'folders',config);
   if(!result.ok)throw new Error(readableError(result));
   return result.folders.map(folder=>({...folder,source:folderSource(config,folderValue(folder.key,config.fastmailSource?255:250))}));
  },
  async createFolder(input,{signal}={}){
   const config=accounts.get(input?.id);
   if(!config)throw new Error('Verbinden Sie das E-Mail-Konto erneut.');
   requireImap(config);
   const result=await runFolderMutation(input,config,'folder-create',{name:config.fastmailSource?fastmailFolderName(typeof input.name==='string'?input.name.trim():input.name,undefined,{nfc:false}):folderName(input.name),...(config.fastmailSource?{parentMailbox:this.fastmailFolderParent(input,config)}:{})},signal);
   if(!result.ok)throw new Error(readableError(result));
   return {created:true,...(config.fastmailSource?{providerAccepted:result.providerAccepted===true,folderIntentId:result.folderIntentId,...(result.journalUnconfirmed?{journalUnconfirmed:true}:{})}:{})};
  },
  async renameFolder(input,{signal}={}){
   const config=accounts.get(input?.id);
   if(!config)throw new Error('Verbinden Sie das E-Mail-Konto erneut.');
   requireImap(config);
   const mailbox=folderValue(input.folder,config.fastmailSource?255:250);
   if(mailbox.toUpperCase()==='INBOX')throw new Error('Der Posteingang kann nicht umbenannt werden.');
   const result=await runFolderMutation(input,config,'folder-rename',{mailbox,name:config.fastmailSource?fastmailFolderName(typeof input.name==='string'?input.name.trim():input.name,undefined,{nfc:false}):folderName(input.name)},signal);
   if(!result.ok)throw new Error(readableError(result));
   return {...(config.fastmailSource?{providerAccepted:result.providerAccepted===true,folderIntentId:result.folderIntentId,...(result.journalUnconfirmed?{journalUnconfirmed:true}:{})}:{}),renamed:result.renamed.map(({previous,key,name})=>({
    previousSource:folderSource(config,folderValue(previous,config.fastmailSource?255:250)),source:folderSource(config,folderValue(key,config.fastmailSource?255:250)),key,name
   }))};
  },
  async deleteFolder(input,{signal}={}){
   const config=accounts.get(input?.id);
   if(!config)throw new Error('Verbinden Sie das E-Mail-Konto erneut.');
   requireImap(config);
   const mailbox=folderValue(input.folder,config.fastmailSource?255:250);
   if(mailbox.toUpperCase()==='INBOX')throw new Error('Der Posteingang kann nicht gelöscht werden.');
   const result=await runFolderMutation(input,config,'folder-delete',{mailbox},signal);
   if(!result.ok)throw new Error(readableError(result));
   return {source:folderSource(config,mailbox),...(config.fastmailSource?{providerAccepted:result.providerAccepted===true,folderIntentId:result.folderIntentId,...(result.journalUnconfirmed?{journalUnconfirmed:true}:{})}:{})};
  },
  async fastmailTransferPrepare(input,{signal}={}){
   const config=accounts.get(input?.id);if(!config?.fastmailSource)throw Object.assign(new Error('Wählen Sie eine aktuelle Fastmail-Verbindung.'),{code:'transfer-input'});
   const options=fastmailTransferInput(input,config,input.operation),source=fastmailTransferSource(input.id,config);
   const result=await runCurrentAccount(input.id,'transfer-prepare',config,{...options,transferAccount:source},signal);checkRemovalBinding(input.id,input);return result;
  },
  async fastmailTransferPending(){return fastmail?.transferPending()||[]},
  async fastmailTransferCancel(input){return fastmail.transferCancel(input.intentId,input.intentRevision)},
  async fastmailTransferClarify(input){return fastmail.transferClarify(input.intentId,input.intentRevision,{confirm:input.confirm===true,uids:input.uids})},
  async move(input,{copy=false,signal}={}){
   const config=accounts.get(input?.id);
   if(!config)throw new Error('Verbinden Sie das E-Mail-Konto erneut.');
   requireImap(config);
   if(config.fastmailSource){
    const operation=copy?'copy':'move',options=fastmailTransferInput(input,config,operation),transferAccount=fastmailTransferSource(input.id,config);
    await fastmail.transferPreflight({...options,source:transferAccount});checkRemovalBinding(input.id,input);signal?.throwIfAborted();
    const result=await run({action:operation,config,...options,transferAccount},signal);
    const current=accounts.get(input.id)===config&&connectionRevision(config)===input.connectionRevision&&accountIdentity(config)===input.accountSource&&!config.fastmailNeedsReconnect;
    return current?result:{...result,verificationRequired:true,sourceVerificationRequired:true};
   }
   const mailbox=folderValue(input.folder,config.fastmailSource?255:250),destination=folderValue(input.destination,config.fastmailSource?255:250);
   if(input.source!==folderSource(config,mailbox))throw new Error('Der Serverordner passt nicht zur Nachricht.');
   if(folderSource(config,mailbox)===folderSource(config,destination))throw new Error('Quell- und Zielordner sind gleich.');
   const {validity,uid}=input;
   if(config.fastmailSource)throw new Error('Verschieben und Kopieren auf dem Fastmail-Server sind noch nicht freigegeben. Verwenden Sie vorerst lokale Ordner.');
   if(![validity,uid].every(value=>typeof value==='string'&&/^\d{1,20}$/.test(value)))throw new Error('Ungültige Nachrichtenkennung.');
   const result=await runAccount(copy?'copy':'move',config,{mailbox,destination,validity,uid});
   if(!result.ok){
    const mailFolderUnconfirmed=['copy_unknown','move_unknown','connection'].includes(result.kind);
    throw Object.assign(new Error(readableError(mailFolderUnconfirmed?
     {...result,kind:copy?'copy_unknown':'move_unknown'}:result)),{mailFolderUnconfirmed});
   }
   return {source:folderSource(config,destination),uid:result.uid||null,messageId:result.messageId||null};
  },
  async seen(input,kind='seen'){
   const config=accounts.get(input?.id);
   if(!config)throw new Error('Verbinden Sie das E-Mail-Konto erneut.');
   checkRemovalBinding(input.id,input);
   requireImap(config);
   const mailbox=folderValue(input.folder,config.fastmailSource?255:250);
   if(input.source!==folderSource(config,mailbox))throw new Error('Der Serverordner passt nicht zur Nachricht.');
   const {validity,uids}=input;
   const field=kind==='flagged'?'flagged':'unread';
   if(typeof input[field]!=='boolean'||!Array.isArray(uids)||!uids.length||uids.length>50||(config.fastmailSource?(validity!=='jmap'||uids.some(uid=>typeof uid!=='string'||!/^[_A-Za-z0-9-]{1,700}$/.test(uid))):(typeof validity!=='string'||!/^\d{1,20}$/.test(validity)||uids.some(uid=>typeof uid!=='string'||!/^\d{1,20}$/.test(uid)))))throw new Error('Ungültige Nachrichtenkennung.');
   const result=await withCurrentAccount(input.id,config,async()=>{
    const connection=await accountConnection(config,kind);
    await assertYahooConnection(connection);
    if(accounts.get(input.id)!==config)throw changedConnection();
    checkRemovalBinding(input.id,input);
    const outcome=await run({action:kind,config:connection,mailbox,validity,uids:[...new Set(uids)],[field]:input[field]});
    await assertYahooConnection(connection);return outcome;
   });
   if(!result.ok)throw new Error(readableError(result));
   return {updated:result.updated,missing:result.missing};
  },
  async receive(input,{signal}={}){
   const config=accounts.get(input?.id);
   if(!config)throw changedConnection();
   checkRemovalBinding(input.id,input);
   const known=input.known;
   if(!Array.isArray(known)||known.length>1000||known.some(key=>!messageUid(config,key)))throw new Error('Ungültige Abrufdaten.');
   const mailbox=folderValue(input.folder,config.fastmailSource?255:250);
   if(isPop(config)&&input.folder)throw new Error('POP3 ruft den Posteingang ab.');
   const before=input.before;
   if(before!==undefined&&before!=='start'&&!messageUid(config,before))throw new Error('Ungültige Position für ältere Nachrichten.');
   const result=await withCurrentAccount(input.id,config,async()=>{
    signal?.throwIfAborted();
    const connection=await accountConnection(config,'receive',signal);
    signal?.throwIfAborted();await assertYahooConnection(connection);
    if(accounts.get(input.id)!==config)throw changedConnection();
    checkRemovalBinding(input.id,input);
    const received=await run({action:'receive',config:connection,known,mailbox,syncRead:input.syncRead===true,
     ...(input.syncFlag===true?{syncFlag:true}:{}),...(before!==undefined?{before}:{})},signal);
    signal?.throwIfAborted();await assertYahooConnection(connection);
    checkRemovalBinding(input.id,input);
    return received;
   });
   if(!result.ok){
    const error=new Error(readableError(result));
    if(['auth','certificate','connection','stale','runtime'].includes(result.kind))error.mailReceiveIssue=result.kind;
    throw error;
   }
   return {source:folderSource(config,mailbox),messages:result.messages,skipped:result.skipped,flags:result.flags||[],
    ...(before!==undefined?{olderCursor:result.olderCursor??null}:{})};
  },
  async search(input,{open=false,signal}={}){
   const config=accounts.get(input?.id);
   if(!config)throw new Error('Verbinden Sie das E-Mail-Konto erneut.');
   checkRemovalBinding(input.id,input);
   requireImap(config);
   const mailbox=folderValue(input.folder,config.fastmailSource?255:250);
   const source=folderSource(config,mailbox);
   if(open){
    if(input.source!==source||!messageUid(config,input.uid))
     throw new Error('Ungültige Nachrichtenkennung.');
    if(input.metadataOnly!==undefined&&typeof input.metadataOnly!=='boolean')throw new Error('Ungültige Abrufoption.');
    const result=await runCurrentAccount(input.id,'search-open',config,{mailbox,uid:input.uid,...(input.metadataOnly?{metadataOnly:true}:{})},signal);
    if(!result.ok)throw new Error(readableError(result));
    return {source,messages:result.messages,skipped:result.skipped};
   }
   const exactAddressSearch=['sender','recipient','correspondent'].includes(input.field);
   const term=exactAddressSearch?address(input.term):text(input.term,200);
   const extraTerms=input.extraTerms??[];
   if(!Array.isArray(extraTerms)||extraTerms.length>8||extraTerms.some(entry=>
    !entry||!['all','from','to','cc','bcc','body','subject','recipients'].includes(entry.field)||!text(entry.term,200)))
    throw new Error('Ungültige weitere Suchbegriffe.');
   const extraSearch=extraTerms.map(({field,term})=>({field,term:text(term,200)}));
   const senderAddress=input.senderAddress===undefined?'':address(input.senderAddress);
   const recipientAddress=input.recipientAddress===undefined?'':address(input.recipientAddress);
   const correspondent=input.correspondent===undefined?'':address(input.correspondent);
   const subjectContains=input.subjectContains===undefined?'':text(input.subjectContains,200);
   const importance=input.importance;
   if(importance!==undefined&&!['normal','high','low'].includes(importance))throw new Error('Ungültige Wichtigkeit.');
   const {since,until,readState,flagState,minSizeBytes}=input;
   for(const date of [since,until]){
    if(date===undefined)continue;
    if(typeof date!=='string'||!/^\d{4}-\d{2}-\d{2}$/.test(date)||date.startsWith('0000')||
     !Number.isFinite(Date.parse(date))||new Date(date).toISOString().slice(0,10)!==date)throw new Error('Ungültiges Suchdatum.');
   }
   if(since&&until&&since>until)throw new Error('Das Enddatum muss am oder nach dem Startdatum liegen.');
   if((readState!==undefined&&!['read','unread'].includes(readState))||
    (flagState!==undefined&&!['flagged','unflagged'].includes(flagState)))throw new Error('Ungültiger Nachrichtenstatus.');
   if(minSizeBytes!==undefined&&(!Number.isSafeInteger(minSizeBytes)||minSizeBytes<1||minSizeBytes>0xffffffff))throw new Error('Ungültige Mindestgröße.');
   if((!['all','from','to','cc','bcc','subject','body','recipients'].includes(input.field)&&!exactAddressSearch)||
    (!term&&(exactAddressSearch||!(extraSearch.length||senderAddress||recipientAddress||correspondent||subjectContains||since||until||readState||flagState||minSizeBytes||importance))))throw new Error('Geben Sie einen Suchbegriff ein oder wählen Sie einen Filter.');
   const before=input.before;
   if(before!==undefined&&(typeof before!=='string'||!(config.fastmailSource?/^jsearch:v1:[A-Za-z0-9_-]{1,1100}$/:/^\d{1,20}:\d{1,20}$/).test(before)))throw new Error('Ungültige Suchposition.');
   const includeRecipients=input.includeRecipients;
   if(includeRecipients!==undefined&&typeof includeRecipients!=='boolean')throw new Error('Ungültige Trefferoption.');
   const result=await runCurrentAccount(input.id,'search',config,{mailbox,...(config.fastmailSource?{searchConnectionRevision:connectionRevision(config)}:{}),field:input.field,term,...(since?{since}:{}),...(until?{until}:{}),
    ...(readState?{readState}:{}),...(flagState?{flagState}:{}),...(minSizeBytes?{minSizeBytes}:{}),...(before!==undefined?{before}:{}),
    ...(includeRecipients?{includeRecipients:true}:{}),...(extraSearch.length?{extraTerms:extraSearch}:{}),...(senderAddress?{senderAddress}:{}),...(recipientAddress?{recipientAddress}:{}),
    ...(correspondent?{correspondent}:{}),...(subjectContains?{subjectContains}:{}),...(importance?{importance}:{})},signal);
   if(!result.ok){
    const error=new Error(readableError(result));
    if(result.kind==='stale')error.mailSearchStale=true;
    throw error;
   }
   return {source,count:result.count,matches:result.matches,nextCursor:result.nextCursor??null};
  },
  async download(input,{signal}={}){
   const config=accounts.get(input?.id);
   if(!config)throw new Error('Verbinden Sie das E-Mail-Konto erneut.');
   checkRemovalBinding(input.id,input);
   const mailbox=folderValue(input.folder,config.fastmailSource?255:250);
   if((isPop(config)&&input.folder)||input.source!==folderSource(config,mailbox)||!messageUid(config,input.uid))
    throw new Error('Ungültige Nachrichtenkennung.');
   const result=await runCurrentAccount(input.id,'download',config,{mailbox,uid:input.uid},signal);
   if(!result.ok)throw new Error(readableError(result));
   return Buffer.from(result.eml,'base64');
  },
  prepareSmimeReadSource(input){
   if(!input||typeof input.id!=='string'||typeof input.accountSource!=='string'||typeof input.connectionRevision!=='string')throw new Error('Wähle ein aktuell verbundenes eigenes Empfängerkonto.');
   const config=accounts.get(input.id);if(!config)throw new Error('Verbinde das eigene Empfängerkonto erneut.');
   if(mailAddressRequiresUtf8(config.email))throw new Error('Private S/MIME-Freigaben für internationale Postfachnamen sind noch nicht eingerichtet.');
   const check=()=>{if(accounts.get(input.id)!==config)throw changedConnection();checkRemovalBinding(input.id,input);const account=summary(input.id,config);if(account.needsReconnect)throw changedConnection();return account};
   const account=check(),source=Object.freeze({id:account.id,email:account.email,source:account.source,connectionRevision:account.connectionRevision});
   return Object.freeze({source,assertCurrent:()=>{check();return true}});
  },
  async prepareSmime(input,{signal,owner,draftDigest,resourceDigest}={}){
   if([owner,draftDigest,resourceDigest].some(v=>!/^[a-f0-9]{64}$/.test(v||'')))throw new Error('Die manuelle Entwurfsbindung fehlt.');
   if(typeof input?.accountSource!=='string'||typeof input?.connectionRevision!=='string')throw new Error('Öffnen Sie das Absenderkonto erneut.');
   const config=accounts.get(input.id);if(!config)throw new Error('Verbinden Sie das E-Mail-Konto erneut.');
   const check=()=>{if(accounts.get(input.id)!==config)throw changedConnection();checkRemovalBinding(input.id,input);const value=summary(input.id,config);if(config.receiveOnly||value.needsReconnect||['yahoo','fastmail'].includes(value.auth)&&value.sendAuthorized!==true)throw new Error('Das Absenderkonto benötigt eine aktuelle Versandfreigabe.');return value};
   signal?.throwIfAborted();check();const {message}=validatedOutgoingMessage(input);if(eaiMessage(config,message))throw Object.assign(new Error('Signieren und Verschlüsseln internationaler Postfachadressen sind noch nicht freigegeben. Die Nachricht wird nicht ungeschützt gesendet.'),{mailSendRejected:true,smimeSendNotStarted:true,code:'eai-protected-unsupported'});if(config.fastmailSource&&message.requestDeliveryReceipt)throw new Error('Fastmail unterstützt die angeforderte Zustellbestätigung in diesem Signaturprofil nicht. Entferne diese Option.');
   const result=await run({action:'prepare-smime',config:{email:config.email},message},signal);
   signal?.throwIfAborted();const account=check();if(!result.ok||typeof result.eml!=='string'||!/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(result.eml))throw new Error('Die Nachricht konnte nicht sicher vorbereitet werden.');
   const original=Buffer.from(result.eml,'base64');if(!original.length||original.length>8000000)throw new Error('Die vorbereitete Nachricht ist zu groß.');
   const source=Object.freeze({id:account.id,email:account.email,source:account.source,connectionRevision:account.connectionRevision});
   const envelope=Object.freeze({sender:config.email,to:Object.freeze([...message.to]),cc:Object.freeze([...message.cc]),bcc:Object.freeze([...message.bcc])});
   const value=Object.freeze({source,envelope,preview:Object.freeze({subject:message.subject,files:Object.freeze(message.files.map(file=>Object.freeze({name:file.name,size:Buffer.from(file.content,'base64').length})))}),messageId:result.id,sentDate:result.sentDate,get originalBytes(){return Buffer.from(original)},assertCurrent:()=>{check();return true}});
   const mailbox=!config.fastmailSource&&!isPop(config)&&input.sentFolder?folderValue(input.sentFolder):null;if(mailbox?.toUpperCase()==='INBOX')throw new Error('Wählen Sie einen anderen Ordner für gesendete Nachrichten.');
   privatePreparedSmime.set(value,{accounts,config,check,owner,draftDigest,resourceDigest,source,envelope,message,mailbox,snapshot:createSmimeMimeSnapshot(original,{expectedSender:config.email.toLowerCase()}),messageId:result.id,sentDate:result.sentDate,consumed:false});return value;
  },
  async sendSigned(prepared,authorization,dispatchClaim,{signal}={}){
   let dispatched=false;try{
   const record=privatePreparedSmime.get(prepared);if(!record||record.accounts!==accounts||record.consumed)throw new Error('Dieser signierte Versandauftrag ist nicht verfügbar.');record.consumed=true;
   const native=consumeNativeSendGrant(authorization),request=native.request;record.check();signal?.throwIfAborted();
   const snapshot=record.snapshot,envelopeJSON=JSON.stringify(record.envelope),envelopeDigest=signingDigest(envelopeJSON),sourceDigest=signingDigest(JSON.stringify(record.source));
   if(request.accountID!==record.source.id||request.accountSource!==record.source.source||request.mailbox!==record.source.email.toLowerCase()||request.pairedOwner!==record.owner||request.draftDigest!==record.draftDigest||request.mimeDigest!==snapshot.rawSha256||request.entityDigest!==snapshot.entitySha256||request.envelopeDigest!==envelopeDigest||request.envelopeJSON!==envelopeJSON)throw new Error('Die native Signaturfreigabe passt nicht zu diesem Entwurf.');
   const entity=Buffer.from('Content-Type: application/pkcs7-mime; smime-type=signed-data\r\nContent-Transfer-Encoding: base64\r\n\r\n'+native.cms.toString('base64').match(/.{1,76}/g).join('\r\n')+'\r\n');
   const sealed=snapshot.attachSealedEntity(entity,{kind:'opaque-signed'}),identityDigest=signingDigest(JSON.stringify([native.identityID,native.identityGeneration,native.fingerprint,native.nativeGeneration,native.registryRevision]));
   await consumeSignDispatchClaim(dispatchClaim,{owner:record.owner,resource:record.resourceDigest,sourceDigest,draftDigest:record.draftDigest,mimeDigest:snapshot.rawSha256,envelopeDigest,wireDigest:sealed.wireSha256,identityDigest});
   native.assertCurrent();const connection=await accountConnection(record.config,'send',signal);native.assertCurrent();await assertYahooConnection(connection);native.assertCurrent();record.check();signal?.throwIfAborted();
   const payload={wireBase64:sealed.wireBytes.toString('base64'),wireSha256:sealed.wireSha256,sender:record.source.email,recipients:[...new Set([...record.envelope.to,...record.envelope.cc,...record.envelope.bcc])],messageId:record.messageId,sentDate:record.sentDate,requestDeliveryReceipt:record.message.requestDeliveryReceipt===true};
   dispatched=true;const outcome=await run({action:'send-sealed',config:connection,sealed:payload});
   if(!outcome.ok){const error=new Error(readableError(outcome));if(outcome.stage==='smtp'&&['recipient','auth','certificate','starttls','scope','smtputf8','eai_protected_unsupported'].includes(outcome.kind))error.mailSendRejected=true;throw error}
   let sentCopy,googleReconnectRequired=false;if(record.mailbox){try{native.assertCurrent();record.check();const copyConnection=await accountConnection(record.config,'archive-sent');native.assertCurrent();await assertYahooConnection(copyConnection);native.assertCurrent();record.check();const copy=await run({action:'archive-sent',config:copyConnection,mailbox:record.mailbox,messageId:record.messageId,sentDate:record.sentDate,sentWireBase64:payload.wireBase64,sentWireSha256:payload.wireSha256});native.assertCurrent();sentCopy=copy.ok?'saved':'unconfirmed'}catch(error){sentCopy='unconfirmed';googleReconnectRequired=error.mailReceiveIssue==='google-reconnect'}}
   return {email:record.source.email,messageId:outcome.id,refused:outcome.refused,...(record.message.senderName?{senderName:record.message.senderName}:{}),...(record.message.replyTo?{replyTo:record.message.replyTo}:{}),...(outcome.deliveryReceipt?{deliveryReceipt:outcome.deliveryReceipt}:{}),...(outcome.providerAccepted?{providerAccepted:true}:{}),...(outcome.sentCopy?{sentCopy:outcome.sentCopy}:{}),...(sentCopy?{sentCopy}:{}),...(googleReconnectRequired?{googleReconnectRequired:true}:{})};
   }catch(error){if(!dispatched)error.smimeSendNotStarted=true;throw error}
  },
  async sendEncrypted(prepared,authorization,dispatchClaim,{signal}={}){
   let dispatched=false,native;try{
   const record=privatePreparedSmime.get(prepared);if(!record||record.accounts!==accounts||record.consumed)throw new Error('Dieser verschlüsselte Versandauftrag ist nicht verfügbar.');record.consumed=true;
   native=consumeEncryptionSendGrant(authorization);const request=native.request;record.check();signal?.throwIfAborted();
   const snapshot=record.snapshot,envelopeJSON=JSON.stringify(record.envelope),envelopeDigest=signingDigest(envelopeJSON),sourceDigest=signingDigest(JSON.stringify(record.source));
   if(request.accountID!==record.source.id||request.accountSource!==record.source.source||request.mailbox!==record.source.email.toLowerCase()||request.pairedOwner!==record.owner||request.draftDigest!==record.draftDigest||request.mimeDigest!==snapshot.rawSha256||request.entityDigest!==snapshot.entitySha256||request.envelopeDigest!==envelopeDigest||request.envelopeJSON!==envelopeJSON)throw new Error('Die native Verschlüsselungsfreigabe passt nicht zu diesem Entwurf.');
   if(!/^[a-f0-9]{64}$/.test(native.protectionDigest||''))throw new Error('Die native Verschlüsselungsquittung fehlt.');
   const sealed=snapshot.attachSealedEntity(protectionMime.encryptedEntity(native.cms),{kind:'encrypted'}),identityDigest=native.protectionDigest;
   await consumeSignDispatchClaim(dispatchClaim,{owner:record.owner,resource:record.resourceDigest,sourceDigest,draftDigest:record.draftDigest,mimeDigest:snapshot.rawSha256,envelopeDigest,wireDigest:sealed.wireSha256,identityDigest});
   await native.assertCurrent();const connection=await accountConnection(record.config,'send',signal);await native.assertCurrent();await assertYahooConnection(connection);await native.assertCurrent();record.check();signal?.throwIfAborted();
   const payload={wireBase64:sealed.wireBytes.toString('base64'),wireSha256:sealed.wireSha256,sender:record.source.email,recipients:[...new Set([...record.envelope.to,...record.envelope.cc,...record.envelope.bcc])],messageId:record.messageId,sentDate:record.sentDate,requestDeliveryReceipt:record.message.requestDeliveryReceipt===true};
   dispatched=true;const outcome=await run({action:'send-sealed',config:connection,sealed:payload});
   if(!outcome.ok){const error=new Error(readableError(outcome));if(outcome.stage==='smtp'&&['recipient','auth','certificate','starttls','scope','smtputf8','eai_protected_unsupported'].includes(outcome.kind))error.mailSendRejected=true;throw error}
   let sentCopy,googleReconnectRequired=false;if(record.mailbox){try{await native.assertCurrent();record.check();const copyConnection=await accountConnection(record.config,'archive-sent');await native.assertCurrent();await assertYahooConnection(copyConnection);await native.assertCurrent();record.check();const copy=await run({action:'archive-sent',config:copyConnection,mailbox:record.mailbox,messageId:record.messageId,sentDate:record.sentDate,sentWireBase64:payload.wireBase64,sentWireSha256:payload.wireSha256});await native.assertCurrent();sentCopy=copy.ok?'saved':'unconfirmed'}catch(error){sentCopy='unconfirmed';googleReconnectRequired=error.mailReceiveIssue==='google-reconnect'}}
   return {email:record.source.email,messageId:outcome.id,refused:outcome.refused,...(record.message.senderName?{senderName:record.message.senderName}:{}),...(record.message.replyTo?{replyTo:record.message.replyTo}:{}),...(outcome.deliveryReceipt?{deliveryReceipt:outcome.deliveryReceipt}:{}),...(outcome.providerAccepted?{providerAccepted:true}:{}),...(outcome.sentCopy?{sentCopy:outcome.sentCopy}:{}),...(sentCopy?{sentCopy}:{}),...(googleReconnectRequired?{googleReconnectRequired:true}:{})};
   }catch(error){if(!dispatched)error.smimeSendNotStarted=true;throw error}finally{if(native)try{await native.finish()}catch{}}
  },
  async send(input){
   const config=accounts.get(input?.id);
   if(!config)throw new Error('Verbinden Sie das E-Mail-Konto erneut.');
   const checkSender=()=>{
    if(config.receiveOnly)throw Object.assign(new Error('Dieses Konto ist nur zum Empfangen eingerichtet. Aktivieren Sie den Versand zuerst ausdrücklich.'),{mailSendRejected:true,code:'receive-only'});
    try{if(accounts.get(input.id)!==config)throw changedConnection();checkRemovalBinding(input.id,input)}
    catch(error){error.mailSendRejected=true;throw error}
   };
   checkSender();
   const mailbox=!config.fastmailSource&&!isPop(config)&&input.sentFolder?folderValue(input.sentFolder):null;
   if(mailbox?.toUpperCase()==='INBOX')throw new Error('Wählen Sie einen anderen Ordner für gesendete Nachrichten.');
   const {message,senderName,replyTo}=validatedOutgoingMessage(input);
   if((config.fastmailSource||config.yahooSource||config.googleKey||config.googleGrant)&&eaiMessage(config,message))throw Object.assign(new Error('Internationale Adressen sind für diesen Anbieter-Anmeldeweg noch nicht freigegeben.'),{mailSendRejected:true,code:'eai-provider-unsupported'});
   const connection=await accountConnection(config,'send');
   try{await assertYahooConnection(connection)}catch(error){error.mailSendRejected=true;throw error}
   checkSender();
   const outcome=await run({action:'send',config:connection,message,...(mailbox?{captureSentWire:true}:{})});
   if(!outcome.ok){
    const error=new Error(readableError(outcome));
    if(outcome.stage==='smtp'&&['recipient','auth','certificate','starttls','scope','smtputf8','eai_protected_unsupported'].includes(outcome.kind))error.mailSendRejected=true;
    throw error;
   }
   let sentCopy,googleReconnectRequired=false;
   if(mailbox){
    try{
     checkSender();
     const copyConnection=await accountConnection(config,'archive-sent');
     await assertYahooConnection(copyConnection);checkSender();
     const result=await run({action:'archive-sent',config:copyConnection,message,mailbox,messageId:outcome.id,sentDate:outcome.sentDate,
      sentWireBase64:outcome.sentWireBase64,sentWireSha256:outcome.sentWireSha256});
     sentCopy=result.ok?'saved':'unconfirmed';
    }catch(error){
     sentCopy='unconfirmed';
     googleReconnectRequired=error.mailReceiveIssue==='google-reconnect';
    }
   }
   return {email:config.email,messageId:outcome.id,refused:outcome.refused,
    ...(outcome.fastmailStatusId?{fastmailStatusId:outcome.fastmailStatusId,providerAccepted:outcome.providerAccepted,sentCopy:outcome.sentCopy,...(outcome.fastmailStatusUnconfirmed?{fastmailStatusUnconfirmed:true}:{})}:{}),
    ...(outcome.deliveryReceipt?{deliveryReceipt:outcome.deliveryReceipt}:{}),
    ...(senderName?{senderName}:{}),...(replyTo?{replyTo}:{}),...(sentCopy?{sentCopy}:{}),
    ...(googleReconnectRequired?{googleReconnectRequired:true}:{})};
  }
 };
}
