import {spawn} from 'node:child_process';
import {fileURLToPath} from 'node:url';
import {createHash} from 'node:crypto';
import {publicDiscoveryDomain} from './DavDiscoveryDns.mjs';
const fail=(message,code='sieve-inspect')=>Object.assign(new Error(message),{code});
const plain=value=>!!value&&typeof value==='object'&&!Array.isArray(value)&&Object.getPrototypeOf(value)===Object.prototype;
const exact=(value,keys)=>plain(value)&&Object.keys(value).every(key=>keys.includes(key));
const digest=value=>typeof value==='string'&&/^[a-f0-9]{64}$/.test(value);
const hash=value=>createHash('sha256').update(value).digest('hex');
export function manageSieveInspector({spawnProcess=spawn,python=process.env.OUTLOOK_PYTHON||'python3',timeout=18000,authorizeTarget}={}){
 return async(input,{signal}={})=>{
  if(!exact(input,['address','host','port','username','password','viewRevision','targetTicket'])||typeof input.address!=='string'||input.address.length>254||/[\x00-\x20\x7f]/.test(input.address)||input.address.split('@').length!==2||!input.address.split('@')[0]||!publicDiscoveryDomain(input.address.split('@')[1])||!digest(input.viewRevision))throw fail('Prüfen Sie die E-Mail-Adresse.','sieve-settings');
  const host=publicDiscoveryDomain(input.host);
  if(!host||host!==input.host||!Number.isInteger(input.port)||input.port<1||input.port>65535||['username','password'].some(key=>typeof input[key]!=='string'||!input[key]||Buffer.byteLength(input[key])>4096||input[key].includes('\0')))throw fail('Prüfen Sie Filterserver und separate Anmeldedaten.','sieve-settings');
  if(signal?.aborted)throw Object.assign(fail('Filterprüfung abgebrochen.'),{name:'AbortError'});
  if(typeof authorizeTarget!=='function')throw fail('Die Filterserver-Auswahl ist nicht bestätigt.','sieve-target');
  const target=authorizeTarget(input);if(!target||target.host!==host||target.port!==input.port)throw fail('Die Filterserver-Auswahl wurde geändert.','sieve-target');
  const binding=Object.freeze({address:input.address,host,port:input.port,viewRevision:input.viewRevision});
  const request=JSON.stringify({action:'inventory',config:{host,port:input.port,username:input.username,password:input.password}});
  return new Promise((resolve,reject)=>{
   let child,chunks=[],size=0,settled=false,reason=null,timer,escalation;
   const finish=(error,value)=>{if(settled)return;settled=true;clearTimeout(timer);clearTimeout(escalation);signal?.removeEventListener('abort',abort);chunks=[];error?reject(error):resolve(value)};
   const stop=error=>{if(reason||settled)return;reason=error;chunks=[];try{child?.kill()}catch{}escalation=setTimeout(()=>{try{child?.kill('SIGKILL')}catch{}finish(reason)},250)};
   const abort=()=>stop(Object.assign(fail('Filterprüfung abgebrochen.'),{name:'AbortError'}));
   try{child=spawnProcess(python,['-B',fileURLToPath(new URL('./Outlook-ManageSieve.py',import.meta.url))],{stdio:['pipe','pipe','ignore']})}catch{return finish(fail('Python 3 ist für die Filterprüfung nicht verfügbar.','sieve-runtime'))}
   signal?.addEventListener('abort',abort,{once:true});if(signal?.aborted)abort();
   timer=setTimeout(()=>stop(fail('Die Filterprüfung hat zu lange gedauert.','sieve-timeout')),timeout);
   child.on('error',()=>finish(reason||fail('Python 3 ist für die Filterprüfung nicht verfügbar.','sieve-runtime')));
   child.stdout.on('data',data=>{if(reason||settled)return;const bytes=Buffer.from(data);size+=bytes.length;if(size>16_000_000)return stop(fail('Die Filterliste ist zu groß.','sieve-limit'));chunks.push(bytes)});
   child.stdin.on('error',()=>{});
   child.on('close',code=>{
    if(reason)return finish(reason);if(code!==0)return finish(fail('Der Filterserver konnte nicht geprüft werden.'));
    try{
     const raw=Buffer.concat(chunks);if(raw.subarray(0,3).equals(Buffer.from([239,187,191])))throw fail('Ungültige Filterserver-Antwort.');
     const value=JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(raw));
     if(value?.ok!==true)throw fail('Die Filterprüfung ist fehlgeschlagen: '+({tls:'Das Serverzertifikat ist nicht gültig.','tls-required':'Der Server bietet kein sicheres STARTTLS an.',sasl:'Der Server bietet kein unterstütztes Anmeldeverfahren an.',rejected:'Der Server hat die Prüfung oder Anmeldung abgelehnt.',changed:'Die Filter wurden während der Prüfung verändert. Bitte erneut lesen.',timeout:'Die Prüfung hat zu lange gedauert.',limit:'Die Filter sind für diese Prüfung zu groß.'}[value?.error]||'Prüfen Sie Serverdaten und separate Anmeldedaten.'),'sieve-'+(typeof value?.error==='string'&&/^[a-z-]{1,32}$/.test(value.error)?value.error:'inspect'));
     if(!exact(value,['ok','server','tlsVerified','authentication','capabilities','scripts','active','inventoryFingerprint','atomicSnapshot'])||!exact(value.server,['host','port'])||value.server.host!==host||value.server.port!==input.port||value.tlsVerified!==true||value.authentication!=='PLAIN'||value.atomicSnapshot!==false||!plain(value.capabilities)||Object.keys(value.capabilities).length>100||Object.entries(value.capabilities).some(([key,item])=>key.length>64||item!==null&&(typeof item!=='string'||item.length>4096))||!Array.isArray(value.scripts)||value.scripts.length>100||!digest(value.inventoryFingerprint))throw fail('Ungültige Filterserver-Antwort.');
     let bytes=0;const names=new Set(),summary=[];
     for(const row of value.scripts){if(!exact(row,['name','active','bytesBase64','sha256','byteLength'])||typeof row.name!=='string'||!row.name||Buffer.byteLength(row.name)>1024||names.has(row.name)||typeof row.active!=='boolean'||typeof row.bytesBase64!=='string'||row.bytesBase64.length>1_333_336||!Number.isInteger(row.byteLength)||row.byteLength<0||row.byteLength>1_000_000||!digest(row.sha256))throw fail('Ungültige Filterserver-Antwort.');names.add(row.name);const data=Buffer.from(row.bytesBase64,'base64');bytes+=data.length;if(data.length!==row.byteLength||data.toString('base64')!==row.bytesBase64||hash(data)!==row.sha256||bytes>8_000_000)throw fail('Ungültige Filterserver-Antwort.');summary.push({name:row.name,active:row.active,sha256:row.sha256})}
     const active=value.scripts.filter(row=>row.active);if(active.length>1||active.length===0&&value.active!==null||active.length===1&&(!exact(value.active,['name','sha256'])||value.active.name!==active[0].name||value.active.sha256!==active[0].sha256))throw fail('Ungültige aktive Filteridentität.');
     // Fingerprint is verified from bytes/names before exposing the observation.
     summary.sort((a,b)=>Buffer.compare(Buffer.from(a.name),Buffer.from(b.name)));if(hash(JSON.stringify(summary))!==value.inventoryFingerprint)throw fail('Ungültiger Filterfingerprint.');
     if(signal?.aborted)return abort();finish(null,{binding,inventory:value});
    }catch(error){finish(error)}
   });
   if(!reason)child.stdin.end(request);else child.stdin.end();
  });
 };
}
