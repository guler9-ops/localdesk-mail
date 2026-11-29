import {Resolver} from 'node:dns/promises';
import {createHash} from 'node:crypto';
import {createMailMimeEnvelopeTools} from './MailMimeEnvelope.mjs';
import {createMailListHeaderTools} from './MailListHeaders.mjs';
import {oneClickHttpsUri} from './MailOneClickHttp.mjs';
const mime=createMailMimeEnvelopeTools(),lists=createMailListHeaderTools({canonicalAddress:()=>{throw Error('Mailto wird in diesem Prüfpfad nicht ausgeführt.')}});
const fail=(code,message)=>Object.assign(Error(message),{code,status:code==='unsubscribe-dns'?503:['unsubscribe-stale','unsubscribe-time'].includes(code)?409:422});
const hash=bytes=>createHash('sha256').update(bytes).digest('hex');
let vendorLoading;
const vendor=()=>vendorLoading??=import('./MailDkimVendor.mjs');
export function inspectOneClickOriginal(value){
 if(!(value instanceof Uint8Array)||!value.byteLength||value.byteLength>20_000_000)throw fail('unsubscribe-original','Für Ein-Klick wird das vollständige gespeicherte Original bis20MB benötigt.');
 const bytes=Buffer.from(value),{headerFields}=mime.scanMailMimeEnvelope(bytes);
 const matching=name=>headerFields.filter(row=>row.name.toLowerCase()===name),unsubscribe=matching('list-unsubscribe'),post=matching('list-unsubscribe-post');
 if(unsubscribe.length!==1||post.length!==1||post[0].value!=='List-Unsubscribe=One-Click')throw fail('unsubscribe-fields','Genau ein eindeutiges List-Unsubscribe und List-Unsubscribe-Post mit Ein-Klick-Wert sind erforderlich.');
 const targets=lists.urls(unsubscribe[0].value).filter(value=>/^https:/i.test(value));if(targets.length!==1)throw fail('unsubscribe-fields','Das Original muss genau ein eindeutiges HTTPS-Abmeldeziel enthalten.');
 const url=oneClickHttpsUri(targets[0]),signatures=matching('dkim-signature');
 if(!signatures.length||signatures.length>8)throw fail('unsubscribe-signatures','Die DKIM-Signaturen fehlen oder überschreiten die sichere Prüfgrenze.');
 return {bytes,digest:hash(bytes),uri:targets[0],host:url.hostname};
}
function current(assertCurrent,signal){signal?.throwIfAborted();if(typeof assertCurrent!=='function'||assertCurrent()!==true)throw fail('unsubscribe-stale','Die ursprüngliche Nachricht oder Quellenfreigabe wurde geändert.');}
// Cryptographic validity, canonicalization, header selection and key syntax are
// implemented by the unchanged locked upstream verifier, not by this policy.
export function createMailOneClickVerifier({clock=Date.now,resolverFactory=()=>new Resolver({timeout:2000,tries:1})}={}){
 return Object.freeze({async verify(bytes,{assertCurrent,signal}={}){
  const inspected=inspectOneClickOriginal(bytes),started=clock();current(assertCurrent,signal);const resolver=resolverFactory(),cache=new Map(),cancel=()=>resolver.cancel();signal?.addEventListener('abort',cancel,{once:true});let dnsFailure=false;
  try{
   const {dkimVerify}=await vendor();current(assertCurrent,signal);
   const results=await dkimVerify(inspected.bytes,{strict:true,rejectRsaSha1:true,minBitLength:1024,curTime:new Date(started),resolver:async(name,type)=>{
    current(assertCurrent,signal);
    if(type!=='TXT'||typeof name!=='string'||name.length>253||!name.toLowerCase().includes('._domainkey.')||name.split('.').some(label=>!label.length||label.length>63||!/^[a-z0-9_-]+$/i.test(label)))throw fail('unsubscribe-dns','Ungültige DKIM-Schlüsselabfrage.');
    const key=name.toLowerCase();if(cache.has(key))return cache.get(key);if(cache.size>=8)throw fail('unsubscribe-dns','Zu viele unterschiedliche DKIM-Schlüsselabfragen.');
    const lookup=(async()=>{let rows;try{rows=await resolver.resolveTxt(name)}catch{dnsFailure=true;throw fail('unsubscribe-dns','Der DKIM-Schlüssel ist nicht eindeutig erreichbar.')}current(assertCurrent,signal);
     if(!Array.isArray(rows)||!rows.length||rows.length>16||rows.some(row=>!Array.isArray(row)||!row.length||row.length>64||row.some(part=>typeof part!=='string'||Buffer.byteLength(part)>255))||Buffer.byteLength(JSON.stringify(rows))>65536)throw fail('unsubscribe-dns','Die DKIM-Schlüsselantwort ist ungültig oder zu groß.');return rows})();cache.set(key,lookup);return lookup;
   }});
   current(assertCurrent,signal);const now=clock();if(now<started)throw fail('unsubscribe-time','Die Gerätezeit wurde während der Prüfung geändert.');
   const proof=results.results.find(row=>{
    if(row.status?.result!=='pass'||row.signatureTimeValid!==true||!['rsa-sha256','ed25519-sha256'].includes(row.algo))return false;
    const fields=(row.signingHeaders?.headers||[]).map(line=>line.match(/^([^:\r\n]+):/)?.[1]?.toLowerCase());
    if(fields.filter(name=>name==='list-unsubscribe').length!==1||fields.filter(name=>name==='list-unsubscribe-post').length!==1)return false;
    const names=(row.signingHeaders?.keys||'').split(':').map(name=>name.trim().toLowerCase());if(!names.includes('list-unsubscribe')||!names.includes('list-unsubscribe-post'))return false;
    // An l= prefix must not turn a partial/changed body into full-body proof.
    if(row.canonBodyLengthLimited&&(!Number.isSafeInteger(row.canonBodyLengthTotal)||row.canonBodyLength!==row.canonBodyLengthTotal))return false;
    if(row.signTime&&(!Number.isFinite(Date.parse(row.signTime))||Date.parse(row.signTime)>now))return false;
    if(row.expiresAfter&&(!Number.isFinite(Date.parse(row.expiresAfter))||Date.parse(row.expiresAfter)<=now))return false;
    return true;
   });
   if(!proof)throw fail(dnsFailure?'unsubscribe-dns':'unsubscribe-dkim',dnsFailure?'Die DKIM-Prüfung konnte wegen fehlender Schlüsselantwort nicht bestätigt werden.':'Keine gültige gemeinsame DKIM-Signatur bestätigt beide Abmeldefelder und den vollständigen Body. Die manuellen Wege bleiben möglich.');
   const parts=(proof.format||'simple/simple').split('/');
   return Object.freeze({originalDigest:inspected.digest,uri:inspected.uri,host:inspected.host,signerDomain:proof.signingDomain,selector:proof.selector,algorithm:proof.algo,canonicalization:parts[0]+'/'+(parts[1]||'simple'),signatureDigest:hash(Buffer.from(proof.signature,'base64')),expiresAt:proof.expiresAfter?Date.parse(proof.expiresAfter):null});
  }finally{signal?.removeEventListener('abort',cancel);resolver.cancel()}
 }});
}
