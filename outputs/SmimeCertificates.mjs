// Isolated public-certificate inspection. No trust-store or private-key operations.
import {X509Certificate,createHash} from 'node:crypto';
const fail=code=>Object.assign(new Error('Die öffentliche Zertifikatsdatei ist ungültig oder wird noch nicht unterstützt.'),{code});
const mailbox=value=>typeof value==='string'&&value.length<=254&&/^[-A-Za-z0-9.!#$%&'*+/=?^_`{|}~]+@[A-Za-z0-9.-]+\.[A-Za-z0-9-]+$/.test(value)?value.toLowerCase():null;
export function inspectSmimeCertificates(pem,{expectedMailbox=null,now=Date.now()}={}){
 if(typeof pem!=='string'||Buffer.byteLength(pem)>256000||!Number.isFinite(now)||expectedMailbox!==null&&!mailbox(expectedMailbox))throw fail('input');
 const blocks=pem.match(/-----BEGIN CERTIFICATE-----\r?\n[A-Za-z0-9+/=\r\n]+\r?\n-----END CERTIFICATE-----/g)||[];
 if(!blocks.length||blocks.length>32||pem.replace(/-----BEGIN CERTIFICATE-----\r?\n[A-Za-z0-9+/=\r\n]+\r?\n-----END CERTIFICATE-----/g,'').trim()!=='')throw fail('public-certificates-only');
 const seen=new Set(),result=[];
 for(const block of blocks){
  const encoded=block.replace('-----BEGIN CERTIFICATE-----','').replace('-----END CERTIFICATE-----','').replace(/[\r\n]/g,''),der=Buffer.from(encoded,'base64');
  if(!der.length||der.length>64000||der.toString('base64')!==encoded)throw fail('encoding');
  let cert;try{cert=new X509Certificate(der)}catch{throw fail('certificate')}
  if(!cert.raw.equals(der))throw fail('trailing-data');
  const fingerprint=createHash('sha256').update(cert.raw).digest('hex');if(seen.has(fingerprint))throw fail('duplicate');seen.add(fingerprint);
  const from=Date.parse(cert.validFrom),to=Date.parse(cert.validTo);if(!Number.isFinite(from)||!Number.isFinite(to)||to<from)throw fail('validity');
  const email=mailbox(expectedMailbox),sanMatch=email?cert.checkEmail(email,{subject:'never'})!==undefined:false,subjectMatch=email&&!sanMatch?cert.checkEmail(email,{subject:'always'})!==undefined:false;
  const details=cert.publicKey.asymmetricKeyDetails||{},key=Object.freeze({type:cert.publicKey.asymmetricKeyType||'unknown',...(Number.isInteger(details.modulusLength)?{modulusLength:details.modulusLength}:{}),...(typeof details.namedCurve==='string'?{namedCurve:details.namedCurve}:{})});
  result.push(Object.freeze({fingerprintSha256:fingerprint,pem:cert.toString(),subject:cert.subject,issuer:cert.issuer,serialNumber:cert.serialNumber,certificateAuthority:cert.ca===true,validFrom:new Date(from).toISOString(),validTo:new Date(to).toISOString(),timeStatus:now<from?'not-yet-valid':now>to?'expired':'within-validity',extendedKeyUsage:Object.freeze([...(cert.keyUsage||[])]),expectedMailbox:email,mailboxMatch:expectedMailbox===null?'not-requested':sanMatch?'subject-alternative-name':subjectMatch?'subject-email':'mismatch',publicKey:key,chain:'not-checked',revocation:'not-checked',trust:'not-granted',privateKey:'not-present'}));
 }
 return Object.freeze(result);
}

export function describeSmimePublicConfiguration(config,{now=Date.now()}={}){
 const describe=(pem,mailbox=null)=>{const cert=inspectSmimeCertificates(pem,{expectedMailbox:mailbox,now})[0];return {fingerprintSha256:cert.fingerprintSha256,subject:cert.subject,issuer:cert.issuer,validFrom:cert.validFrom,validTo:cert.validTo,timeStatus:cert.timeStatus,certificateAuthority:cert.certificateAuthority,...(mailbox?{mailbox:cert.expectedMailbox,mailboxMatch:cert.mailboxMatch}:{})}};
 return {anchors:config.anchors.map(pem=>describe(pem)),recipients:config.recipients.map(row=>describe(row.pem,row.mailbox))};
}
