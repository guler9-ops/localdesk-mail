// Isolated verification engine; not yet wired to product UI or generic API.
import {spawn} from 'node:child_process';
import {createHash} from 'node:crypto';
import {mkdtemp,open,lstat,readFile,rm} from 'node:fs/promises';
import {constants} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
const failure=code=>Object.assign(new Error('Die S/MIME-Prüfung konnte nicht abgeschlossen werden.'),{code});
const abort=()=>Object.assign(new Error('Prüfung abgebrochen.'),{name:'AbortError'});
const mailbox=value=>typeof value==='string'&&value.length<=254&&/^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?\.[A-Za-z0-9-]+$/.test(value)?value.toLowerCase():null;
export function createSmimeVerifier({engine='/usr/bin/openssl',maximumBytes=20_000_000}={}){
 if(!['/usr/bin/openssl','/opt/homebrew/opt/openssl@3/bin/openssl'].includes(engine)||!Number.isInteger(maximumBytes)||maximumBytes<1||maximumBytes>20_000_000)throw failure('configuration');
 function execute(args,input,signal){
  signal?.throwIfAborted();
  return new Promise((resolve,reject)=>{
   let child,settled=false,output=[],length=0,stderrLength=0;
   const finish=(error,value)=>{if(settled)return;settled=true;clearTimeout(timer);signal?.removeEventListener('abort',cancel);error?reject(error):resolve(value)};
   const cancel=()=>{child?.kill('SIGKILL');finish(abort())};
   const timer=setTimeout(()=>{child?.kill('SIGKILL');finish(failure('timeout'))},10000);timer.unref?.();
   try{child=spawn(engine,args,{stdio:['pipe','pipe','pipe'],env:{PATH:'/usr/bin:/bin',LC_ALL:'C',OPENSSL_CONF:'/dev/null'}})}catch{finish(failure('engine-unavailable'));return}
   child.once('error',()=>finish(failure('engine-unavailable')));
   child.stdout.on('data',data=>{length+=data.length;if(length>maximumBytes){child.kill('SIGKILL');finish(failure('output-limit'))}else output.push(data)});
   child.stderr.on('data',data=>{stderrLength+=data.length;if(stderrLength>64000){child.kill('SIGKILL');finish(failure('engine-output-limit'))}});
   child.stdin.on('error',()=>{});
   child.once('close',code=>finish(null,{ok:code===0,bytes:code===0?Buffer.concat(output):null}));
   signal?.addEventListener('abort',cancel,{once:true});if(signal?.aborted){cancel();return}child.stdin.end(input);
  });
 }
 return Object.freeze({async verify({message,expectedSender,trustAnchorsPem=null,signal}={}){
  if(!(message instanceof Uint8Array)||message.length<1||message.length>maximumBytes||!mailbox(expectedSender)||trustAnchorsPem!==null&&(typeof trustAnchorsPem!=='string'||Buffer.byteLength(trustAnchorsPem)>256000||!trustAnchorsPem.includes('-----BEGIN CERTIFICATE-----')))throw failure('input');
  signal?.throwIfAborted();const bytes=Buffer.from(message),inputDigest=createHash('sha256').update(bytes).digest('hex'),directory=await mkdtemp(join(tmpdir(),'outlook-smime-verify-'));
  try{
   const signer=join(directory,'signer.pem');const handle=await open(signer,'wx',0o600);await handle.close();
   const verified=await execute(['cms','-verify','-binary','-noverify','-signer',signer],bytes,signal);
   if(!verified.ok)return {inputDigest,claimedSender:mailbox(expectedSender),integrity:'unverified',reason:'invalid-or-unsupported',chain:'not-checked',mailboxMatches:false,revocation:'not-checked',content:null};
   const info=await lstat(signer);if(!info.isFile()||info.isSymbolicLink()||info.nlink!==1||info.size>256000||process.getuid&&info.uid!==process.getuid())throw failure('signer-output');
   const file=await open(signer,constants.O_RDONLY|constants.O_NOFOLLOW);let pem;try{pem=await file.readFile('utf8')}finally{await file.close()}
   const certs=pem.match(/-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----/g)||[];
   // Multiple signers need an explicit presentation/identity policy; no first-signer shortcut.
   if(certs.length!==1)return {inputDigest,claimedSender:mailbox(expectedSender),integrity:'verified',chain:'not-checked',mailboxMatches:false,revocation:'not-checked',reason:'multiple-or-missing-signers',content:verified.bytes};
   const emails=await execute(['x509','-email','-noout'],Buffer.from(certs[0]),signal);
   const signerEmails=emails.ok?[...new Set(emails.bytes.toString('utf8').split(/\r?\n/).map(mailbox).filter(Boolean))]:[];
   let chain='unconfigured';
   if(trustAnchorsPem!==null){
    const ca=join(directory,'anchors.pem');const caFile=await open(ca,'wx',0o600);try{await caFile.writeFile(trustAnchorsPem)}finally{await caFile.close()}
    const trusted=await execute(['cms','-verify','-binary','-CAfile',ca,'-CApath',directory,'-purpose','smimesign'],bytes,signal);
    chain=trusted.ok&&trusted.bytes.equals(verified.bytes)?'verified':'unverified';
   }
   signal?.throwIfAborted();
   return {inputDigest,claimedSender:mailbox(expectedSender),integrity:'verified',chain,mailboxMatches:signerEmails.includes(mailbox(expectedSender)),signerEmails,revocation:'not-checked',algorithmPolicy:'not-evaluated',outerHeadersProtected:false,content:verified.bytes};
  }finally{await rm(directory,{recursive:true,force:true})}
 }});
}
