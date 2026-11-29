// Explicit owned eight-lane fixture. No production admission or GUI claim.
import {sealNativeProtectionLaneFDs} from './NativeProtectionFDs.mjs';
const flags=sealNativeProtectionLaneFDs();if(Object.values(flags.after).some(flag=>!(flag&1)))throw Error('Unsealed own lane');
const {mailManager}=await import('../../outputs/Outlook-Mail.mjs');
const {createNativeIdentityAccountChannel}=await import('../../outputs/NativeIdentityAccountChannel.mjs');
const {openNativeProtectionClient,privateProtectionReceipt,consumeEncryptionSendGrant,isNativeProtectionClient}=await import('./NativeProtectionClient.mjs');
const {createSmimeMimeSnapshot}=await import('../../outputs/SmimeMimeSnapshot.mjs');
const {scanMailMimeEnvelope,classifySmimeEnvelope}=await import('../../outputs/MailMimeEnvelope.mjs');
const {createSmimeProtectionMimeTools}=await import('./SmimeProtectedMime.mjs');
const {createHash}=await import('node:crypto'),{readFileSync}=await import('node:fs'),{createInterface}=await import('node:readline'),{spawnSync}=await import('node:child_process'),{default:assert}=await import('node:assert/strict');
const hash=value=>createHash('sha256').update(value).digest('hex'),mime=createSmimeProtectionMimeTools({scanMailMimeEnvelope,classifySmimeEnvelope}),directory=process.argv[2];
let authority,builds=0;
const run=async request=>{if(request.action==='verify')return {ok:true};assert.equal(request.action,'prepare-smime');builds++;const process=spawnSync('python3',['-B',new URL('../smime-canonical-api-chain/Transport.py',import.meta.url).pathname],{input:JSON.stringify(request),env:{PATH:'/usr/bin:/bin'},timeout:15000,maxBuffer:12_000_000});assert.equal(process.status,0,process.stderr.toString());return JSON.parse(process.stdout)};
const manager=mailManager(run,null,null,null,null,{nativeIdentityContextSink:value=>authority=value}),account=await manager.connect({email:'Sender@example.invalid',password:'own-mail-password',imapHost:'imap.example.invalid',imapPort:993,imapSecurity:'tls',smtpHost:'smtp.example.invalid',smtpPort:465,smtpSecurity:'tls'}),nia=createNativeIdentityAccountChannel({inputFD:5,outputFD:6,authority});
process.stdout.write('OWN_NIA_READY\n');const client=await openNativeProtectionClient();assert.equal(isNativeProtectionClient(client),true);assert.equal(isNativeProtectionClient({current:()=>true}),false);process.stdout.write('OWN_PROTECTION_READY\n');
const lines=createInterface({input:process.stdin});await new Promise(resolve=>lines.on('line',line=>{if(line==='go')resolve()}));
try{
 const certificatePlanJSON=JSON.stringify({revision:'c'.repeat(64),anchors:[readFileSync(directory+'/root.der').toString('base64')],intermediates:[],recipients:[{mailbox:'sender@example.invalid',certificateBase64:readFileSync(directory+'/sender.der').toString('base64')},{mailbox:'recipient@example.invalid',certificateBase64:readFileSync(directory+'/recipient.der').toString('base64')}]});
 for(const sign of [false,true]){
  const owner='b'.repeat(64),draftDigest=hash('own actual draft '+sign),resourceDigest=hash('own actual source/draft '+sign),message={id:account.id,accountSource:account.source,connectionRevision:account.connectionRevision,to:[],cc:[],bcc:['recipient@example.invalid'],subject:'Own actual protected client',body:'Exact original body äöü',html:'',files:[]};
  const prepared=await manager.prepareSmime(message,{owner,draftDigest,resourceDigest}),snapshot=createSmimeMimeSnapshot(prepared.originalBytes,{expectedSender:account.email.toLowerCase()}),request={operationID:hash('operation '+sign),revision:hash('revision '+sign),pairedOwner:owner,accountID:account.id,accountSource:account.source,mailbox:account.email.toLowerCase(),draftDigest,mimeDigest:snapshot.rawSha256,entityDigest:snapshot.entitySha256,envelopeDigest:hash(JSON.stringify(prepared.envelope)),contentBase64:snapshot.entityBytes.toString('base64'),envelopeJSON:JSON.stringify(prepared.envelope),subject:prepared.preview.subject,files:prepared.preview.files,certificatePlanJSON,certificatePlanDigest:hash(certificatePlanJSON),sign};
  const receipt=await client.protect(request,{assertCurrent:()=>prepared.assertCurrent()}),native=privateProtectionReceipt(receipt);assert.equal(Object.hasOwn(native,'receiptToken'),false);
  const grant=await client.claimReceipt(receipt),authorization=consumeEncryptionSendGrant(grant);await authorization.assertCurrent();assert.throws(()=>consumeEncryptionSendGrant(grant));await authorization.finish();
  const sealed=snapshot.attachSealedEntity(mime.encryptedEntity(native.cms),{kind:'encrypted'}),original=sealed.wireBytes,before=Buffer.from(original),extracted=mime.extractOriginal(original);assert.equal(extracted.profile,'aes-256-gcm');
  const readRequest={operationID:hash('read '+sign),revision:hash('read revision '+sign),pairedOwner:owner,accountID:account.id,accountSource:account.source,mailbox:account.email.toLowerCase(),originalDigest:hash(original),viewDigest:hash('own selected immutable original '+sign),cmsDigest:hash(extracted.cmsDER),cmsBase64:extracted.cmsDER.toString('base64'),profile:extracted.profile,subject:'Own observed original'};
  const opened=await client.unlock(readRequest,{assertCurrent:()=>prepared.assertCurrent()}),clear=await client.claimDisplay(opened);assert.deepEqual(original,before);await assert.rejects(client.claimDisplay(opened));
  if(!sign)assert.deepEqual(clear,snapshot.entityBytes);else{const checked=spawnSync('/usr/bin/openssl',['cms','-verify','-binary','-noverify'],{input:clear,timeout:15000,maxBuffer:12_000_000});assert.equal(checked.status,0);assert.deepEqual(checked.stdout,snapshot.entityBytes)}clear.fill(0);
 }
 assert.equal(builds,2);
 console.log('PASS actual eightFD/NCE1+NIA → normal Manager MIME once → native PKIX/encrypt/sign-then-encrypt → private dispatch grant → exact original-bound conscious decrypt, replay denied; no GUI/provider/Keychain');
}finally{client.close();nia.close();await nia.finished;lines.close()}
