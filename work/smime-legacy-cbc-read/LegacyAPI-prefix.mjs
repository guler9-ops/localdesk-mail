// Own portless full API/normal UI fixture. Only fixed transports are doubled.
import {sealNativeProtectionLaneFDs} from './candidate/outputs/NativeProtectionFDs.mjs';sealNativeProtectionLaneFDs();
const {default:assert}=await import('node:assert/strict'),{default:cp}=await import('node:child_process'),{default:os}=await import('node:os'),{syncBuiltinESMExports,createRequire}=await import('node:module'),{PassThrough,Readable}=await import('node:stream'),{EventEmitter}=await import('node:events'),{createInterface}=await import('node:readline'),{fileURLToPath}=await import('node:url'),{readFileSync}=await import('node:fs'),{randomUUID}=await import('node:crypto');
const fixtureApplicationSupportRoot=process.argv[2];assert.ok(fixtureApplicationSupportRoot.startsWith('/private/'));os.homedir=()=>fixtureApplicationSupportRoot;
const fastmail=readFileSync(fixtureApplicationSupportRoot+'/mode.txt','utf8')==='fastmail';
const scenario=readFileSync(fixtureApplicationSupportRoot+'/scenario.txt','utf8');
let sends=0,builds=0,archives=0,sentWire,preparedWire,loseResponse=false;
const actualSpawn=cp.spawn,vaults=new Map();
cp.spawn=(command,args,options={})=>{
 if(command.endsWith('/Outlook-Schluesselbund')){
  const child=new EventEmitter();child.stdin=new PassThrough();child.stdout=new PassThrough();let input='';child.stdin.on('data',x=>input+=x);child.stdin.on('end',()=>{try{const [action,port,scope='mail']=args,key=port+':'+scope,old=vaults.get(key)||[];if(action==='read')child.stdout.write(JSON.stringify(old));else if(action==='compare-and-swap'){const body=JSON.parse(input);assert.deepEqual(body.expected,old);vaults.set(key,body.replacement)}else if(action==='clear')vaults.delete(key);else if(action==='write')vaults.set(key,JSON.parse(input));else throw Error('Own unknown vault action');child.stdout.end();child.emit('close',0)}catch{child.stdout.end();child.emit('close',4)}});child.kill=()=>{throw Error('Own unexpected vault kill')};return child;
 }
 if(command==='/usr/bin/openssl'){assert.ok(args[0]==='cms'&&args[1]==='-verify'||args[0]==='x509'&&args.includes('-email'));assert.equal(options.env.OPENSSL_CONF,'/dev/null');return actualSpawn(command,args,options)}
 assert.ok(command==='python3'||command.endsWith('/python3'));assert.equal(args[0],'-B');assert.equal(args[1],fileURLToPath(new URL('./candidate/outputs/Outlook-Mail.py',import.meta.url)));
 const child=actualSpawn('python3',['-B',fileURLToPath(new URL('../smime-encryption-workflow/Transport.py',import.meta.url))],options),end=child.stdin.end.bind(child.stdin);let action,output='';
 child.stdin.end=data=>{const request=JSON.parse(data);action=request.action;if(action==='prepare-smime')builds++;if(action==='send-sealed'){sends++;throw Error('Own historical read fixture prohibits dispatch')}if(action==='archive-sent')archives++;return end(data)};
 child.stdout.on('data',x=>output+=x);child.on('close',()=>{try{const result=JSON.parse(output);if(result.eml)preparedWire=Buffer.from(result.eml,'base64')}catch{}});
 if(loseResponse){const emit=child.emit.bind(child);child.emit=(event,...values)=>{if(event==='close'&&action==='send-sealed'){child.stdout.emit('data','invalid own lost provider response');return emit(event,...values)}return emit(event,...values)}}return child;
};syncBuiltinESMExports();
let provider,rawImports=0,submissions=0,importedWire;
if(fastmail){
 const {fixture}=await import('../smime-encryption-workflow/FastmailFixture.mjs');provider=fixture();provider.options.username='Sender@example.invalid';provider.options.coreLimits={maxSizeUpload:10_000_000};
 provider.options.fullResponse=(name,args,tag)=>{
  if(name==='Identity/get')return {methodResponses:[[name,{accountId:'account1',list:[{id:'identity1',email:'Sender@example.invalid'}]},tag]]};
  if(name==='Email/get'&&args.ids.length===0)return {methodResponses:[[name,{accountId:'account1',state:'before-import',list:[]},tag]]};
  if(name==='Email/import'){rawImports++;assert.equal(args.ifInState,'before-import');return {methodResponses:[[name,{accountId:'account1',created:{sealed:{id:'protectedEmail'+rawImports,blobId:'upload1',size:importedWire.length}}},tag]]}}
  if(name==='EmailSubmission/set'){submissions++;sends++;assert.ok(args.create.sealed.envelope.rcptTo.some(row=>row.email==='recipient@example.invalid'));return {methodResponses:[[name,{accountId:'account1',created:{sealed:{id:'protectedSubmission'+submissions}}},tag],['Email/set',{accountId:'account1',updated:{['protectedEmail'+rawImports]:null}},tag]]}}
  if(name==='Email/set')throw Error('Protected raw MIME must never be reconstructed');
 };
 globalThis.fetch=async(url,init)=>{if(url.includes('/upload/')){assert.equal(init.headers['Content-Type'],'message/rfc822');importedWire=Buffer.from(init.body);sentWire=importedWire;provider.options.rawMIME=importedWire}return provider.http(url,init)};
 process.env.OUTLOOK_FASTMAIL_CLIENT_ID='own-fastmail-public-client';process.env.OUTLOOK_FASTMAIL_CLIENT_CONFIGURED='1';
}else globalThis.fetch=()=>{throw Error('Own full protection API fixture forbids network')};
const {prepareNativeIdentityBootstrap}=await import('./candidate/outputs/NativeIdentityBootstrap.mjs'),{beginNativeSigningBootstrap,nativeSigningAttachment}=await import('./candidate/outputs/NativeSigningBootstrap.mjs'),{beginNativeProtectionBootstrap,nativeProtectionAttachment}=await import('./candidate/outputs/NativeProtectionBootstrap.mjs');
const attachment=prepareNativeIdentityBootstrap();beginNativeSigningBootstrap();beginNativeProtectionBootstrap();
const api=await import('./candidate/outputs/Outlook-API.mjs'),bridgeKey=new URL(api.pairingUrl()).hash.slice('#bridge='.length),requests=[];
async function call(path,body,{method=body===undefined?'GET':'POST',headers={},raw,signal}={}){
 const bytes=raw??Buffer.from(body===undefined?'':JSON.stringify(body)),req=Readable.from([bytes]),res=new EventEmitter();req.url=path;req.method=method;req.complete=true;req.headers={host:'127.0.0.1:8765',origin:'http://127.0.0.1:8765','x-outlook-bridge':bridgeKey,'content-type':'application/json','content-length':String(bytes.length),...headers};res.destroyed=false;res.writableFinished=false;res.writableEnded=false;res.headersSent=false;res.setHeader=()=>{};res.writeHead=(status,values)=>{res.status=status;res.headers=values;res.headersSent=true};res.end=value=>{res.raw=value;try{res.body=JSON.parse(value)}catch{}res.writableFinished=true;res.writableEnded=true;res.emit('finish')};
 const abort=()=>{req.aborted=true;req.emit('aborted');res.emit('close')};signal?.addEventListener('abort',abort,{once:true});if(signal?.aborted)abort();requests.push({path,body:body??(raw?JSON.parse(raw.toString()):null)});
 try{await api.handler(req,res);return res}finally{signal?.removeEventListener('abort',abort)}
}
// Validate HTTP boundaries before any native presentation or MIME build.
assert.equal((await call('/bridge/mail/smime-protection/prepare',{}, {headers:{authorization:'Bearer denied'}})).status,403);assert.equal((await call('/bridge/mail/smime-protection/prepare',{}, {headers:{'content-type':'text/plain'}})).status,415);
let connected;
if(fastmail){const started=await call('/bridge/mail/fastmail/start',{email:'Sender@example.invalid',send:true,remember:false});assert.equal(started.status,200,started.body?.error);provider.authorization(started.body);const callback=await call('/bridge/mail/fastmail/callback?state='+started.body.state+'&code=OWN-CODE');assert.equal(callback.status,200,callback.body?.error);connected=await call('/bridge/mail/fastmail/finish',{state:started.body.state})}
else connected=await call('/bridge/mail/connect',{email:'Sender@example.invalid',password:'own-mail-password',imapHost:'imap.example.invalid',imapPort:993,imapSecurity:'tls',smtpHost:'smtp.example.invalid',smtpPort:465,smtpSecurity:'tls'});
assert.equal(connected.status,200,connected.body?.error);const account=connected.body.account;
const configuration={anchors:[readFileSync(fixtureApplicationSupportRoot+'/root.pem','utf8')],recipients:[{mailbox:'sender@example.invalid',pem:readFileSync(fixtureApplicationSupportRoot+'/sender.pem','utf8')},{mailbox:'recipient@example.invalid',pem:readFileSync(fixtureApplicationSupportRoot+'/recipient.pem','utf8')}]},requestId=randomUUID();
const setup=await call('/bridge/mail/smime/setup/prepare',{requestId,expectedRevision:null,configuration});assert.equal(setup.status,200,setup.body?.error);
const confirmed=await call('/bridge/mail/smime/setup/confirm',{requestId,intentId:setup.body.intentId,planDigest:setup.body.planDigest,confirmSelection:true});assert.equal(confirmed.status,200,confirmed.body?.error);assert.equal(builds,0);
process.stdout.write('OWN_NIA_READY\nOWN_PROTECTION_READY\n');const lines=createInterface({input:process.stdin});await new Promise(resolve=>lines.on('line',line=>{if(line==='go')resolve()}));
