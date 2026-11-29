// Explicit owned NIA-only fixture. Never a product host admission or UI grant.
import {sealNativeIdentityFDs} from '../../outputs/NativeIdentityFDs.mjs';sealNativeIdentityFDs();
const {mailManager}=await import('../../outputs/Outlook-Mail.mjs');
const {createNativeIdentityAccountChannel}=await import('../../outputs/NativeIdentityAccountChannel.mjs');
const {createInterface}=await import('node:readline');
let authority;
const manager=mailManager(async request=>{if(request.action!=='verify')throw Error('Own broker fixture forbids provider access');return {ok:true}},null,null,null,null,{nativeIdentityContextSink:value=>authority=value});
const input={email:'sender@example.invalid',password:'own-mail-password',imapHost:'imap.example.invalid',imapPort:993,imapSecurity:'tls',smtpHost:'smtp.example.invalid',smtpPort:465,smtpSecurity:'tls'};
let account=await manager.connect(input);
const nia=createNativeIdentityAccountChannel({inputFD:5,outputFD:6,authority});
process.stdout.write('OWN_NIA_READY\n');
const lines=createInterface({input:process.stdin});
lines.on('line',async line=>{
 if(line==='reconnect'){account=await manager.connect({...input,id:account.id,password:'own-updated-password'});process.stdout.write('OWN_RECONNECTED\n')}
 else if(line==='finish'){nia.close();await nia.finished;lines.close();process.stdout.write('OWN_FINISHED\n')}
 else throw Error('Unknown own command');
});
