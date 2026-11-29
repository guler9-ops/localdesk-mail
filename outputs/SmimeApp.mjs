// Profile-owned paired S/MIME services; only public certs and manual verification.
import {mkdir,lstat} from 'node:fs/promises';
import {dirname} from 'node:path';
import {openSmimeTrustStore} from './SmimeTrustStore.mjs';
import {createSmimeReadService} from './SmimeReadService.mjs';
import {createSmimeConfigurationService} from './SmimeConfigurationService.mjs';
import * as envelopeTools from './MailMimeEnvelope.mjs';
export function createSmimeApp({certificateFile,parseJson,bodyErrorStatus,respond,browserAuthorized}={}){
 let read,configuration;
 try{
  const original=openSmimeTrustStore(certificateFile,{authorize:()=>true}),directory=dirname(certificateFile),uid=process.getuid?.();
  async function ensure(){await mkdir(directory,{recursive:true,mode:0o700});const info=await lstat(directory);if(!info.isDirectory()||info.isSymbolicLink()||(info.mode&0o777)!==0o700||uid!==undefined&&info.uid!==uid)throw Error('Die lokale Zertifikatskonfiguration ist nicht sicher verfügbar.')}
  const store={async read(){await ensure();return original.read()},async compareAndSwap(expected,value,options){if(options?.isCurrent&&options.isCurrent()!==true)throw Object.assign(Error('Die Zertifikatsauswahl wurde geändert.'),{code:'permission'});await ensure();return original.compareAndSwap(expected,value,options)}};
  read=createSmimeReadService({store,envelopeTools,parseJson,bodyErrorStatus,respond,browserAuthorized});configuration=createSmimeConfigurationService({store,parseJson,bodyErrorStatus,respond,browserAuthorized});
 }catch{
  return Object.freeze({async route(req,res){if(typeof req.url!=='string'||!req.url.startsWith('/bridge/mail/smime/'))return false;if(browserAuthorized(req)!==true){respond(res,403,{error:'Diese Funktion benötigt die gepaarte App.',code:'smime-permission'});return true}if(req.url==='/bridge/mail/smime/status'&&req.method==='GET')respond(res,200,{engineAvailable:false,trustRevision:'unconfigured',reason:'Die lokale Zertifikatskonfiguration ist nicht verfügbar.'});else respond(res,503,{error:'Die lokale Zertifikatskonfiguration ist nicht verfügbar.',code:'smime-unavailable'});return true}});
 }
 return Object.freeze({async route(req,res){if(typeof req.url!=='string'||!req.url.startsWith('/bridge/mail/smime/'))return false;if(await configuration.route(req,res))return true;return read.route(req,res)}});
}
