import {configuredSources} from './MailStorageConfiguration.mjs';
import {storageRuntime} from './MailStorageMigration.mjs';
import {isJointFolder,isJointPair} from './MailStorageJointContext.mjs';
import {openFastmailTransferJournal} from './FastmailTransferJournal.mjs';
import {fastmailTransfers} from './FastmailTransfers.mjs';
import {dirname,join} from 'node:path';
import {openFolderJournal} from './FastmailFolderJournal.mjs';
import {fastmailFolders} from './FastmailFolders.mjs';
import {fastmailCleanup} from './FastmailCleanup.mjs';
import {createHash} from 'node:crypto';
import {fastmailProvider} from './FastmailProvider.mjs';
import {fastmailJmap} from './FastmailJmap.mjs';
import {fastmailMail} from './FastmailMail.mjs';
import {fastmailSubmission} from './FastmailSubmission.mjs';
import {openFastmailSubmissionJournal} from './FastmailSubmissionJournal.mjs';
import {fastmailMailLifecycle} from './FastmailLifecycle.mjs';
import {fastmailRoutes} from './FastmailRoutes.mjs';
export function createFastmailApp({env=process.env,port,vault,http=fetch,now=Date.now,parseJson,bodyErrorStatus,respond,browserAuthorized,createMailbox,journal,folderJournal,transferJournal,storageAdmission}={}){
 if(!Number.isInteger(port)||port<1024||port>65535)throw TypeError('Trusted actual bridge port required');
 const callbackUrl='http://127.0.0.1:'+port+'/bridge/mail/fastmail/callback';
 const jmap=fastmailJmap({http,now}),oauth=fastmailProvider({clientId:env.OUTLOOK_FASTMAIL_CLIENT_ID,configured:env.OUTLOOK_FASTMAIL_CLIENT_CONFIGURED==='1',callbackUrl},{vault,http,now});
 const owner=createHash('sha256').update('outlook-local-fastmail-paired-browser-v1').digest('hex');
 let transport=null,currentTransport=null,mailbox=null,lifecycle=null,setupError='',storage=storageAdmission===undefined?null:storageRuntime(storageAdmission);
 const configuration=storage?.configurationDigest?configuredSources({submissionPath:env.OUTLOOK_FASTMAIL_SUBMISSION_JOURNAL,folderOverride:env.OUTLOOK_FASTMAIL_FOLDER_JOURNAL,transferOverride:env.OUTLOOK_FASTMAIL_TRANSFER_JOURNAL}):null;
 if(storage&&storage.mode!=='blocked'&&storage.configurationDigest!==configuration?.proposalDigest)throw new Error('Die native Speicherung gehört zu einer anderen lokalen Konfiguration.');
 let submissionAdapter=null;
 function buildTransport(selected){
  if(!submissionAdapter){const store=journal||openFastmailSubmissionJournal(env.OUTLOOK_FASTMAIL_SUBMISSION_JOURNAL,{now});submissionAdapter=fastmailSubmission({jmap,journal:store,now})}
  const selectedFolder=selected?.mode==='native'?selected.folderJournal:folderJournal,selectedTransfer=selected?.mode==='native'?selected.transferJournal:transferJournal;
  let folders=null,folderStore=null;try{if(selected?.mode==='blocked')throw Error('Storage recovery required');folderStore=selectedFolder||openFolderJournal(env.OUTLOOK_FASTMAIL_FOLDER_JOURNAL||(env.OUTLOOK_FASTMAIL_SUBMISSION_JOURNAL?join(dirname(env.OUTLOOK_FASTMAIL_SUBMISSION_JOURNAL),'folder-intents-v1.json'):undefined),{now});folders=fastmailFolders({jmap,journal:folderStore})}catch{}
  let transfers=null;try{if(selected?.mode==='blocked')throw Error('Storage recovery required');const transferStore=selectedTransfer||openFastmailTransferJournal(env.OUTLOOK_FASTMAIL_TRANSFER_JOURNAL||(env.OUTLOOK_FASTMAIL_SUBMISSION_JOURNAL?join(dirname(env.OUTLOOK_FASTMAIL_SUBMISSION_JOURNAL),'transfer-intents-v1.json'):undefined),{now});transfers=fastmailTransfers({jmap,journal:transferStore,hierarchyReady:()=>folders?.hierarchyReady()===true&&(!isJointFolder(folderStore)||isJointPair(folderStore,transferStore)),assertHierarchyCurrent:async()=>{if(isJointFolder(folderStore)&&!isJointPair(folderStore,transferStore))throw Object.assign(new Error('Gemeinsame native Autorität fehlt'),{code:'transfer-native-coordination'});await folderStore?.assertCurrent?.()}})}catch{}
  if(isJointFolder(folderStore)&&!isJointPair(folderStore,selectedTransfer)){folders=null;transfers=null}
  return fastmailMail({oauth,jmap,submission:submissionAdapter,folders,folderOwner:owner,transfers});
 }
 if(oauth)try{currentTransport=buildTransport(storage);transport=Object.freeze(Object.fromEntries(Object.keys(currentTransport).map(name=>[name,(...args)=>currentTransport[name](...args)])))}catch{setupError='Der lokale Fastmail-Versandverlauf ist nicht sicher verfügbar. Bestehende Konten und andere Bereiche bleiben erhalten.'}
 function rebindStorage(admission){const next=storageRuntime(admission);if(!configuration||next.configurationDigest!==configuration.proposalDigest||next.mode!=='native')throw new Error('Prüfen Sie die zugelassene native Speicherung erneut.');const replacement=buildTransport(next);if(!transport||Object.keys(replacement).join()!==Object.keys(currentTransport).join())throw new Error('Die Mailverbindung muss erneut geöffnet werden.');currentTransport=replacement;storage=next;return true}

 mailbox=createMailbox?.(transport);if(oauth&&transport&&mailbox)lifecycle=fastmailMailLifecycle({oauth,mailbox,now});
 const cleanup=oauth&&mailbox?fastmailCleanup({oauth,mailbox,now}):null;
 const availability=()=>({available:!!lifecycle,sendAvailable:!!lifecycle,persistentAvailable:!!lifecycle&&oauth.availability().persistentAvailable,sessionAvailable:!!lifecycle,callbackUrl,...(lifecycle?{}:{reason:setupError||'Für Fastmail fehlt eine eigene konfigurierte OAuth-App oder die lokale Kontoverbindung.'})});
 return Object.freeze({oauth,transport,mailbox,availability,rebindStorage,route:fastmailRoutes({oauth,mailbox,lifecycle,cleanup,availability,callbackUrl,owner,browserAuthorized,parseJson,bodyErrorStatus,respond})});
}
