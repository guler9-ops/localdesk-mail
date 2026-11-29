import {createCalDavSingleEditService} from './CalDavSingleEditService.mjs';
import {metaInboxPushRoute} from './MetaInboxPush.mjs';
import {hostedMetaInboxPushJournal,retireHostedMetaInboxPush,drainHostedMetaInboxPush} from './MetaInboxPushJournal.mjs';
import{createContactImportApp}from'./ContactImportApp.mjs';
import {nativeProtectionAttachment} from './NativeProtectionBootstrap.mjs';
import {openSmimeTrustStore} from './SmimeTrustStore.mjs';
import {existsSync as schedulingExistsSync} from 'node:fs';
import {openSchedulingPollStore} from './SchedulingPollStore.mjs';
import {createSchedulingPoll} from './SchedulingPoll.mjs';
import {createSchedulingPollProviders} from './SchedulingPollProviders.mjs';
import {createSchedulingPollRoutes} from './SchedulingPollRoutes.mjs';
import { createServer } from 'node:http';
import {createCalendarAssetRoute} from './CalendarAssetRoute.mjs';
import{createMailStorageAssetRoute}from'./MailStorageAssetRoute.mjs';
import {createMailStorageApp} from './MailStorageApp.mjs';
import {retireNativeStorage,drainNativeStorage} from './NativeStorageBootstrap.mjs';
import {nativeMailApiOwnerFor,retireNativeMailApi,drainNativeMailApi} from './NativeMailApiBootstrap.mjs';
import {nativeMailProfileDocument} from './NativeMailProfileDocument.mjs';
import {createMailUnsubscribeApp} from './MailUnsubscribeApp.mjs';
import {createConnectorClient,createLocalDispatcher} from './ConnectorClient.mjs';
import {connectorRoute} from './ConnectorRoutes.mjs';
import {nativeIdentityMailboxOptions} from './NativeIdentityBootstrap.mjs';
import {nativeSigningAttachment} from './NativeSigningBootstrap.mjs';
import {createSmimeComposeApp} from './SmimeComposeApp.mjs';
import { createHash, createHmac, randomBytes, randomUUID, timingSafeEqual } from 'node:crypto';
import { constants as fsConstants } from 'node:fs';
import { lstat, mkdir, open, readFile, readdir, rename, unlink } from 'node:fs/promises';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { execFile, spawn } from 'node:child_process';
import { homedir } from 'node:os';
import { join } from 'node:path';
import { createInterface } from 'node:readline';
import {googleOAuth,googleCalendarManager} from './Outlook-Google.mjs';
import {openGoogleEditJournal} from './GoogleEditJournal.mjs';
import {createGoogleCalendarEdits} from './GoogleCalendarEdits.mjs';
import {createGoogleCalendarOperations} from './GoogleCalendarOperations.mjs';
import {createGoogleCalendarRsvp} from './GoogleCalendarRsvp.mjs';
import {openGoogleRsvpJournal} from './GoogleRsvpJournal.mjs';
import {createGoogleCalendarGuests} from './GoogleCalendarGuests.mjs';
import {openGoogleGuestsJournal} from './GoogleGuestsJournal.mjs';
import {openGoogleOperationJournal} from './GoogleOperationJournal.mjs';
import {createGoogleCalendarApiOwner,validGoogleApiPrepareEnvelope} from './GoogleCalendarApi.mjs';
import {createAvailabilityApiOwner,availabilityApiNames,validAvailabilityClientFields} from './AvailabilityApi.mjs';
import {openGoogleSeriesDeleteJournal} from './GoogleSeriesDeleteJournal.mjs';
import {createGoogleCalendarSeriesDelete} from './GoogleCalendarSeriesDelete.mjs';
import {openGoogleSeriesJournal} from './GoogleSeriesJournal.mjs';
import {createGoogleCalendarSeries} from './GoogleCalendarSeries.mjs';
import {openGoogleRecurringCreateJournal} from './GoogleRecurringCreateJournal.mjs';
import {createGoogleCalendarRecurringCreate} from './GoogleCalendarRecurringCreate.mjs';
import {openGoogleSeriesTimingJournal} from './GoogleSeriesTimingJournal.mjs';
import {createGoogleCalendarSeriesTiming} from './GoogleCalendarSeriesTiming.mjs';
import {createGoogleCalendarSeriesSplit} from './GoogleCalendarSeriesSplit.mjs';
import {openGoogleSeriesSplitJournal} from './GoogleSeriesSplitJournal.mjs';
import {googleSplitPatternCreationHash} from './GoogleSeriesSplitPatterns.mjs';
import {whatsappInboxRoute} from './WhatsAppInboxRoutes.mjs';
import {hostedWhatsAppInboxJournal,retireHostedWhatsAppInbox,drainHostedWhatsAppInbox} from './WhatsAppInboxJournal.mjs';
import {hostedGoogleExceptionJournal,retireHostedGoogleExceptionJournals,drainHostedGoogleExceptionJournals} from './GoogleSplitExceptionsJournal.mjs';
export {retireHostedGoogleExceptionJournals,drainHostedGoogleExceptionJournals};
import {createGoogleCalendarSplitExceptions} from './GoogleCalendarSplitExceptions.mjs';
import {createGoogleSplitExceptionsRoutes} from './GoogleSplitExceptionsRoutes.mjs';
import {gmailVacationOAuth} from './GmailVacationOAuth.mjs';
import {googleFreeBusyOAuth} from './GoogleFreeBusyOAuth.mjs';
import {googleFreeBusyManager} from './GoogleFreeBusyManager.mjs';
import {createDavFreeBusy} from './DavFreeBusy.mjs';
import {gmailVacationManager} from './GmailVacationManager.mjs';
import {openGmailVacationJournal} from './GmailVacationJournal.mjs';
import {createYahooApp} from './YahooApp.mjs';
import {createSmimeApp} from './SmimeApp.mjs';
import {createMailTranslation,mailTranslationRoute} from './MailTranslation.mjs';
import {createContactPhotoApp} from './ContactPhotoApp.mjs';
import {createFastmailApp} from './FastmailApp.mjs';
import {googleMailLifecycle} from './Outlook-GoogleLifecycle.mjs';
import { discoverMail, discoverMailSrv, discoverMailMx, mailManager, macMailVault } from './Outlook-Mail.mjs';
import {discoverHostedMail,boundedMailDiscoveryXml,createInboxImageProxy} from './MailHostedAutoconfig.mjs';
import {parseMailIncomingImages} from './MailMimeEnvelope.mjs';
import {mailUnsubscribeSourceBinding} from './MailUnsubscribeSource.mjs';
import { socialManager, listWhatsAppSetupPhones } from './Outlook-Kanaele.mjs';
import { telegramSync } from './Outlook-Telegram-Sync.mjs';
import { davBridge, requestDav } from './Outlook-DAV.mjs';
import {createMailRuntimeProbe} from './MailRuntimeProbe.mjs';
import {manageSieveInspector} from './ManageSieveInspector.mjs';
import {createManageSieveTargets} from './ManageSieveTargets.mjs';
import {discoverManageSieve} from './ManageSieveDiscovery.mjs';
import { discoverDavDomain } from './DavDiscoveryDns.mjs';
import { davSyncJournal } from './DavSyncJournal.mjs';
import { davSyncSession } from './DavSyncSession.mjs';
import { createDavSourceWrites } from './DavSourceWrites.mjs';
import { openDavWriteReceipts } from './DavWriteReceipts.mjs';
import { davAccountManager,davStableIdentityDigest } from './Outlook-DAV-Accounts.mjs';
import {dictationManager,dictationRoute} from './Outlook-Sprachwerk.mjs';
import {inspectSprachwerk,launchSprachwerk} from './Outlook-Sprachwerk-Status.mjs';
import {buildOpenApi} from './Outlook-OpenAPI.mjs';
const googleCalendarApiNames=['google_calendar_sources','google_calendar_read','google_calendar_update_prepare','google_calendar_update_confirm','google_calendar_update_status','google_calendar_create_prepare','google_calendar_create_confirm','google_calendar_create_status','google_calendar_delete_prepare','google_calendar_delete_confirm','google_calendar_delete_status','google_calendar_rsvp_prepare','google_calendar_rsvp_confirm','google_calendar_rsvp_status'];

const port = Number(process.env.OUTLOOK_API_PORT || 8765);
if (!Number.isInteger(port) || port < 1024 || port > 65535) throw new Error('Ungültiger Port.');
const host = '127.0.0.1:' + port;
const origin = 'http://' + host;
const calendarAssetRoute=createCalendarAssetRoute();
const mailStorageAssetRoute=createMailStorageAssetRoute();
const sprachwerkDictation=dictationManager({port,launch:(url,signal)=>openSprachwerkDictation(url,{signal})});
const clientsFile = process.env.OUTLOOK_API_CLIENTS_FILE;
const clients = clientsFile
  ? validateClients(JSON.parse(await readFile(clientsFile, 'utf8')))
  : [{name:'Lokal',key:process.env.OUTLOOK_API_KEY || randomBytes(32).toString('hex'),actions:null}];
if (!clientsFile && !validKey(clients[0].key)) throw new Error('OUTLOOK_API_KEY muss mindestens 24 Zeichen ohne Leerzeichen enthalten.');
const browserKey = randomBytes(32).toString('hex');
const nativeReminders=process.platform==='darwin'&&process.env.OUTLOOK_NATIVE_REMINDERS==='1';
const nativeReminderReplies=new Map();
const nativeReminderIpc=nativeReminders&&process.env.OUTLOOK_NATIVE_REMINDER_REPLIES==='1';
if(nativeReminderIpc){
 const replies=createInterface({input:process.stdin,crlfDelay:Infinity});
 replies.on('line',line=>{
  try{
   const {requestId,acceptedIds}=JSON.parse(line);
   if(Array.isArray(acceptedIds))nativeReminderReplies.get(requestId)?.(acceptedIds);
  }catch{}
 });
}
function deliverNativeReminders(snapshot){
 if(!nativeReminderIpc){
  console.log('Outlook native reminders: '+JSON.stringify(snapshot));
  return [];
 }
 return new Promise(resolve=>{
  const requestId=randomUUID();
  const finish=ids=>{
   clearTimeout(timeout);
   nativeReminderReplies.delete(requestId);
   resolve(ids);
  };
  const timeout=setTimeout(()=>finish([]),3500);
  nativeReminderReplies.set(requestId,finish);
  console.log('Outlook native reminders: '+JSON.stringify({...snapshot,requestId}));
 });
}
const page = (nativeMailProfileDocument() ?? await readFile(new URL('./Outlook-Web-Demo.html', import.meta.url), 'utf8'))
  .replace('<meta name="outlook-api" content="offline">', '<meta name="outlook-api" content="loopback"><meta name="outlook-mail-runtime" content="supported">'+
    (process.platform==='darwin'?'<meta name="outlook-native-sprachwerk" content="available">':'')+
    (nativeReminders?'<meta name="outlook-native-reminders" content="available">':''));
const jobs = new Map();
const mailApiOwnerDirectory=join(homedir(),'Library','Application Support','Outlook Lokal','Mail API Owner',String(port));
const mailApiOwner=await nativeMailApiOwnerFor({directory:mailApiOwnerDirectory,origin});
const whatsappInboxDirectory=process.env.OUTLOOK_WHATSAPP_INBOX_DIRECTORY||(process.platform==='darwin'?join(homedir(),'Library','Application Support','Outlook Lokal','WhatsApp',String(port)):'');
const social=socialManager(undefined,macMailVault(port,'channels'),hostedWhatsAppInboxJournal(whatsappInboxDirectory),hostedMetaInboxPushJournal(process.env.OUTLOOK_META_INBOX_DIRECTORY||(process.platform==='darwin'?join(homedir(),'Library','Application Support','Outlook Lokal','Meta Inbox Push',String(port)):'')));
const telegramSyncFile=process.env.OUTLOOK_TELEGRAM_SYNC_FILE||(process.platform==='darwin'?
 join(homedir(),'Library','Application Support','Outlook Lokal','Telegram',String(port),'sync-v1.json'):'');
const telegramDeviceSync=telegramSync({file:telegramSyncFile,reader:input=>social.readTelegramSync(input)});
async function telegramSyncOwnsCurrentBot(){
 const status=await telegramDeviceSync.status();if(!status.enabled)return false;
 const channels=await social.list();return channels.channels?.find(item=>item.id==='telegram')?.senderLock?.bot===status.bot;
}
export async function loadGoogleOAuthEnvironment(env,vault){
 const id=env.OUTLOOK_GOOGLE_CLIENT_ID;
 const secret=env.OUTLOOK_GOOGLE_CLIENT_SECRET;
 if(id&&secret)return env;
 try{
  const entries=await vault?.read();
  if(!Array.isArray(entries)||entries.length!==1)return env;
  const {clientId,clientSecret}=entries[0];
  if(typeof clientId!=='string'||!/^[A-Za-z0-9_.-]{1,200}\.apps\.googleusercontent\.com$/.test(clientId)||
   typeof clientSecret!=='string'||!/^[\x21-\x7e]{1,512}$/.test(clientSecret)||/\s/.test(clientId+clientSecret))return env;
  return {OUTLOOK_GOOGLE_CLIENT_ID:clientId,OUTLOOK_GOOGLE_CLIENT_SECRET:clientSecret};
 }catch{return env}
}
const googleEnvironment=await loadGoogleOAuthEnvironment(process.env,macMailVault(port,'google-oauth-client'));
const google=googleOAuth(origin,googleEnvironment);
const mailGoogleLifecycle=google?googleMailLifecycle({cancel:state=>google.cancel(state)}):null;
const calendarOAuth=googleOAuth(origin,googleEnvironment,undefined,{calendar:true});
const googleCalendar=googleCalendarManager(calendarOAuth,undefined,macMailVault(port,'google-calendars'));
const googleEditPath=process.env.OUTLOOK_GOOGLE_EDIT_JOURNAL||join(homedir(),
 ...(process.platform==='darwin'?['Library','Application Support','Outlook Lokal']:['.local','share','outlook-lokal']),
 'Google Calendar',String(port),'edits-v1.json');
const googleCalendarJournal=openGoogleEditJournal(googleEditPath);
const googleOperationsPath=process.env.OUTLOOK_GOOGLE_OPERATIONS_JOURNAL||join(homedir(),
 ...(process.platform==='darwin'?['Library','Application Support','Outlook Lokal']:['.local','share','outlook-lokal']),
 'Google Operations',String(port),'operations-v1.json');
const googleOperationsJournal=openGoogleOperationJournal(googleOperationsPath);
const googleCalendarEdits=createGoogleCalendarEdits({
 resolveCalendarSource:googleCalendar.resolveCalendarSource,
 journal:googleCalendarJournal,administrativeRecovery:true,
 claimMutationTarget:({context,eventId,effects,signal})=>effects.series?googleSeries.claimOccurrenceTarget(context,eventId,signal):googleInvitationRemove.claimMutationTarget(context,eventId,signal)
});
const googleRsvpPath=process.env.OUTLOOK_GOOGLE_RSVP_JOURNAL||join(homedir(),
 ...(process.platform==='darwin'?['Library','Application Support','Outlook Lokal']:['.local','share','outlook-lokal']),
 'Google RSVP',String(port),'responses-v1.json');
const googleRsvpJournal=openGoogleRsvpJournal(googleRsvpPath);
const googleCalendarApi=createGoogleCalendarApiOwner({
 lookupJob:id=>jobs.get(id),currentClient:id=>managedClients.get(id),clientSession:apiClientSession,
 journal:googleCalendarJournal,operationsJournal:googleOperationsJournal,rsvpJournal:googleRsvpJournal,resolveRsvpSource:(...args)=>resolveGoogleRsvpSource(...args),createRsvp:options=>createGoogleCalendarRsvp({...options,claimMutationTarget:({context,eventId,signal})=>googleInvitationRemove.claimMutationTarget(context,eventId,signal)}),resolveCalendarSource:googleCalendar.resolveCalendarSource,listEvents:googleCalendar.events,
 createOperations:options=>createGoogleCalendarOperations({...options,claimMutationTarget:({context,eventId,signal})=>googleInvitationRemove.claimMutationTarget(context,eventId,signal)}),
 createEdits:options=>createGoogleCalendarEdits({...options,claimMutationTarget:({context,eventId,effects,signal})=>effects.series?googleSeries.claimOccurrenceTarget(context,eventId,signal):googleInvitationRemove.claimMutationTarget(context,eventId,signal)}),
 listSources:async(scopes,{signal,assertCurrent})=>{
  if(!scopes.length)return {items:[]};
  const accounts=await googleCalendar.list();assertCurrent();const items=[];
  for(const scope of scopes){
   assertCurrent();signal.throwIfAborted();const account=accounts.find(row=>row.id===scope.accountId&&row.stableIdentityDigest===scope.identity&&!row.needsReconnect);if(!account)continue;
   const source={...scope,generation:account.connectionGeneration},context=await googleCalendar.resolveCalendarSource(source,{signal,write:false});assertCurrent();context.assertCurrent();
   const current=(await googleCalendar.list()).find(row=>row.id===account.id);assertCurrent();context.assertCurrent();
   items.push({source:Object.fromEntries(['accountId','identity','generation','calendarId'].map(key=>[key,context.source[key]])),label:account.email+' · '+(context.calendarName||(scope.calendarId==='primary'?'Hauptkalender':'Kalender')),writable:current?.writeAuthorized===true&&['owner','writer'].includes(context.accessRole)});
  }
  return {items};
 }
});
// All paired app windows are the same browser principal for this central
// provider store. API clients must use separate server-verified principals.
const googleEditBrowserOwner=createHash('sha256').update('outlook-local-google-calendar-browser-v1').digest('hex');
const googleOperationsBrowserOwner=createHash('sha256').update('outlook-local-google-operations-browser-v1').digest('hex');
const googleOperations=createGoogleCalendarOperations({claimMutationTarget:({context,eventId,signal})=>googleInvitationRemove.claimMutationTarget(context,eventId,signal),resolveCalendarSource:googleCalendar.resolveCalendarSource,
 journal:googleOperationsJournal,authorizeEvent:()=>true,administrativeRecovery:true});
const googleRsvpBrowserOwner=createHash('sha256').update('outlook-local-google-rsvp-browser-v1').digest('hex');
const resolveGoogleRsvpSource=async(source,options)=>{
  const context=await googleCalendar.resolveCalendarSource(source,options);
  const account=googleCalendar.list().find(row=>row.id===context.source.accountId&&row.stableIdentityDigest===context.source.identity&&row.connectionGeneration===context.source.generation&&!row.needsReconnect);
  if(!account?.email)throw new Error('Das bestätigte Google-Hauptkonto fehlt. Bitte erneut verbinden.');
  const accountEmail=account.email;
  return {...context,accountEmail,assertCurrent(){
   context.assertCurrent();const latest=googleCalendar.list().find(row=>row.id===context.source.accountId);
   if(!latest||latest.needsReconnect||latest.email!==accountEmail||latest.stableIdentityDigest!==context.source.identity||latest.connectionGeneration!==context.source.generation)throw new Error('Die Google-Verbindung wurde geändert.');return true;
  }};
 };
const googleRsvp=createGoogleCalendarRsvp({claimMutationTarget:({context,eventId,signal})=>googleInvitationRemove.claimMutationTarget(context,eventId,signal),journal:googleRsvpJournal,authorizeEvent:()=>true,administrativeRecovery:true,resolveCalendarSource:resolveGoogleRsvpSource});
const googleGuestsPath=process.env.OUTLOOK_GOOGLE_GUESTS_JOURNAL||join(homedir(),
 ...(process.platform==='darwin'?['Library','Application Support','Outlook Lokal']:['.local','share','outlook-lokal']),
 'Google Guests',String(port),'guests-v1.json');
const googleGuestsBrowserOwner=createHash('sha256').update('outlook-local-google-guests-browser-v1').digest('hex');
const googleGuests=createGoogleCalendarGuests({journal:openGoogleGuestsJournal(googleGuestsPath),authorizeEvent:()=>true,administrativeRecovery:true,resolveCalendarSource:resolveGoogleRsvpSource});
const googleSeriesPath=process.env.OUTLOOK_GOOGLE_SERIES_JOURNAL||join(homedir(),
 ...(process.platform==='darwin'?['Library','Application Support','Outlook Lokal']:['.local','share','outlook-lokal']),
 'Google Series',String(port),'series-text-v1.json');
const googleSeriesBrowserOwner=createHash('sha256').update('outlook-local-google-series-browser-v1').digest('hex');
const googleRecurringCreatePath=process.env.OUTLOOK_GOOGLE_RECURRING_CREATE_JOURNAL||join(homedir(),
 ...(process.platform==='darwin'?['Library','Application Support','Outlook Lokal']:['.local','share','outlook-lokal']),
 'Google Series',String(port),'recurring-create-v1.json');
const googleRecurringCreateOwner=createHash('sha256').update('outlook-local-google-recurring-create-browser-v1').digest('hex');
const googleRecurringCreateJournal=openGoogleRecurringCreateJournal(googleRecurringCreatePath);
const googleRecurringCreate=createGoogleCalendarRecurringCreate({journal:googleRecurringCreateJournal,authorizeEvent:()=>true,administrativeRecovery:true,resolveCalendarSource:resolveGoogleRsvpSource,claimCreationTarget:async(context,payload,signal)=>{
 const release=await googleSeriesSplit.claimCreationTarget(context,payload,signal);try{const conflicts=await googleExceptionsJournal.creationConflicts(context.source,googleSplitPatternCreationHash(payload));context.assertCurrent();signal?.throwIfAborted();if(conflicts.length)throw Error('Diese Anlage gehört zu einer ungeklärten Serienaufteilung mit Ausnahmen. Prüfen Sie die ursprüngliche gespeicherte ID.');return release}catch(error){release();throw error}
}});
const googleSeriesJournal=openGoogleSeriesJournal(googleSeriesPath);
const googleSeriesTimingPath=process.env.OUTLOOK_GOOGLE_SERIES_TIMING_JOURNAL||join(homedir(),
 ...(process.platform==='darwin'?['Library','Application Support','Outlook Lokal']:['.local','share','outlook-lokal']),
 'Google Series',String(port),'series-timing-v1.json');
const googleSeriesTimingJournal=openGoogleSeriesTimingJournal(googleSeriesTimingPath);
const googleSeriesSplitPath=process.env.OUTLOOK_GOOGLE_SERIES_SPLIT_JOURNAL||join(homedir(),
 ...(process.platform==='darwin'?['Library','Application Support','Outlook Lokal']:['.local','share','outlook-lokal']),
 'Google Series Split',String(port),'splits-v1.json');
const googleSeriesSplitJournal=openGoogleSeriesSplitJournal(googleSeriesSplitPath);
const googleExceptionsPath=process.env.OUTLOOK_GOOGLE_SPLIT_EXCEPTIONS_DIRECTORY||join(homedir(),...(process.platform==='darwin'?['Library','Application Support','Outlook Lokal']:['.local','share','outlook-lokal']),'Google Series Exceptions',String(port));
let googleExceptionsJournalHandle;
const getGoogleExceptionsJournal=()=>googleExceptionsJournalHandle??=hostedGoogleExceptionJournal(googleExceptionsPath);
const googleExceptionsJournal=Object.fromEntries(['insert','advance','bind','get','list','conflicts','creationConflicts','prepareCleanup','finish','discard'].map(name=>[name,async(...args)=>(await getGoogleExceptionsJournal())[name](...args)]));
const googleSeriesDeletePath=process.env.OUTLOOK_GOOGLE_SERIES_DELETE_JOURNAL||join(homedir(),...(process.platform==='darwin'?['Library','Application Support','Outlook Lokal']:['.local','share','outlook-lokal']),'Google Series Delete',String(port),'deletes-v1.json');
const googleSeriesDeleteOwner=createHash('sha256').update('outlook-local-google-series-delete-browser-v1').digest('hex');
const googleSeriesDeleteJournal=openGoogleSeriesDeleteJournal(googleSeriesDeletePath);
const googleInvitationRemovePath=process.env.OUTLOOK_GOOGLE_INVITATION_REMOVE_JOURNAL||join(homedir(),...(process.platform==='darwin'?['Library','Application Support','Outlook Lokal']:['.local','share','outlook-lokal']),'Google Invitation Remove',String(port),'removals-v1.json');
const googleInvitationRemoveOwner=createHash('sha256').update('outlook-local-google-invitation-remove-browser-v1').digest('hex');
const googleInvitationRemoveJournal=openGoogleSeriesDeleteJournal(googleInvitationRemovePath,{profile:'invitation-remove-v1'});
const googleSeries=createGoogleCalendarSeries({journal:googleSeriesJournal,authorizeEvent:()=>true,administrativeRecovery:true,resolveCalendarSource:resolveGoogleRsvpSource,listConflicts:async()=>[...await googleCalendarJournal.pendingForAdministrativeRecovery(),...await googleSeriesTimingJournal.pendingForAdministrativeRecovery(),...await googleSeriesSplitJournal.conflicts(),...await googleExceptionsJournal.conflicts(),...await googleSeriesDeleteJournal.conflicts(),...await googleInvitationRemoveJournal.conflicts()]});
const googleSeriesTiming=createGoogleCalendarSeriesTiming({journal:googleSeriesTimingJournal,authorizeEvent:()=>true,administrativeRecovery:true,resolveCalendarSource:resolveGoogleRsvpSource,listConflicts:async()=>[...await googleCalendarJournal.pendingForAdministrativeRecovery(),...await googleSeriesJournal.pendingForAdministrativeRecovery(),...await googleSeriesSplitJournal.conflicts(),...await googleExceptionsJournal.conflicts(),...await googleSeriesDeleteJournal.conflicts(),...await googleInvitationRemoveJournal.conflicts()]});
const googleSeriesSplit=createGoogleCalendarSeriesSplit({journal:googleSeriesSplitJournal,authorizeEvent:()=>true,administrativeRecovery:true,resolveCalendarSource:resolveGoogleRsvpSource,listConflicts:async()=>[...await googleCalendarJournal.pendingForAdministrativeRecovery(),...await googleSeriesJournal.pendingForAdministrativeRecovery(),...await googleSeriesTimingJournal.pendingForAdministrativeRecovery(),...await googleExceptionsJournal.conflicts(),...await googleSeriesDeleteJournal.conflicts(),...await googleInvitationRemoveJournal.conflicts()],listCreationConflicts:async(source,semanticHash)=>[...await googleRecurringCreateJournal.related(source,semanticHash),...await googleExceptionsJournal.creationConflicts(source,semanticHash)]});
const googleExceptions=createGoogleCalendarSplitExceptions({journal:googleExceptionsJournal,authorizeEvent:()=>true,resolveCalendarSource:resolveGoogleRsvpSource,listConflicts:async()=>[...await googleCalendarJournal.pendingForAdministrativeRecovery(),...await googleSeriesJournal.pendingForAdministrativeRecovery(),...await googleSeriesTimingJournal.pendingForAdministrativeRecovery(),...await googleSeriesSplitJournal.conflicts(),...await googleSeriesDeleteJournal.conflicts(),...await googleInvitationRemoveJournal.conflicts()],listCreationConflicts:async(source,hash)=>[...await googleRecurringCreateJournal.related(source,hash),...await googleSeriesSplitJournal.creationConflicts(source,hash)]});
const googleSeriesDelete=createGoogleCalendarSeriesDelete({journal:googleSeriesDeleteJournal,authorizeEvent:()=>true,administrativeRecovery:true,resolveCalendarSource:resolveGoogleRsvpSource,listConflicts:async()=>[...await googleCalendarJournal.pendingForAdministrativeRecovery(),...await googleSeriesJournal.pendingForAdministrativeRecovery(),...await googleSeriesTimingJournal.pendingForAdministrativeRecovery(),...await googleSeriesSplitJournal.conflicts(),...await googleExceptionsJournal.conflicts(),...await googleInvitationRemoveJournal.conflicts()]});
const googleInvitationRemove=createGoogleCalendarSeriesDelete({profile:'invitation-remove-v1',journal:googleInvitationRemoveJournal,authorizeEvent:()=>true,administrativeRecovery:true,resolveCalendarSource:resolveGoogleRsvpSource,listConflicts:async()=>[...await googleCalendarJournal.pendingForAdministrativeRecovery(),...await googleOperationsJournal.pendingForAdministrativeRecovery(),...await googleRsvpJournal.pendingForAdministrativeRecovery(),...await googleSeriesJournal.pendingForAdministrativeRecovery(),...await googleSeriesTimingJournal.pendingForAdministrativeRecovery(),...await googleSeriesSplitJournal.conflicts(),...await googleExceptionsJournal.conflicts(),...await googleSeriesDeleteJournal.conflicts()]});
const googleExceptionsRoute=createGoogleSplitExceptionsRoutes({getService:async()=>(await getGoogleExceptionsJournal()).wrapService(googleExceptions),owner:googleSeriesBrowserOwner,readInput:async(req,limit)=>parseUtf8Json(await rawJson(req,limit,{respondBeforeClose:true})),respond,bodyErrorStatus:(error,parsed)=>error instanceof RequestBodyTooLarge?413:error instanceof UnsupportedMediaType?415:parsed?409:400});
const gmailVacationPath=process.env.OUTLOOK_GMAIL_VACATION_JOURNAL||join(homedir(),
 ...(process.platform==='darwin'?['Library','Application Support','Outlook Lokal']:['.local','share','outlook-lokal']),
 'Gmail Vacation',String(port),'edits-v1.json');
const gmailVacation=gmailVacationManager({oauth:gmailVacationOAuth(origin,googleEnvironment),
 vault:macMailVault(port,'google-vacation'),journal:openGmailVacationJournal(gmailVacationPath),
 owner:createHash('sha256').update('outlook-local-gmail-vacation-browser-v1').digest('hex')});
const googleFreeBusy=googleFreeBusyManager({oauth:googleFreeBusyOAuth(origin,googleEnvironment),vault:macMailVault(port,'google-freebusy'),owner:createHash('sha256').update('outlook-local-google-freebusy-browser-v1').digest('hex')});
const mailRuntimeProbe=createMailRuntimeProbe();
const manageSieveTargets=createManageSieveTargets();
const inspectManageSieve=manageSieveInspector({authorizeTarget:input=>manageSieveTargets.authorize(input)});
const davAccounts=davAccountManager(macMailVault(port,'dav-accounts'));
const contactPhotos=createContactPhotoApp({origin,env:googleEnvironment,vault:macMailVault(port,'google-contact-photos'),davAccounts,runDav:requestDav,parseJson:async(req,limit)=>parseUtf8Json(await rawJson(req,limit,{respondBeforeClose:true})),bodyErrorStatus:error=>error instanceof RequestBodyTooLarge?413:error instanceof UnsupportedMediaType?415:400,respond,browserAuthorized:req=>equal(req.headers['x-outlook-bridge'],browserKey)});
const contactImport=createContactImportApp({origin,env:googleEnvironment,vault:macMailVault(port,'google-contact-import'),parseJson:async(req,limit)=>parseUtf8Json(await rawJson(req,limit,{respondBeforeClose:true})),bodyErrorStatus:error=>error instanceof RequestBodyTooLarge?413:error instanceof UnsupportedMediaType?415:400,respond,browserAuthorized:req=>equal(req.headers['x-outlook-bridge'],browserKey)});
const davFreeBusy=createDavFreeBusy({accounts:davAccounts});
const davFreeBusyBrowserOwner=createHash('sha256').update('outlook-local-dav-freebusy-browser-v1').digest('hex');
const availabilityApi=createAvailabilityApiOwner({lookupJob:id=>jobs.get(id),currentClient:id=>managedClients.get(id),clientSession:apiClientSession,google:googleFreeBusy,dav:davFreeBusy});
const davWriteReceiptPath=process.env.OUTLOOK_DAV_WRITE_RECEIPTS||join(homedir(),
 ...(process.platform==='darwin'?['Library','Application Support','Outlook Lokal']:['.local','share','outlook-lokal']),
 'DAV Write Receipts',String(port),'receipts-v1.json');
const davSourceWrites=createDavSourceWrites({accounts:davAccounts,run:requestDav,journal:openDavWriteReceipts(davWriteReceiptPath),
 owner:createHash('sha256').update('outlook-local-dav-writes-browser-v1').digest('hex')});
const davSingleEdits=createCalDavSingleEditService({accounts:davAccounts,run:requestDav,journal:openDavWriteReceipts(davWriteReceiptPath),owner:createHash('sha256').update('outlook-local-dav-writes-browser-v1').digest('hex')});
const davContactEdits=davSourceWrites.contact,davCalendarEdits=davSourceWrites.calendar,
 davNewEntries=davSourceWrites.create,davRemovedEntries=davSourceWrites.delete;
const davSyncDirectory=process.platform==='darwin'?join(homedir(),'Library','Application Support','Outlook Lokal','DAV',String(port)):'';
const smimeCertificatePath=process.env.OUTLOOK_SMIME_CERTIFICATES_FILE||join(homedir(),
 ...(process.platform==='darwin'?['Library','Application Support','Outlook Lokal']:['.local','share','outlook-lokal']),
 'SMIME',String(port),'public-certificates-v1.json');
const smimeApp=createSmimeApp({certificateFile:smimeCertificatePath,
 browserAuthorized:req=>equal(req.headers['x-outlook-bridge'],browserKey),
 parseJson:async(req,limit)=>parseUtf8Json(await rawJson(req,limit,{respondBeforeClose:true})),
 bodyErrorStatus:error=>error instanceof RequestBodyTooLarge?413:error instanceof UnsupportedMediaType?415:400,respond});
let yahooApp;
const fastmailSubmissionPath=process.env.OUTLOOK_FASTMAIL_SUBMISSION_JOURNAL||join(homedir(),
 ...(process.platform==='darwin'?['Library','Application Support','Outlook Lokal']:['.local','share','outlook-lokal']),
 'Fastmail Submission',String(port),'journal-v1.json');
const fastmailStorageApp=await createMailStorageApp({port,submissionPath:fastmailSubmissionPath,folderOverride:process.env.OUTLOOK_FASTMAIL_FOLDER_JOURNAL,transferOverride:process.env.OUTLOOK_FASTMAIL_TRANSFER_JOURNAL,onActivated:admission=>fastmailApp.rebindStorage(admission),owner:createHash('sha256').update('outlook-local-fastmail-paired-browser-v1').digest('hex'),browserAuthorized:req=>equal(req.headers['x-outlook-bridge'],browserKey),parseJson:async(req,limit)=>parseUtf8Json(await rawJson(req,limit,{respondBeforeClose:true})),bodyErrorStatus:error=>error instanceof RequestBodyTooLarge?413:error instanceof UnsupportedMediaType?415:400,respond});
const fastmailApp=createFastmailApp({storageAdmission:fastmailStorageApp.admission,env:{...process.env,OUTLOOK_FASTMAIL_SUBMISSION_JOURNAL:fastmailSubmissionPath},port,vault:macMailVault(port,'fastmail-oauth'),
 browserAuthorized:req=>equal(req.headers['x-outlook-bridge'],browserKey),
 parseJson:async(req,limit)=>parseUtf8Json(await rawJson(req,limit,{respondBeforeClose:true})),
 bodyErrorStatus:error=>error instanceof RequestBodyTooLarge?413:error instanceof UnsupportedMediaType?415:400,respond,
 createMailbox:fastmail=>{
yahooApp=createYahooApp({env:process.env,vault:macMailVault(port,'yahoo-oauth'),
 browserAuthorized:req=>equal(req.headers['x-outlook-bridge'],browserKey),
 parseJson:async(req,limit)=>parseUtf8Json(await rawJson(req,limit,{respondBeforeClose:true})),
 bodyErrorStatus:error=>error instanceof RequestBodyTooLarge?413:error instanceof UnsupportedMediaType?415:400,respond,
 createMailbox:yahoo=>mailManager(undefined,macMailVault(port),google,yahoo,fastmail,nativeIdentityMailboxOptions())});
return yahooApp.mailbox;

}});
const mailbox=fastmailApp.mailbox;
// NSC1 is armed only by the separately pinned native signing entry. Legacy/CLI
// startup neither reads extra descriptors nor creates a signing journal.
const smimeComposeApp=await createSmimeComposeApp({manager:mailbox,signer:await nativeSigningAttachment(),protector:await nativeProtectionAttachment(),certificateStore:openSmimeTrustStore(smimeCertificatePath,{authorize:()=>true}),
 journalPath:join(homedir(),...(process.platform==='darwin'?['Library','Application Support','Outlook Lokal']:['.local','share','outlook-lokal']),'SMIME Signing',String(port),'dispatch-v1.json'),
 browserOwner:createHash('sha256').update('outlook-local-manual-smime-browser-v1').digest('hex'),
 browserAuthorized:req=>equal(req.headers['x-outlook-bridge'],browserKey),
 parseJson:async(req,limit)=>parseUtf8Json(await rawJson(req,limit,{respondBeforeClose:true})),
 bodyErrorStatus:error=>error instanceof RequestBodyTooLarge?413:error instanceof UnsupportedMediaType?415:error instanceof SyntaxError||error instanceof TypeError?400:null,respond});
const mailUnsubscribeApp=createMailUnsubscribeApp({directory:process.env.OUTLOOK_MAIL_UNSUBSCRIBE_DIRECTORY||(process.platform==='darwin'?join(homedir(),'Library','Application Support','Outlook Lokal','Mail Unsubscribe',String(port)):''),mailbox,owner:randomBytes(32).toString('hex'),browserAuthorized:req=>equal(req.headers['x-outlook-bridge'],browserKey),respond});
export function retireMailUnsubscribe(){mailUnsubscribeApp.retire()}
export async function drainMailUnsubscribe(){await mailUnsubscribeApp.drain()}
const inboxImages=createInboxImageProxy({browserAuthorized:req=>equal(req.headers['x-outlook-bridge'],browserKey),respond,parseIncomingImages:parseMailIncomingImages,bindSource:mailUnsubscribeSourceBinding(mailbox),sourceCurrent:context=>{try{const expected=context.source;return expected.kind==='account'&&mailbox.list().some(account=>account.id===expected.accountId&&account.source===expected.accountSource&&account.connectionRevision===expected.connectionRevision&&account.needsReconnect!==true)}catch{return false}}});
export function retireInboxImages(){inboxImages.retire()}
export async function drainInboxImages(){await inboxImages.drain()}
const webhookSecret=process.env.OUTLOOK_WEBHOOK_SECRET||'';
const inboundQueueOverride=process.env.OUTLOOK_WEBHOOK_IN_QUEUE_FILE||'';
const inboundQueueDirectory=process.platform==='darwin'&&!inboundQueueOverride?
 join(homedir(),'Library','Application Support','Outlook Lokal','Webhooks'):'';
const inboundQueueFile=inboundQueueOverride||(inboundQueueDirectory&&join(inboundQueueDirectory,'incoming-'+port+'.json'));
if(webhookSecret&&!validKey(webhookSecret))throw new Error('OUTLOOK_WEBHOOK_SECRET muss mindestens 24 Zeichen ohne Leerzeichen enthalten.');
if(webhookSecret&&(webhookSecret===browserKey||isManagedApiKey(webhookSecret)||clients.some(client=>client.key===webhookSecret)))throw new Error('Webhook und API benötigen unterschiedliche Schlüssel.');
const outbound=outboundConfig();
validateOutboundSecret(outbound);
const translation=mailTranslationRoute({manager:createMailTranslation({vault:macMailVault(port,'mail-translation')}),parseJson:async(req,limit)=>parseUtf8Json(await rawJson(req,limit,{respondBeforeClose:true})),bodyErrorStatus:error=>error instanceof RequestBodyTooLarge?413:error instanceof UnsupportedMediaType?415:400,respond,browserAuthorized:req=>equal(req.headers['x-outlook-bridge'],browserKey)});
const outboundVault=macMailVault(port,'webhooks');
const inboundVault=macMailVault(port,'webhooks-in');
const clientVault=macMailVault(port,'api-clients');
const managedClients=new Map();
const managedClientActivity=new Map();
let clientUpdates=Promise.resolve(),clientsLoaded=false,clientVaultError='',clientReloadRequired=false;
let localOutbound=null,outboundRemembered=false,outboundLoaded=false,outboundError='',outboundUpdates=Promise.resolve();
let localInbound='',inboundRemembered=false,inboundLoaded=false,inboundError='',inboundLoading=null;
let lastPoll = 0;
let lastSignedWebhookTest = null;
const limit = 12;
let rejectedApiRequests=0,lastRejectedApiRequest=null;

export function pairingUrl() {
  return origin+'/#bridge='+browserKey;
}

function validKey(key) {
  return typeof key==='string' && /^[!-~]{24,256}$/.test(key);
}
function isManagedApiKey(key){return typeof key==='string'&&/^olk_[a-f0-9]{64}$/.test(key)}

function validGoogleCalendarApiSources(value){
 return value===undefined||Array.isArray(value)&&value.length<=50&&value.every(source=>source&&typeof source==='object'&&!Array.isArray(source)&&Object.keys(source).sort().join(',')==='accountId,calendarId,identity'&&
  ['accountId','identity'].every(key=>typeof source[key]==='string'&&/^[a-f0-9]{64}$/.test(source[key]))&&typeof source.calendarId==='string'&&(source.calendarId==='primary'||/^[a-f0-9]{64}$/.test(source.calendarId)))&&
  new Set(value.map(source=>JSON.stringify([source.accountId,source.identity,source.calendarId]))).size===value.length;
}
function validGoogleCalendarClientFields(value){return validAvailabilityClientFields(value)&&validGoogleCalendarApiSources(value.googleCalendarSources)&&(value.googleCalendarPrivateDetails===undefined||typeof value.googleCalendarPrivateDetails==='boolean')}
function validateClients(entries) {
  if (!Array.isArray(entries) || !entries.length || entries.length>50) throw new Error('Die Clientdatei muss 1 bis 50 Clients enthalten.');
  const names=new Set(), keys=new Set();
  for (const client of entries) {
    if (!client || typeof client.name!=='string' || !/^[\w .-]{1,60}$/.test(client.name) ||
        !validKey(client.key) || names.has(client.name) || keys.has(client.key) ||
        !validGoogleCalendarClientFields(client)||!validClientScope(client.taskListId,600) || !validClientScope(client.templateId,600) || !Array.isArray(client.actions) || !client.actions.every(action=>googleCalendarApiNames.includes(action)||availabilityApiNames.includes(action)||/^(mail|calendar|tasks|contacts)_[a-z_]+$/.test(action)||['social_create_draft','social_drafts_list','social_draft_read','social_update_draft'].includes(action))) {
      throw new Error('Ungültiger Client, doppelter Name oder doppelter Schlüssel.');
    }
    names.add(client.name); keys.add(client.key);
  }
  return entries;
}
const validManagedActions=actions=>Array.isArray(actions)&&actions.length>0&&actions.length<=256&&
 actions.every(action=>typeof action==='string'&&(googleCalendarApiNames.includes(action)||availabilityApiNames.includes(action)||/^(mail|calendar|tasks|contacts)_[a-z_]{1,45}$/.test(action)||['social_create_draft','social_drafts_list','social_draft_read','social_update_draft'].includes(action)));
const validManagedName=name=>typeof name==='string'&&name===name.trim()&&/^[\p{L}\p{N} ._-]{1,60}$/u.test(name);
function validClientScope(value,max){return value===undefined||typeof value==='string'&&value.length<=max&&!/[\x00-\x1f\x7f]/.test(value)}
function withManagedClients(task){
 const result=clientUpdates.then(async()=>{
  if(clientVault&&!clientsLoaded){
   try{
    const rows=await clientVault.read();
    if(!Array.isArray(rows)||rows.length>30||rows.some(row=>!row||typeof row.id!=='string'||!/^[a-f0-9-]{36}$/.test(row.id)||
     typeof row.hash!=='string'||!/^[a-f0-9]{64}$/.test(row.hash)||!validManagedName(row.name)||!validManagedActions(row.actions)||
     !validGoogleCalendarClientFields(row)||!validClientScope(row.mailAccount,254)||!validClientScope(row.calendarId,600)||!validClientScope(row.taskListId,600)||!validClientScope(row.templateId,600)||
     (row.paused!==undefined&&typeof row.paused!=='boolean')))throw new Error();
    for(const row of rows)managedClients.set(row.id,{...row,remembered:true});
    clientsLoaded=true;clientVaultError='';clientReloadRequired=false;
   }catch{clientVaultError='Gespeicherte API-Zugänge konnten nicht aus dem macOS-Schlüsselbund geladen werden.'}
  }
  return task();
 });
 clientUpdates=result.catch(()=>{});
 return result;
}
const managedClientPublic=({id,name,actions,remembered,mailAccount='',calendarId='',taskListId='',templateId='',paused=false,availabilityGoogleSources=[],availabilityDavSources=[],googleCalendarSources=[],googleCalendarPrivateDetails=false})=>({id,name,actions,remembered,mailAccount,calendarId,taskListId,...(templateId?{templateId}:{}),paused,availabilityGoogleSources,availabilityDavSources,...(googleCalendarSources.length||googleCalendarPrivateDetails?{googleCalendarSources,googleCalendarPrivateDetails}:{})});
function managedClientStatus(){
 return {endpoint:origin+'/api/v1',clients:[...managedClients.values()].map(managedClientPublic),
  activity:Object.fromEntries(managedClientActivity),
  queue:{pending:jobs.size,capacity:limit,rejected:rejectedApiRequests,lastRejectedAt:lastRejectedApiRequest},
  vault:{available:!!clientVault,error:clientVaultError}};
}
const clientHash=key=>createHash('sha256').update(key).digest('hex');
function managedClientFields(input){
 const name=typeof input?.name==='string'?input.name.trim():'';
 if(!validManagedName(name)||!validManagedActions(input.actions))
  throw new Error('Geben Sie einen Namen ein und wählen Sie mindestens eine API-Aktion.');
 if(!validGoogleCalendarClientFields(input)||!validClientScope(input.mailAccount,254)||!validClientScope(input.calendarId,600)||!validClientScope(input.taskListId,600)||!validClientScope(input.templateId,600))
  throw new Error('Prüfen Sie den gewählten Bereich für Postfach, Kalender und Aufgaben.');
 return {name,actions:[...new Set(input.actions)],remembered:input.remember===true,mailAccount:input.mailAccount||'',calendarId:input.calendarId||'',taskListId:input.taskListId||'',templateId:input.templateId||'',availabilityGoogleSources:structuredClone(input.availabilityGoogleSources||[]),availabilityDavSources:structuredClone(input.availabilityDavSources||[]),googleCalendarSources:structuredClone(input.googleCalendarSources||[]),googleCalendarPrivateDetails:input.googleCalendarPrivateDetails===true};
}
async function persistManagedClient(entry,previous){
 if(!entry.remembered&&!previous?.remembered)return;
 if(!clientVault||clientVaultError)throw new Error('Der macOS-Schlüsselbund ist gerade nicht verfügbar.');
 const entries=[...managedClients.values()].filter(client=>client.remembered&&client.id!==entry.id);
 try{await clientVault.write(entry.remembered?[...entries,entry]:entries)}
 catch(error){
  // A failed helper receipt does not prove that its atomic Vault write failed.
  // Retire cached principals/jobs before any later caller can reuse old grants.
  invalidateManagedClientPersistence(previous);
  throw error;
 }
}
function invalidateManagedClientPersistence(previous){
 for(const entry of [...managedClients.values()]){
  if(!entry.remembered&&entry!==previous)continue;
  managedClients.delete(entry.id);apiClientSessions.delete(entry);managedClientActivity.delete(entry.id);
  restrictClientJobs(entry,()=>false,{error:'Der Speicherstand dieses API-Zugangs ist unklar. Gespeicherte Zugänge zuerst erneut prüfen.',code:'client_persistence_unknown'});
 }
 clientsLoaded=false;clientReloadRequired=true;
 clientVaultError='Der Speicherstand der API-Zugänge konnte nicht bestätigt werden. Gespeicherte Zugänge werden vor weiterer Nutzung erneut geprüft.';
}
function createManagedClient(input){
 return withManagedClients(async()=>{
  const fields=managedClientFields(input);
  if(managedClients.size>=30)throw new Error('Es können bis zu 30 API-Zugänge angelegt werden.');
  const key='olk_'+randomBytes(32).toString('hex');
  const entry={id:randomUUID(),hash:clientHash(key),...fields};
  await persistManagedClient(entry);
  if(clientVaultError&&!clientReloadRequired)clientsLoaded=true;
  managedClients.set(entry.id,entry);
  return {client:managedClientPublic(entry),key,endpoint:origin+'/api/v1'};
 });
}
function restrictClientJobs(entry,keep,{error,code,scopeChanged=false}){
 for(const [jobId,job] of jobs){
  if(job.client!==entry)continue;
  if(keep(job)&&!(job.claimed&&scopeChanged))continue;
  jobs.delete(jobId);
  clearTimeout(job.timeout);
  respond(job.response,403,{
   error:job.claimed?error+' Ergebnis nicht freigegeben. Bei Schreibzugriffen den Status in Outlook Lokal prüfen.':error,
   code,execution:job.claimed?'unknown':'not_started'
  });
 }
}
function editManagedClient(input){
 return withManagedClients(async()=>{
  const entry=managedClients.get(input?.id);
  if(!entry)throw new Error('Dieser API-Zugang ist nicht mehr verfügbar.');
  const fields=managedClientFields(input);
  if(input.remember===undefined)fields.remembered=entry.remembered;
  if(input.mailAccount===undefined)fields.mailAccount=entry.mailAccount||'';
  if(input.calendarId===undefined)fields.calendarId=entry.calendarId||'';
  if(input.taskListId===undefined)fields.taskListId=entry.taskListId||'';
  if(input.templateId===undefined)fields.templateId=entry.templateId||'';
  if(input.googleCalendarSources===undefined)fields.googleCalendarSources=entry.googleCalendarSources||[];
  if(input.availabilityGoogleSources===undefined)fields.availabilityGoogleSources=entry.availabilityGoogleSources||[];
  if(input.availabilityDavSources===undefined)fields.availabilityDavSources=entry.availabilityDavSources||[];
  if(input.googleCalendarPrivateDetails===undefined)fields.googleCalendarPrivateDetails=entry.googleCalendarPrivateDetails===true;
  await persistManagedClient({...entry,...fields},entry);
  const scopeChanged=['availabilityGoogleSources','availabilityDavSources'].some(key=>JSON.stringify(entry[key]||[])!==JSON.stringify(fields[key]||[]))||JSON.stringify(entry.googleCalendarSources||[])!==JSON.stringify(fields.googleCalendarSources)||!!entry.googleCalendarPrivateDetails!==fields.googleCalendarPrivateDetails||['mailAccount','calendarId','taskListId','templateId']
   .some(key=>(entry[key]||'')!==(fields[key]||''));
  Object.assign(entry,fields);
  apiClientSessions.delete(entry);
  restrictClientJobs(entry,({action,input})=>action==='tools'||entry.actions.includes(action==='access.check'?input.action:action),{
   error:'Die Freigaben für diesen API-Zugang wurden geändert.',code:'client_permissions_changed',scopeChanged
  });
  return {client:managedClientPublic(entry)};
 });
}
function setManagedClientPaused(id,paused){
 return withManagedClients(async()=>{
  if(typeof paused!=='boolean')throw new Error('Ungültiger Status für den API-Zugang.');
  const entry=managedClients.get(id);
  if(!entry)throw new Error('Dieser API-Zugang ist nicht mehr verfügbar.');
  if(!!entry.paused===paused)return {client:managedClientPublic(entry)};
  const replacement={...entry,paused};
  await persistManagedClient(replacement,entry);
  managedClients.set(id,replacement);
  if(paused)restrictClientJobs(entry,()=>false,{error:'Dieser API-Zugang wurde pausiert.',code:'client_paused'});
  return {client:managedClientPublic(replacement)};
 });
}
function rotateManagedClient(id){
 return withManagedClients(async()=>{
  const entry=managedClients.get(id);
  if(!entry)throw new Error('Dieser API-Zugang ist nicht mehr verfügbar.');
  const key='olk_'+randomBytes(32).toString('hex');
  const replacement={...entry,hash:clientHash(key)};
  await persistManagedClient(replacement,entry);
  managedClients.set(id,replacement);
  restrictClientJobs(entry,()=>false,{error:'Dieser API-Schlüssel wurde ersetzt.',code:'client_key_rotated'});
  return {client:managedClientPublic(replacement),key,endpoint:origin+'/api/v1'};
 });
}
function revokeManagedClient(id){
 return withManagedClients(async()=>{
  const entry=managedClients.get(id);
  if(entry?.remembered)await persistManagedClient({...entry,remembered:false},entry);
  if(entry){
   managedClients.delete(id);
   managedClientActivity.delete(id);
   restrictClientJobs(entry,()=>false,{error:'Dieser API-Zugang wurde widerrufen.',code:'client_revoked'});
  }
  return managedClientStatus();
 });
}
async function findApiClient(authorization){
 if(typeof authorization!=='string'||!/^Bearer /i.test(authorization))return null;
 // HTTP authentication schemes are case-insensitive; credential bytes are not.
 authorization='Bearer '+authorization.slice('Bearer '.length);
 const configured=clients.find(entry=>equal(authorization,'Bearer '+entry.key));
 if(configured)return configured;
 if(typeof authorization!=='string'||!/^Bearer olk_[a-f0-9]{64}$/.test(authorization))return null;
 const hash=clientHash(authorization.slice('Bearer '.length));
 return withManagedClients(()=>[...managedClients.values()].find(entry=>!entry.paused&&equal(hash,entry.hash)));
}

// Remote access is an additional explicit transport selection, never a grant.
// Resolve the real managed object again here; legacy/global keys have no remote
// admission even when they happen to resemble an ID supplied by an HTTP caller.
const schedulingRelayKey=randomBytes(32).toString('hex');
const connectorDispatch=createLocalDispatcher((req,res)=>handler(req,res),origin,{schedulingKey:schedulingRelayKey});
const connectorDirectory=process.env.OUTLOOK_CONNECTOR_DIRECTORY||(process.platform==='darwin'?join(homedir(),'Library','Application Support','Outlook Lokal','Connector',String(port)):'');
const publicConnector=createConnectorClient({directory:connectorDirectory,vault:macMailVault(port,'cloud-connector'),dispatch:connectorDispatch.dispatch,retireDispatch:connectorDispatch.retire,drainDispatch:connectorDispatch.drain,
 isSchedulingEnabled:source=>schedulingManager?.publicEnabled(source)===true,
 getManagedClients:()=>withManagedClients(()=>[...managedClients.values()].filter(client=>!client.paused).map(({id,name})=>({id,name}))),
 resolveManaged:async authorization=>{
  const client=await findApiClient(authorization);
  if(!client?.id||managedClients.get(client.id)!==client||client.paused)return null;
  return Object.freeze({principal:client.id,assertCurrent:()=>managedClients.get(client.id)===client&&!client.paused});
 },
});
let actualSchedulingStore=null,schedulingRetired=false;
const schedulingDirectory=join(homedir(),...(process.platform==='darwin'?['Library','Application Support','Outlook Lokal']:['.local','share','outlook-lokal']),'Scheduling Polls',String(port));
const schedulingStore={exists:()=>!!actualSchedulingStore||schedulingExistsSync(join(schedulingDirectory,'polls.sqlite')),settings(){return this.open().settings()},list(){return this.open().list()},get(id){return this.open().get(id)},configure(...args){return this.open().configure(...args)},insert(...args){return this.open().insert(...args)},change(...args){return this.open().change(...args)},open(){if(schedulingRetired)throw Object.assign(Error('Terminabstimmungen angehalten.'),{status:503});return actualSchedulingStore??=openSchedulingPollStore(schedulingDirectory)}};
export function retireSchedulingPolls(){schedulingRetired=true}
export function closeSchedulingPolls(){if(!schedulingRetired)throw Error('Abstimmungen zuerst anhalten.');actualSchedulingStore?.close()}
const schedulingManager=createSchedulingPoll({store:schedulingStore,getAccounts:()=>mailbox.list(),getConnector:async()=>publicConnector.schedulingContext()});
const schedulingProviders=createSchedulingPollProviders({store:schedulingStore,polls:schedulingManager,google:{manager:googleCalendar,journal:googleOperationsJournal},dav:{accounts:davAccounts,run:requestDav,journal:openDavWriteReceipts(davWriteReceiptPath)}});
const schedulingRoutes=createSchedulingPollRoutes({manager:schedulingManager,providers:schedulingProviders,parseJson:async(req,limit)=>parseUtf8Json(await rawJson(req,limit,{respondBeforeClose:true})),bodyErrorStatus:error=>error instanceof RequestBodyTooLarge?413:error instanceof UnsupportedMediaType?415:400,respond,browserAuthorized:req=>equal(req.headers['x-outlook-bridge'],browserKey),relayAuthorized:req=>equal(req.headers['x-outlook-scheduling-relay'],schedulingRelayKey),onConfigure:()=>publicConnector.refreshScheduling()});
export function retirePublicConnector(){publicConnector.retire()}
export async function drainPublicConnector(){await publicConnector.drain()}

function equal(actual, expected) {
  const value = Buffer.from(actual || '');
  const reference = Buffer.from(expected);
  return value.length === reference.length && timingSafeEqual(value, reference);
}

function respond(res, status, value, extraHeaders={}) {
  res.writeHead(status, {'Content-Type':'application/json; charset=utf-8','Cache-Control':'no-store',
    'X-Content-Type-Options':'nosniff',...extraHeaders});
  res.end(JSON.stringify(value));
}
function rejectFullApiQueue(res){
 rejectedApiRequests++;
 lastRejectedApiRequest=new Date().toISOString();
 return respond(res,429,{error:'Zu viele offene Aufrufe.',code:'queue_full'},{'Retry-After':'2'});
}

class RequestBodyTooLarge extends Error {}
class UnsupportedMediaType extends Error {}

async function rawJson(req, maxBytes, {respondBeforeClose=false}={}) {
  const contentType=req.headers['content-type'];
  if (typeof contentType!=='string'||contentType.split(';',1)[0].trim().toLowerCase()!=='application/json')
    throw new UnsupportedMediaType('JSON erwartet.');
  let total = 0;
  const chunks = [];
  // Leave the socket open long enough to return an error when the size limit is hit.
  const stream=(respondBeforeClose&&req.iterator?.({destroyOnReturn:false}))||req;
  for await (const chunk of stream) {
    total += chunk.length;
    if (total > maxBytes) throw new RequestBodyTooLarge('Anfrage zu groß.');
    chunks.push(chunk);
  }
  return Buffer.concat(chunks);
}

async function json(req,maxBytes) {
  return JSON.parse((await rawJson(req,maxBytes)).toString('utf8'));
}

function parseUtf8Json(raw){
  return JSON.parse(new TextDecoder('utf-8',{fatal:true,ignoreBOM:true}).decode(raw));
}

const mailEntityBatchActions=new Set(['mail_mark_read_many','mail_update_follow_up_many']);
const mailEntityBatchJsonLimit=262144;
function validMailEntityBatchEnvelope(payload){
 const object=value=>value&&typeof value==='object'&&!Array.isArray(value);
 if(!object(payload)||Object.keys(payload).length!==2||!Object.hasOwn(payload,'action')||!Object.hasOwn(payload,'input')||!mailEntityBatchActions.has(payload.action)||!object(payload.input))return false;
 const input=payload.input,allowed=payload.action==='mail_mark_read_many'?['ids','read']:['ids','due','completed'];
 if(Object.keys(input).some(key=>!allowed.includes(key))||!Array.isArray(input.ids)||!input.ids.length||input.ids.length>100||input.ids.some(id=>typeof id!=='string'||!id.trim()||id.length>2048)||new Set(input.ids).size!==input.ids.length)return false;
 if(payload.action==='mail_mark_read_many')return Object.keys(input).length===2&&typeof input.read==='boolean';
 const due=Object.hasOwn(input,'due'),completed=Object.hasOwn(input,'completed');
 return (due||completed)&&(!completed||typeof input.completed==='boolean')&&(!due||input.due===null||typeof input.due==='string'&&/^\d{4}-\d{2}-\d{2}$/.test(input.due)&&Number.isFinite(Date.parse(input.due))&&new Date(input.due).toISOString().slice(0,10)===input.due);
}

const socialDraftJsonLimit=204800;
const socialDraftTextActions=['social_create_draft','social_update_draft'];
// Only the two local text-draft schemas may exceed the ordinary 64 KiB envelope.
// 200 KiB covers 32000 UTF-16 units even as six-byte JSON escapes plus bounded metadata.
function validSocialDraftTextEnvelope(payload){
 const object=value=>!!value&&typeof value==='object'&&!Array.isArray(value);
 const text=(value,max)=>typeof value==='string'&&value.length<=max;
 if(!object(payload)||Object.keys(payload).some(key=>!['action','input'].includes(key))||!object(payload.input))return false;
 const input=payload.input,create=payload.action==='social_create_draft';
 const keys=create?['channel','recipient','text','label','instagramSender']:['channel','id','expectedVersion','text','label'];
 if(Object.keys(input).some(key=>!keys.includes(key))||!['telegram','whatsapp','facebook','instagram','linkedin'].includes(input.channel))return false;
 if(create&&(!text(input.text,32000)||!input.text.trim())||!create&&!Object.hasOwn(input,'text')&&!Object.hasOwn(input,'label'))return false;
 if(Object.hasOwn(input,'text')&&!text(input.text,32000)||Object.hasOwn(input,'label')&&!text(input.label,80))return false;
 if(Object.hasOwn(input,'label')&&/\p{Cc}/u.test(input.label.trim()))return false;
 if(!create)return text(input.id,600)&&!!input.id.trim()&&typeof input.expectedVersion==='string'&&/^[a-f0-9]{64}$/.test(input.expectedVersion);
 if(Object.hasOwn(input,'recipient')&&!text(input.recipient,input.channel==='linkedin'?600:512))return false;
 if(input.instagramSender!==undefined){
  const sender=input.instagramSender;
  if(input.channel!=='instagram'||!object(sender)||Object.keys(sender).sort().join(',')!=='account,login,page'||sender.login!=='facebook-page'||
   typeof sender.page!=='string'||!/^\d{1,28}$/.test(sender.page)||typeof sender.account!=='string'||!/^\d{1,28}$/.test(sender.account))return false;
 }
 return true;
}

const apiClientSessions=new WeakMap();
function apiClientSession(client){
 if(!client)return '';
 if(!apiClientSessions.has(client))apiClientSessions.set(client,randomBytes(32).toString('hex'));
 return apiClientSessions.get(client);
}

const cachedMailApiReads=new Set(['mail_list','mail_search_content','mail_read','mail_read_attachment','mail_folders','mail_categories',
 'mail_sender_accounts','mail_list_templates','mail_read_template','mail_read_server_text','mail_search_server','mail_account_send_status']);
function mailWriteJob(job){return job.action==='webhook.incoming'?typeof job.input?.type==='string'&&job.input.type.startsWith('mail.'):
 job.action.startsWith('mail_')&&!cachedMailApiReads.has(job.action)}

function queueJob(res, action, input, client=null, {responseFormat='json'}={}) {
  if (res.destroyed) return;
  if (jobs.size >= limit) return respond(res,429,{error:'Zu viele offene Aufrufe.'});
  const id=randomBytes(16).toString('hex');
  const job={id,action,input,client,response:res,claimed:false,responseFormat};
  job.timeout=setTimeout(()=>{
    jobs.delete(id);
    mailApiOwner.abandon(id).catch(()=>{});
    const error='Zeitüberschreitung. Bei Schreibzugriffen den Status prüfen.';
    respond(res,504,client?{
      error:job.claimed?error:'Zeitüberschreitung. Der Outlook-Tab hat den Aufruf nicht übernommen.',
      code:'job_timeout',execution:job.claimed?'unknown':'not_started'
    }:{error});
  },['mail_read_server_text','mail_search_server',...googleCalendarApiNames,'google_availability_query','caldav_availability_query'].includes(action)?60000:12000);
  res.on('close',()=>{jobs.delete(id);clearTimeout(job.timeout);mailApiOwner.abandon(id).catch(()=>{})});
  jobs.set(id,job);
}

const outboundTypes=['mail.received','mail.sent','mail.scheduled','mail.schedule_cancelled','mail.rejected','mail.rules_applied','calendar.created','calendar.updated','calendar.deleted','calendar.restored','task.created','task.completed','task.reopened','task.deleted','task.restored','task.updated','task.due_changed','task.reminder_changed','task.importance_changed','task.my_day_changed','task.moved','task.step_created','task.step_updated','task.step_deleted','task.step_restored','contact.created','contact.updated','contact.deleted','contact.restored','contact.group_created','contact.group_updated','contact.group_deleted','contact.group_restored'];
export function outboundConfig(env=process.env) {
  const endpoint=env.OUTLOOK_WEBHOOK_TARGET;
  if(!endpoint)return null;
  const url=new URL(endpoint);
  if((url.protocol!=='https:'&&!(url.protocol==='http:'&&url.hostname==='127.0.0.1'))||url.username||url.password||url.hash)
    throw new Error('Webhook-Ziel muss HTTPS oder lokal http://127.0.0.1 verwenden.');
  const secret=env.OUTLOOK_WEBHOOK_OUT_SECRET;
  if(!validKey(secret))throw new Error('OUTLOOK_WEBHOOK_OUT_SECRET muss mindestens 24 Zeichen ohne Leerzeichen enthalten.');
  return {url,secret};
}
function validateOutboundSecret(config){
 if(config?.secret===browserKey)throw new Error('Der Kopplungsschlüssel darf nicht als Webhook-Schlüssel verwendet werden. Erstellen Sie einen eigenen Signaturschlüssel.');
 if(config&&(isManagedApiKey(config.secret)||config.secret===webhookSecret||clients.some(client=>client.key===config.secret)))
  throw new Error('Ausgehender Webhook benötigt einen eigenen Schlüssel.');
}
function configuredOutbound(input){
 if(typeof input?.target!=='string'||!input.target.trim()||input.target.length>2048||!validKey(input.secret))
  throw new Error('Geben Sie eine Zieladresse und einen Signaturschlüssel mit mindestens 24 Zeichen ein.');
 const config=outboundConfig({OUTLOOK_WEBHOOK_TARGET:input.target.trim(),OUTLOOK_WEBHOOK_OUT_SECRET:input.secret});
 validateOutboundSecret(config);
 return config;
}
const outboundTargetId=config=>config?createHash('sha256').update(config.url.href).digest('hex'):null;
function outboundStatus(){
 const config=localOutbound||outbound;
 const targetId=outboundTargetId(config);
 const cooldown=outgoingTargetCooldowns.get(targetId);
 return {target:config?.url.origin||null,targetId,local:!!localOutbound,remembered:outboundRemembered,
  ...(cooldown?.retryAfterAt>Date.now()?cooldown:{}),
  vault:{available:!!outboundVault,error:outboundError}};
}
function withOutbound(task){
 const result=outboundUpdates.then(async()=>{
  if(outboundVault&&!outboundLoaded){
   try{
    const rows=await outboundVault.read();
    if(!Array.isArray(rows)||rows.length>1)throw new Error();
    if(rows.length){localOutbound=configuredOutbound(rows[0]);outboundRemembered=true}
    outboundLoaded=true;outboundError='';
   }catch{outboundError='Der Webhook-Zugang konnte nicht aus dem macOS-Schlüsselbund geladen werden.'}
  }
  return task();
 });
 outboundUpdates=result.catch(()=>{});
 return result;
}
function updateOutbound(input){
 return withOutbound(async()=>{
  const next=input.remove===true?null:configuredOutbound(input);
  await loadInbound();
  if(next&&next.secret===localInbound)throw new Error('Ein- und ausgehende Webhooks benötigen unterschiedliche Schlüssel.');
  const remember=!!next&&input.remember===true;
  if(outboundError){
   if(remember)throw new Error(outboundError);
   outboundLoaded=true;
  }
  if(remember||outboundRemembered){
   if(!outboundVault)throw new Error('Der macOS-Schlüsselbund ist gerade nicht verfügbar.');
   await outboundVault.write(remember?[{target:next.url.href,secret:next.secret}]:[]);
  }
  localOutbound=next;outboundRemembered=remember;
  return outboundStatus();
 });
}
function incomingSecret(value){
 if(!validKey(value))throw new Error('Der Signaturschlüssel muss mindestens 24 Zeichen ohne Leerzeichen enthalten.');
 if(value===browserKey)throw new Error('Der Kopplungsschlüssel darf nicht als Webhook-Schlüssel verwendet werden. Erstellen Sie einen eigenen Signaturschlüssel.');
 if(isManagedApiKey(value)||clients.some(client=>client.key===value)||outbound?.secret===value)
  throw new Error('Der eingehende Webhook benötigt einen eigenen Schlüssel.');
 return value;
}
async function loadInbound(){
 if(!inboundVault||inboundLoaded)return;
 if(inboundLoading)return inboundLoading;
 const loading=(async()=>{
  try{
   const rows=await inboundVault.read();
   if(!Array.isArray(rows)||rows.length>1)throw new Error();
   if(rows.length){localInbound=incomingSecret(rows[0]?.secret);inboundRemembered=true}
   inboundLoaded=true;inboundError='';
  }catch{inboundError='Der eingehende Webhook-Schlüssel konnte nicht aus dem macOS-Schlüsselbund geladen werden.'}
 })();
 inboundLoading=loading;
 try{await loading}finally{inboundLoading=null}
}
function inboundStatus(){
 return {endpoint:origin+'/webhooks/v1/incoming',configured:!!(localInbound||webhookSecret),local:!!localInbound,remembered:inboundRemembered,
  online:Date.now()-lastPoll<8000,lastSignedTestAt:lastSignedWebhookTest,
  vault:{available:!!inboundVault,error:inboundError}};
}
function updateInbound(input){
 return withOutbound(async()=>{
  await loadInbound();
  const next=input.remove===true?'':incomingSecret(input.secret);
  if(next&&next===localOutbound?.secret)throw new Error('Ein- und ausgehende Webhooks benötigen unterschiedliche Schlüssel.');
  const remember=!!next&&input.remember===true;
  if(inboundError){
   if(remember)throw new Error(inboundError);
   inboundLoaded=true;
  }
  if(remember||inboundRemembered){
   if(!inboundVault)throw new Error('Der macOS-Schlüsselbund ist gerade nicht verfügbar.');
   await inboundVault.write(remember?[{secret:next}]:[]);
  }
  if((localInbound||webhookSecret)!==(next||webhookSecret))lastSignedWebhookTest=null;
  localInbound=next;inboundRemembered=remember;
  return inboundStatus();
 });
}

const outgoingDeliveries=new Map();
const confirmedOutgoingDeliveries=new Map();
const webhookConfirmationWindow=30*60*1000;
export async function deliverWebhook(config, input, http=fetch) {
  if(!config)return {status:409,error:'Kein ausgehendes Webhook-Ziel eingerichtet.'};
  const validId=id=>typeof id==='string'&&/^[A-Za-z0-9_.-]{1,140}$/.test(id);
  if(!outboundTypes.includes(input?.type)||!validId(input.id)||!validId(input.recordId))
    return {status:400,error:'Ungültiges ausgehendes Webhook-Ereignis.'};
  const key=JSON.stringify([outboundTargetId(config),input.id,input.type,input.recordId]);
  const confirmed=confirmedOutgoingDeliveries.get(key);
  if(confirmed?.expiresAt>Date.now())return {status:200,result:{...confirmed.result,confirmationReused:true}};
  if(confirmed)confirmedOutgoingDeliveries.delete(key);
  const pending=outgoingDeliveries.get(key);
  if(pending)return pending;
  const delivery=postWebhook(config,{id:input.id,type:input.type,data:{recordId:input.recordId}},http);
  outgoingDeliveries.set(key,delivery);
  try{
    const outcome=await delivery;
    if(outcome.result?.accepted){
      confirmedOutgoingDeliveries.set(key,{result:outcome.result,expiresAt:Date.now()+webhookConfirmationWindow});
      if(confirmedOutgoingDeliveries.size>512)
        confirmedOutgoingDeliveries.delete(confirmedOutgoingDeliveries.keys().next().value);
    }
    return outcome;
  }
  finally{outgoingDeliveries.delete(key)}
}
const outgoingTargetCooldowns=new Map();
function outboundWebhookRetryHeaders(outcome){
  if(!Number.isFinite(outcome.retryAfterAt))return undefined;
  return {'Retry-After':String(Math.max(0,Math.ceil((outcome.retryAfterAt-Date.now())/1000)))};
}
async function postWebhook(config,event,http=fetch){
  if(!config)return {status:409,error:'Kein ausgehendes Webhook-Ziel eingerichtet.'};
  const targetId=outboundTargetId(config);
  const cooldown=outgoingTargetCooldowns.get(targetId);
  if(cooldown?.retryAfterAt>Date.now())return {status:429,retryable:true,webhookDeferred:true,...cooldown,
    error:'Das Webhook-Ziel hat um eine Pause gebeten.'};
  if(cooldown)outgoingTargetCooldowns.delete(targetId);
  const timestamp=String(Math.floor(Date.now()/1000));
  const body=JSON.stringify(event);
  const signature=createHmac('sha256',config.secret).update(timestamp+'.').update(body).digest('hex');
  try{
    const result=await http(config.url,{method:'POST',redirect:'error',signal:AbortSignal.timeout(6000),headers:{
      'Content-Type':'application/json','X-Outlook-Timestamp':timestamp,'X-Outlook-Signature':'sha256='+signature
    },body});
    void result.body?.cancel().catch(()=>{});
    const retryable=result.status>=500||[408,425,429].includes(result.status);
    if(result.ok)return {status:200,result:{accepted:true,targetStatus:result.status}};
    const retryAfter=retryable?result.headers?.get('Retry-After')?.trim():'';
    const now=Date.now();
    const retryAfterAt=!retryAfter?NaN:/^\d+$/.test(retryAfter)?now+Number(retryAfter)*1000:Date.parse(retryAfter);
    const validWait=retryAfterAt>now&&retryAfterAt<=8640000000000000;
    if(validWait&&[429,503].includes(result.status)&&retryAfterAt>(outgoingTargetCooldowns.get(targetId)?.retryAfterAt||0)){
      outgoingTargetCooldowns.set(targetId,{retryAfterAt,webhookTargetStatus:result.status});
      if(outgoingTargetCooldowns.size>50)outgoingTargetCooldowns.delete(outgoingTargetCooldowns.keys().next().value);
    }
    return {status:502,retryable,webhookTargetStatus:result.status,
      ...(validWait?{retryAfterAt}:{}),
      error:'Das Webhook-Ziel hat das Ereignis abgelehnt (HTTP '+result.status+').'};
  }catch{return {status:502,error:'Das Webhook-Ziel konnte den Empfang nicht bestätigen.'};}
}

const inboundTypes=['mail.received','task.created','task.completed','task.reopened','task.updated','task.due_changed','task.reminder_changed','task.importance_changed','task.my_day_changed','task.moved','task.step_created','task.step_updated','task.step_deleted','contact.created','contact.updated','contact.deleted','contact.restored','contact.group_created','contact.group_updated','contact.group_deleted','contact.group_restored','calendar.created','calendar.updated'];
const validInboundId=id=>typeof id==='string'&&/^[A-Za-z0-9_.-]{1,100}$/.test(id);
const validInboundEvent=(event,test=false)=>validInboundId(event?.id)&&(test||inboundTypes.includes(event.type))&&
  event.data&&typeof event.data==='object'&&!Array.isArray(event.data);
const inboundPendingLimit=64,inboundReceiptLimit=256,inboundQueueMaxBytes=5*1024*1024;
const inboundQueueError='Die lokale Webhook-Warteschlange konnte nicht gespeichert oder gelesen werden.';
let inboundQueue=null,inboundQueueOperations=Promise.resolve(),inboundClaim=null,inboundRetryAt=0;
const inboundEventKey=({type,id})=>type+':'+id;
function inboundFingerprint({type,id,data},version=2){
 const sortObjectKeys=(_key,value)=>value&&typeof value==='object'&&!Array.isArray(value)?
  Object.fromEntries(Object.keys(value).sort().map(key=>[key,value[key]])):value;
 return createHash('sha256').update(JSON.stringify({type,id,data},version===2?sortObjectKeys:undefined)).digest('hex');
}
const validInboundReceivedAt=value=>Number.isSafeInteger(value)&&value>=0&&value<=8640000000000000;
const validInboundHandoffCount=value=>value===undefined||(Number.isSafeInteger(value)&&value>=0);
const inboundHandoffCount=({handoffAttempts})=>handoffAttempts>0?{handoffAttempts}:{};
const inboundRejectionReasons=new Map([
 ['Dieser Webhook-Typ ist in Outlook nicht freigegeben.','permission'],
 ['Dieser Kalender ist nicht freigegeben.','scope'],
 ['Diese Aufgabenliste ist nicht freigegeben.','scope'],
 ['Ungültiges Webhook-Ereignis.','invalid'],
 ['Ein Textfeld fehlt oder ist ungültig.','invalid'],
 ['Geben Sie mindestens eine Änderung an.','invalid'],
 ['Ungültige E-Mail-Adresse.','invalid'],
 ['Ungültige Absenderadresse.','invalid'],
 ['Ungültiges Datum.','invalid'],
 ['Datum im Format JJJJ-MM-TT erwartet.','invalid'],
 ['Geben Sie mindestens ein erlaubtes Feld zur Terminänderung an.','invalid'],
 ['Unbekanntes Feld zur Kontaktänderung.','invalid'],
 ['Wählen Sie entweder die ganze Serie oder ein einzelnes Vorkommen.','invalid'],
 ['Erwartet wird nur die Kennung des Kontakts oder des Papierkorbeintrags.','invalid'],
 ['Diese lokale Aufgabe ist nicht verfügbar.','unavailable'],
 ['Dieser Aufgabenschritt ist nicht verfügbar.','unavailable'],
 ['Dieser Einzelkontakt ist nicht verfügbar.','unavailable'],
 ['Diese Kontaktliste ist nicht verfügbar.','unavailable'],
 ['Diese gelöschte Kontaktliste ist nicht verfügbar.','unavailable'],
 ['Dieser gelöschte Einzelkontakt ist nicht verfügbar.','unavailable'],
 ['Der Ordner für eingehende Webhook-E-Mails ist nicht verfügbar.','unavailable'],
 ['Termin wurde nicht gefunden.','unavailable'],
 ['Dieser Kontakt ist bereits vorhanden.','conflict']
]);
const knownInboundRejectionReasons=new Set(['processing_failed',...inboundRejectionReasons.values()]);

function withInboundQueue(operation){
 const pending=inboundQueueOperations.then(operation);
 inboundQueueOperations=pending.catch(()=>{});
 return pending;
}
async function checkInboundQueueDirectory(create=false){
 if(!inboundQueueDirectory)return;
 if(create)await mkdir(inboundQueueDirectory,{recursive:true,mode:0o700});
 const directory=await lstat(inboundQueueDirectory).catch(error=>{
  if(!create&&error.code==='ENOENT')return null;
  throw error;
 });
 if(directory&&(!directory.isDirectory()||directory.uid!==process.getuid()||(directory.mode&0o077)))
  throw new Error(inboundQueueError);
}
async function readInboundQueue(){
 if(inboundQueue)return inboundQueue;
 await checkInboundQueueDirectory();
 const file=await open(inboundQueueFile,fsConstants.O_RDONLY|fsConstants.O_NOFOLLOW|fsConstants.O_NONBLOCK).catch(error=>{
  if(error.code!=='ENOENT')throw error;
  return null;
 });
 if(!file)return inboundQueue={version:1,pending:[],receipts:[]};
 try{
  const stat=await file.stat();
  if(!stat.isFile()||stat.mode&0o077||stat.size>inboundQueueMaxBytes||
    (inboundQueueDirectory&&stat.uid!==process.getuid()))throw new Error(inboundQueueError);
  const state=JSON.parse(await file.readFile('utf8'));
  const keys=new Set();
  const unique=entry=>{
   const key=inboundEventKey(entry);
   if(keys.has(key))return false;
   keys.add(key);
   return true;
  };
  if(state?.version!==1||(state.enabled!==undefined&&typeof state.enabled!=='boolean')||
     !Array.isArray(state.pending)||state.pending.length>inboundPendingLimit||
     !Array.isArray(state.receipts)||state.receipts.length>inboundReceiptLimit||
     !state.pending.every(event=>validInboundEvent(event)&&
      validInboundHandoffCount(event.handoffAttempts)&&
      (event.receivedAt===undefined||validInboundReceivedAt(event.receivedAt))&&
      (event.firstHandedOffAt===undefined||validInboundReceivedAt(event.firstHandedOffAt))&&unique(event))||
     !state.receipts.every(receipt=>validInboundId(receipt?.id)&&inboundTypes.includes(receipt.type)&&
      validInboundHandoffCount(receipt.handoffAttempts)&&
      /^[a-f0-9]{64}$/.test(receipt.fingerprint)&&(receipt.fingerprintVersion===undefined||receipt.fingerprintVersion===2)&&
      ['processed','rejected','discarded'].includes(receipt.state)&&
      (receipt.reason===undefined||(receipt.state==='rejected'&&knownInboundRejectionReasons.has(receipt.reason)))&&
      (receipt.receivedAt===undefined||validInboundReceivedAt(receipt.receivedAt))&&
      (receipt.settledAt===undefined||validInboundReceivedAt(receipt.settledAt))&&
      (receipt.firstHandedOffAt===undefined||receipt.state==='discarded'&&validInboundReceivedAt(receipt.firstHandedOffAt))&&unique(receipt)))
   throw new Error(inboundQueueError);
  return inboundQueue=state;
 }finally{await file.close()}
}
async function writeInboundQueue(state){
 const serialized=JSON.stringify(state);
 if(Buffer.byteLength(serialized)>inboundQueueMaxBytes)throw new Error(inboundQueueError);
 await checkInboundQueueDirectory(true);
 const temp=inboundQueueFile+'.'+randomBytes(12).toString('hex')+'.tmp';
 const file=await open(temp,'wx',0o600);
 try{
  try{
   await file.writeFile(serialized);
   await file.sync();
  }finally{await file.close()}
  await rename(temp,inboundQueueFile);
  inboundQueue=state;
 }catch(error){
  await unlink(temp).catch(()=>{});
  throw error;
 }
}
function durableWebhookSummary(entry,state){
 const {id,type,reason,receivedAt,settledAt,firstHandedOffAt}=entry;
 return {id,type,state,
  ...inboundHandoffCount(entry),
  ...(state==='rejected'&&reason?{reason}:{}),
  ...(receivedAt===undefined?{}:{receivedAt}),
  ...(state==='pending'||settledAt===undefined?{}:{settledAt}),
  ...(firstHandedOffAt===undefined?{}:{
   execution:state==='pending'&&inboundDeliveryActive(entry)?'in_progress':'unknown',firstHandedOffAt
  })};
}
async function queueDurableWebhook(res,{type,id,data}){
 const event={type,id,data};
 const key=inboundEventKey(event),fingerprint=inboundFingerprint(event);
 try{
  const outcome=await withInboundQueue(async()=>{
   const queue=await readInboundQueue();
   const pending=queue.pending.find(item=>inboundEventKey(item)===key);
   const receipt=queue.receipts.find(item=>inboundEventKey(item)===key);
   if((pending&&inboundFingerprint(pending)!==fingerprint)||
    (receipt&&receipt.fingerprint!==(receipt.fingerprintVersion===2?fingerprint:inboundFingerprint(event,1))))
    return {status:409,error:'Diese Ereignis-ID wurde mit anderen Daten verwendet.'};
   if(pending||receipt)
    return {status:202,result:{accepted:true,duplicate:true,...durableWebhookSummary(receipt||pending,receipt?.state||'pending')}};
   if(!inboundQueueEnabled(queue))return null;
   if(queue.pending.length>=inboundPendingLimit)
    return {status:429,error:'Die lokale Webhook-Warteschlange ist voll.'};
   await writeInboundQueue({...queue,pending:[...queue.pending,{...event,receivedAt:Date.now(),handoffAttempts:0}]});
   return {status:202,result:{accepted:true,id,state:'pending',duplicate:false}};
  });
  if(!outcome)return false;
  if(!res.destroyed)respond(res,outcome.status,outcome.result?{result:outcome.result}:{error:outcome.error},
   outcome.status===429?{'Retry-After':'15'}:undefined);
 }catch{
  if(!res.destroyed)respond(res,503,{error:inboundQueueError});
 }
 return true;
}
function nextDurableWebhook({mailPaused=false,ownerToken}={}){
 return withInboundQueue(async()=>{
  const now=Date.now();
  if(now<inboundRetryAt||inboundClaim?.until>now||inboundClaim&&mailApiOwner.holdsClaim(inboundClaim.id))return null;
  const queue=await readInboundQueue();
  const {pending}=queue;
  if(!pending.length)return null;
  const previous=inboundClaim?pending.indexOf(inboundClaim.event):-1;
  const index=Array.from({length:pending.length},(_,offset)=>(previous+1+offset)%pending.length)
   .find(index=>(!mailPaused||!pending[index].type.startsWith('mail.'))&&mailApiOwner.mayClaim({action:'webhook.incoming',input:pending[index]},ownerToken));
  if(index===undefined)return null;
  let event=pending[index];
  if(event.firstHandedOffAt===undefined||event.handoffAttempts!==undefined){
   event={...event,firstHandedOffAt:event.firstHandedOffAt??now,
    ...(event.handoffAttempts===undefined?{}:{handoffAttempts:Math.min(event.handoffAttempts+1,Number.MAX_SAFE_INTEGER)})};
   const next=pending.slice();
   next[index]=event;
   await writeInboundQueue({...queue,pending:next});
  }
  const id='webhook-queue-'+randomBytes(16).toString('hex');
  const job={id,action:'webhook.incoming',input:{id:event.id,type:event.type,data:event.data}};
  if(inboundClaim)await mailApiOwner.abandon(inboundClaim.id);
  await mailApiOwner.claim(id,job,ownerToken);
  inboundClaim={id,event,job,until:Date.now()+15000};
  return job;
 });
}
const inboundQueueEnabled=queue=>!!inboundQueueOverride||queue.enabled===true||queue.pending.length>0;
function durableWebhookQueueSummary(queue){
 return {enabled:inboundQueueEnabled(queue),pending:queue.pending.length,...(queue.receipts.length?{receipts:queue.receipts.length}:{}),
  ...(inboundQueueDirectory?{configurable:true}:{})};
}
function durableWebhookStatus(){
 if(!inboundQueueFile)return undefined;
 return withInboundQueue(async()=>durableWebhookQueueSummary(await readInboundQueue()))
  .catch(()=>({enabled:!!inboundQueueOverride,error:true,...(inboundQueueDirectory?{configurable:true}:{})}));
}
function configureDurableWebhookQueue(input){
 return withInboundQueue(async()=>{
  if(!inboundQueueDirectory)return {status:409,error:inboundQueueOverride?
    'Die Webhook-Warteschlange wird beim Serverstart konfiguriert.':
    'Diese App unterstützt hier keine lokale Webhook-Warteschlange.'};
  if(typeof input?.enabled!=='boolean'||Object.keys(input).length!==1)
   return {status:400,error:'Erwartet wird eine Einstellung zum Aktivieren oder Deaktivieren.'};
  const queue=await readInboundQueue();
  if(!input.enabled&&queue.pending.length)
   return {status:409,error:'Warten Sie, bis die gespeicherten Webhook-Ereignisse verarbeitet sind.'};
  const next={...queue,enabled:input.enabled};
  if(queue.enabled!==next.enabled)await writeInboundQueue(next);
  return {status:200,queue:durableWebhookQueueSummary(next)};
 }).catch(()=>({status:503,error:inboundQueueError}));
}
const inboundDeliveryActive=event=>inboundClaim?.event===event&&inboundClaim.until>Date.now();
function listDurableWebhooks(){
 return withInboundQueue(async()=>{
  if(!inboundQueueFile)return {status:409,error:'Die Webhook-Warteschlange ist ausgeschaltet.'};
  const {pending,receipts}=await readInboundQueue();
  return {status:200,entries:pending.map(event=>({id:event.id,type:event.type,claimed:inboundDeliveryActive(event),
   ...inboundHandoffCount(event),
   ...(event.firstHandedOffAt===undefined?{}:{firstHandedOffAt:event.firstHandedOffAt}),
   ...(event.receivedAt===undefined?{}:{receivedAt:event.receivedAt})})),
   receipts:receipts.slice(0,30).map(({id,type,state,settledAt,reason,firstHandedOffAt,handoffAttempts})=>({id,type,state,
    ...inboundHandoffCount({handoffAttempts}),
    ...(firstHandedOffAt===undefined?{}:{firstHandedOffAt}),
    ...(settledAt===undefined?{}:{settledAt}),...(reason?{reason}:{})}))};
 }).catch(()=>({status:503,error:inboundQueueError}));
}
function settleDurableWebhook(queue,event,state,reason=''){
 const receipt={id:event.id,type:event.type,fingerprint:inboundFingerprint(event),fingerprintVersion:2,state,settledAt:Date.now(),
  ...inboundHandoffCount(event),
  ...(event.receivedAt===undefined?{}:{receivedAt:event.receivedAt}),
  ...(state==='discarded'&&event.firstHandedOffAt!==undefined?{firstHandedOffAt:event.firstHandedOffAt}:{}),
  ...(reason?{reason}:{})};
 return writeInboundQueue({...queue,pending:queue.pending.filter(item=>item!==event),
  receipts:[receipt,...queue.receipts].slice(0,inboundReceiptLimit)});
}
function discardDurableWebhook(input){
 return withInboundQueue(async()=>{
  if(!inboundQueueFile)return {status:409,error:'Die Webhook-Warteschlange ist ausgeschaltet.'};
  if(!validInboundId(input?.id)||!inboundTypes.includes(input?.type)||Object.keys(input).length!==2)
   return {status:400,error:'Erwartet werden Ereignistyp und Ereignis-ID.'};
  const queue=await readInboundQueue();
  const event=queue.pending.find(item=>item.type===input.type&&item.id===input.id);
  if(!event)return {status:404,error:'Das Ereignis wartet nicht mehr auf Verarbeitung.'};
  if(inboundDeliveryActive(event))return {status:409,error:'Outlook verarbeitet das Ereignis gerade. Aktualisieren Sie die Liste.'};
  await settleDurableWebhook(queue,event,'discarded');
  if(inboundClaim?.event===event)inboundClaim=null;
  return {status:200,discarded:true};
 }).catch(()=>({status:503,error:inboundQueueError}));
}
function finishDurableWebhook(result,ownerToken){
 return withInboundQueue(async()=>{
  if(inboundClaim?.id!==result.id)return 404;
  if(typeof result.ok!=='boolean')return 400;
  return mailApiOwner.finish(result.id,inboundClaim.job,ownerToken,async()=>{
  if(!result.ok&&result.error==='Der Webhook-Empfang ist pausiert.'){
   inboundClaim=null;
   inboundRetryAt=Date.now()+15000;
   return 200;
  }
  const queue=await readInboundQueue();
  const reason=result.ok?'':inboundRejectionReasons.get(result.error)||'processing_failed';
  await settleDurableWebhook(queue,inboundClaim.event,result.ok?'processed':'rejected',reason);
  inboundClaim=null;
  return 200;
  });
 });
}
function lookupDurableWebhook(id,data){
 if(Object.keys(data).length!==1||!inboundTypes.includes(data.type))
  return {status:400,error:'Geben Sie den Typ des gespeicherten Webhook-Ereignisses an.'};
 return withInboundQueue(async()=>{
  const missing={status:404,error:'Kein gespeichertes Ereignis mit diesem Typ und dieser ID gefunden.'};
  if(!inboundQueueFile)return missing;
  const queue=await readInboundQueue();
  const {type}=data;
  const receipt=queue.receipts.find(item=>item.id===id&&item.type===type);
  if(receipt)return {status:200,result:durableWebhookSummary(receipt,receipt.state)};
  const event=queue.pending.find(item=>item.id===id&&item.type===type);
  if(event)return {status:200,result:durableWebhookSummary(event,'pending')};
  return missing;
 }).catch(()=>({status:503,error:inboundQueueError}));
}

async function handleWebhook(req,res) {
  if(!webhookSecret)await loadInbound();
  if(!localInbound&&!webhookSecret)return respond(res,404,{error:'Webhook ist nicht eingerichtet.'});
  const timestamp=req.headers['x-outlook-timestamp'];
  const signature=req.headers['x-outlook-signature'];
  if(typeof timestamp!=='string'||!/^\d{10}$/.test(timestamp)||
     Math.abs(Date.now()/1000-Number(timestamp))>300||
     typeof signature!=='string'||!/^sha256=[a-f0-9]{64}$/.test(signature)){
    return respond(res,401,{error:'Gültige Webhook-Signatur erforderlich.'});
  }
  let raw;
  try{raw=await rawJson(req,65536,{respondBeforeClose:true})}
  catch(error){
    if(error instanceof UnsupportedMediaType)
      return respond(res,415,{error:'Der Webhook erwartet den Content-Type application/json.'});
    if(!(error instanceof RequestBodyTooLarge))throw error;
    return respond(res,413,{error:error.message},{Connection:'close'});
  }
  if(webhookSecret)await loadInbound();
  // A slow request body must not extend the signed event's acceptance window.
  if(Math.abs(Date.now()/1000-Number(timestamp))>300)
    return respond(res,401,{error:'Gültige Webhook-Signatur erforderlich.'});
  const digest=createHmac('sha256',localInbound||webhookSecret).update(timestamp+'.').update(raw).digest('hex');
  if(!equal(signature,'sha256='+digest))return respond(res,401,{error:'Gültige Webhook-Signatur erforderlich.'});
  let event;
  try{
    event=parseUtf8Json(raw);
  }catch{
    return respond(res,400,{error:'Der Webhook erwartet gültiges JSON in UTF-8 ohne Byte Order Mark.'});
  }
  const signedTest=event?.type==='webhook.test'||event?.type==='webhook.delivery_test';
  const statusQuery=event?.type==='webhook.status';
  if(!validInboundEvent(event,signedTest||statusQuery)){
    return respond(res,400,{error:'Erwartet werden eine Ereignis-ID, ein unterstützter Typ und ein Datenobjekt.'});
  }
  if(signedTest&&Object.keys(event.data).length)
    return respond(res,400,{error:'Ein Testereignis erwartet ein leeres Datenobjekt.'});
  if(event.type==='webhook.test'){
    lastSignedWebhookTest=new Date().toISOString();
    return respond(res,200,{result:{accepted:true,test:true}});
  }
  if(statusQuery){
    const {status,...value}=await lookupDurableWebhook(event.id,event.data);
    if(!res.destroyed)return respond(res,status,value);
    return;
  }
  if(inboundQueueFile&&!signedTest&&await queueDurableWebhook(res,event))return;
  if(Date.now()-lastPoll>=8000)
    return respond(res,503,{error:'Gekoppelten Outlook-Tab geöffnet lassen.'},{'Retry-After':'10'});
  return queueJob(res,'webhook.incoming',event);
}

const sprachwerkBundleId='local.sprachwerk.prototype';
export async function openSprachwerkApp({
  signal,
  platform=process.platform, resource=import.meta.url, userApplications=join(homedir(),'Applications'),
  listFolders=async root=>(await readdir(root,{withFileTypes:true}).catch(()=>[]))
    .filter(entry=>entry.isDirectory()).map(entry=>entry.name),
  launch=args=>new Promise(resolve=>execFile('/usr/bin/open',args,{timeout:5000,signal},error=>resolve(!error))),
  bundleId=path=>new Promise(resolve=>execFile('/usr/libexec/PlistBuddy',
    ['-c','Print :CFBundleIdentifier',path+'/Contents/Info.plist'],{timeout:1500,signal},
    (error,stdout)=>resolve(error?'':stdout.trim())))
}={}){
  if(platform!=='darwin'||signal?.aborted)return {opened:false,detected:false};
  const resources=new URL('.',resource);
  const roots=[fileURLToPath(resources)];
  if(resources.pathname.endsWith('.app/Contents/Resources/'))roots.push(fileURLToPath(new URL('../../../',resources)));
  roots.push('/Applications',userApplications);
  let detected=false;
  const uniqueRoots=[...new Set(roots.map(root=>join(root,'.')))];
  const standardAppNames=['sayittype.app','Sprachwerk.app'];
  const openIn=async(root,apps=standardAppNames)=>{
    for(const app of apps){
      if(signal?.aborted)return false;
      const path=join(root,app);
      const identifier=await bundleId(path);
      if(signal?.aborted)return false;
      if(identifier!==sprachwerkBundleId)continue;
      detected=true;
      if(await launch([path]))return true;
    }
    return false;
  };
  for(const root of uniqueRoots){
    if(signal?.aborted)return {opened:false,detected};
    if(await openIn(root))return {opened:true,detected};
  }
  for(const root of uniqueRoots){
    if(signal?.aborted)return {opened:false,detected};
    const folders=(await listFolders(root))
      .filter(name=>/^(?:sprachwerk|sayittype)(?:$|[ _-])/i.test(name)&&!/\.app$/i.test(name))
      .sort((a,b)=>b.localeCompare(a,'de',{numeric:true}));
    for(const folder of folders){
      if(signal?.aborted)return {opened:false,detected};
      const release=join(root,folder);
      if(await openIn(release))return {opened:true,detected};
      const renamedApps=(await listFolders(release)).filter(name=>/\.app$/i.test(name)&&!standardAppNames.includes(name));
      if(signal?.aborted)return {opened:false,detected};
      if(await openIn(release,renamedApps))return {opened:true,detected};
    }
  }
  return {opened:signal?.aborted?false:await launch(['-b',sprachwerkBundleId]),detected};
}

export async function openSprachwerkDictation(url,options={}){
 return launchSprachwerk(url,{resource:import.meta.url,...options});
}

export async function handler(req, res) {
  if (req.headers.host !== host || (req.headers.origin && req.headers.origin !== origin)) {
    return respond(res, 403, {error:'Lokaler Zugriff erforderlich.'});
  }
  if(localServerStopped)return respond(res,503,{error:'Outlook Lokal wird gerade beendet. Es wurde kein neuer Auftrag gestartet.',code:'local-server-stopping'});
  if(await calendarAssetRoute(req,res))return;
  if(await mailStorageAssetRoute(req,res))return;
  const requestUrl=new URL(req.url,origin);
  if(/^\/(?:bridge\/sprachwerk\/dictation|sprachwerk\/v1\/dictation)\//.test(requestUrl.pathname)&&
     await dictationRoute(req,res,{manager:sprachwerkDictation,browserAuthorized:equal(req.headers['x-outlook-bridge'],browserKey)}))return;
  const path=requestUrl.pathname;
  if((['/webhooks/v1/facebook-messenger','/webhooks/v1/instagram-messaging'].includes(path)||/^\/bridge\/channels\/(facebook|instagram)\/push\//.test(path))&&await metaInboxPushRoute(req,res,{social,browserAuthorized:equal(req.headers['x-outlook-bridge'],browserKey),respond}))return;
  if((path==='/webhooks/v1/whatsapp'||path.startsWith('/bridge/channels/whatsapp/inbox/'))&&await whatsappInboxRoute(req,res,{social,browserAuthorized:equal(req.headers['x-outlook-bridge'],browserKey),respond}))return;
  if(req.method==='GET'&&path==='/oauth/google/callback'&&contactImport.ownsState(requestUrl.searchParams.get('state'))){await contactImport.callback(req,res);return;}
  if(req.method==='GET'&&path==='/oauth/google/callback'&&contactPhotos.ownsState(requestUrl.searchParams.get('state'))){await contactPhotos.callback(req,res);return;}
  if(req.method==='GET'&&path==='/oauth/google/callback'&&googleFreeBusy.ownsState(requestUrl.searchParams.get('state'))){
    let success=false;try{await googleFreeBusy.finish(requestUrl.searchParams);success=true}catch{}
    res.writeHead(success?200:400,{'Content-Type':'text/html; charset=utf-8','Cache-Control':'no-store','Referrer-Policy':'no-referrer','Content-Security-Policy':"default-src 'none'; frame-ancestors 'none'; base-uri 'none'"});
    return res.end(success?'<!doctype html><html lang="de"><meta charset="utf-8"><title>Verfügbarkeitszugriff freigegeben</title><h1>Verfügbarkeitszugriff freigegeben</h1><p>Schließen Sie diesen Tab und wählen Sie in Outlook Lokal „Anmeldung prüfen“. Es wurden keine Verfügbarkeiten abgefragt oder Termine geändert.</p></html>':'<!doctype html><html lang="de"><meta charset="utf-8"><title>Freigabe nicht abgeschlossen</title><h1>Freigabe nicht abgeschlossen</h1><p>Kehren Sie zu Outlook Lokal zurück und prüfen Sie dort die Anmeldung.</p></html>');
  }
  if(req.method==='GET'&&path==='/oauth/google/callback'&&gmailVacation.ownsState(requestUrl.searchParams.get('state'))){
    let success=false;try{await gmailVacation.finish(requestUrl.searchParams);success=true}catch{}
    res.writeHead(success?200:400,{'Content-Type':'text/html; charset=utf-8','Cache-Control':'no-store','Referrer-Policy':'no-referrer',
     'Content-Security-Policy':"default-src 'none'; frame-ancestors 'none'; base-uri 'none'"});
    return res.end(success?'<!doctype html><html lang="de"><meta charset="utf-8"><title>Gmail-Abwesenheit freigegeben</title><h1>Gmail-Abwesenheit freigegeben</h1><p>Schließen Sie diesen Tab und wählen Sie in Outlook Lokal „Anmeldung prüfen“. Die Abwesenheitsantwort wurde noch nicht geändert.</p></html>':'<!doctype html><html lang="de"><meta charset="utf-8"><title>Freigabe nicht abgeschlossen</title><h1>Freigabe nicht abgeschlossen</h1><p>Kehren Sie zu Outlook Lokal zurück und prüfen Sie dort die Anmeldung.</p></html>');
  }
  if(req.method==='GET'&&path==='/oauth/google/callback'){
    if(!google)return respond(res,404,{error:'Google-Anmeldung ist nicht eingerichtet.'});
    const state=requestUrl.searchParams.get('state');
    const calendar=calendarOAuth?.ownsState(state);
    let success=false;
    try{
      if(calendar){
        try{await googleCalendar.connect(await calendarOAuth.finish(requestUrl.searchParams))}
        finally{calendarOAuth.complete(state)}
      }else await mailGoogleLifecycle.complete(state,async()=>{
        try{return await mailbox.connectGoogle(await google.finish(requestUrl.searchParams))}
        finally{google.complete(state)}
      });
      success=true;
    }catch{}
    res.writeHead(success?200:400,{'Content-Type':'text/html; charset=utf-8','Cache-Control':'no-store','Referrer-Policy':'no-referrer',
      'Content-Security-Policy':"default-src 'none'; frame-ancestors 'none'; base-uri 'none'"});
    return res.end(calendar&&success
      ?'<!doctype html><html lang="de"><meta charset="utf-8"><title>Google-Kalender verbunden</title><h1>Google-Kalender verbunden</h1><p>Schließen Sie diesen Tab und aktualisieren Sie die Liste in Outlook Lokal.</p></html>'
      :success
      ?'<!doctype html><html lang="de"><meta charset="utf-8"><title>Google-Konto verbunden</title><h1>Google-Konto verbunden</h1><p>Schließen Sie diesen Tab und wählen Sie in Outlook „Anmeldung prüfen“.</p></html>'
      :'<!doctype html><html lang="de"><meta charset="utf-8"><title>Google-Anmeldung fehlgeschlagen</title><h1>Google-Anmeldung fehlgeschlagen</h1><p>Prüfen Sie die E-Mail-Adresse, die Google-Freigabe und ein eventuell bereits gespeichertes Konto. Kehren Sie dann zu Outlook zurück.</p></html>');
  }
  if (req.method === 'GET' && path === '/') {
    res.writeHead(200, {'Content-Type':'text/html; charset=utf-8','Cache-Control':'no-store',
      'Content-Security-Policy':"default-src 'none'; script-src 'unsafe-inline' "+origin+"/calendar-assets/ "+origin+"/mail-storage-assets/; style-src 'unsafe-inline'; img-src data: blob: https:; connect-src 'self'; worker-src 'none'; frame-src 'none'; object-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"});
    return res.end(page);
  }
  if(req.method==='POST'&&path==='/webhooks/v1/incoming')return handleWebhook(req,res);
  if(path.startsWith('/bridge/contacts/import/google/')&&await contactImport.route(req,res))return;
  if(path.startsWith('/bridge/contacts/photos/')&&await contactPhotos.route(req,res))return;
  if(path.startsWith('/bridge/mail/translation/')&&await translation(req,res))return;
  if((path.startsWith('/bridge/mail/smime-compose/')||path.startsWith('/bridge/mail/smime-protection/'))&&await smimeComposeApp.route(req,res))return;
  if(path.startsWith('/bridge/mail/smime/')&&await smimeApp.route(req,res))return;
  if(path.startsWith('/bridge/mail/fastmail/migration-')&&await fastmailStorageApp.route(req,res))return;
  if(path.startsWith('/bridge/mail/fastmail/')&&await fastmailApp.route(req,res))return;
  if(path.startsWith('/scheduling/v1/')&&await schedulingRoutes(req,res))return;
  if (path.startsWith('/bridge/')) {
    if (!equal(req.headers['x-outlook-bridge'], browserKey)) return respond(res, 403, {error:'Browser muss gekoppelt werden.'});
    if(path.startsWith('/bridge/mail/unsubscribe/')&&await mailUnsubscribeApp.route(req,res))return;
    if(path.startsWith('/bridge/mail/inbox-images/')&&await inboxImages.route(req,res))return;
    if(path.startsWith('/bridge/calendar/polls')&&await schedulingRoutes(req,res))return;
    if(path.startsWith('/bridge/connector/')&&await connectorRoute(req,res,{client:publicConnector,respond,readJson:json}))return;
    if(path.startsWith('/bridge/mail/yahoo/')&&await yahooApp.route(req,res))return;
    if(req.method==='POST'&&['/bridge/dav/sync','/bridge/dav/commit','/bridge/dav/discard'].includes(path)){
      const controller=new AbortController();
      const abort=()=>controller.abort();
      res.once('close',abort);
      try{
        const {id,profile,pendingId,sourceIdentityDigest:expectedSourceIdentity}=await json(req,4096);
        const action=path.split('/').at(-1);
        const uuid=value=>typeof value==='string'&&/^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/.test(value);
        if(!uuid(id)||!uuid(profile)||(action!=='sync'&&!uuid(pendingId)))return respond(res,400,{error:'Ungültige DAV-Synchronisierungsdaten.'});
        if(!davSyncDirectory)return respond(res,409,{error:'Die gespeicherte DAV-Ansicht benötigt Outlook Lokal für macOS.'});
        const signal=controller.signal;
        const {status,result}=await davAccounts.withAccount(id,async config=>{
          const sourceIdentityDigest=davStableIdentityDigest(config);
          if(expectedSourceIdentity!==undefined&&expectedSourceIdentity!==sourceIdentityDigest)
            return {status:409,result:{error:'Die DAV-Quelle wurde geändert. Laden Sie die Verbindung erneut.',sourceChanged:true}};
          const scope=createHash('sha256').update(JSON.stringify([config.kind,config.url,config.username,profile])).digest('hex');
          const journal=davSyncJournal(join(davSyncDirectory,id,scope));
          const session=davSyncSession(journal,(_,operation,options,signal)=>requestDav({action:operation,config,...options},signal));
          signal.throwIfAborted();
          const outcome=action==='sync'?await session.prepare(id,signal):await session[action](id,pendingId);
          return {status:200,result:{...outcome,...(outcome.ok?{sourceIdentityDigest}:{})}};
        });
        if(!signal.aborted)return respond(res,status,result);
      }catch(error){
        if(!controller.signal.aborted)return respond(res,error.code==='stale'?409:422,{
          error:error.code==='stale'?'Der DAV-Abgleich hat sich parallel geändert. Öffnen Sie die Sammlung erneut.':
           'Der DAV-Abgleich konnte nicht abgeschlossen werden.'
        });
      }finally{res.removeListener('close',abort)}
      return;
    }
    if((req.method==='GET'&&['/bridge/dav/writes/pending','/bridge/dav/writes/history'].includes(path))||
       (req.method==='POST'&&['/bridge/dav/writes/status','/bridge/dav/writes/recover','/bridge/dav/writes/associate','/bridge/dav/writes/review','/bridge/dav/writes/close-create-unknown'].includes(path))){
      try{
        const name=path.split('/').at(-1),action=name==='close-create-unknown'?'closeCreateUnknown':name,input=['pending','history'].includes(action)?undefined:await json(req,4096);
        const {status,result}=await davSourceWrites[action](input);return respond(res,status,result);
      }catch{return respond(res,422,{error:'Der private DAV-Änderungsstatus konnte nicht gelesen werden.'})}
    }
    if(req.method==='POST'&&['fields','prepare','confirm','status','recover','close-unknown'].some(action=>path==='/bridge/dav/calendar-edit/single/'+action)){
      const controller=new AbortController(),abort=()=>controller.abort();res.once('close',abort);
      try{const action=path.split('/').at(-1),name=action==='close-unknown'?'closeUnknown':action;const {status,result}=await davSingleEdits[name](await json(req,['prepare','close-unknown'].includes(action)?12288:4096),controller.signal);if(!controller.signal.aborted)return respond(res,status,result);}
      catch{if(!controller.signal.aborted)return respond(res,422,{error:'Die einzelne DAV-Änderung konnte nicht bestätigt werden. Lesen Sie ihren Status erneut.'});}
      finally{res.removeListener('close',abort)}return;
    }
    if(req.method==='POST'&&['/bridge/dav/contact-edit/fields','/bridge/dav/contact-edit/prepare','/bridge/dav/contact-edit/confirm','/bridge/dav/calendar-edit/fields','/bridge/dav/calendar-edit/prepare','/bridge/dav/calendar-edit/confirm','/bridge/dav/create/prepare','/bridge/dav/create/confirm','/bridge/dav/delete/prepare','/bridge/dav/delete/confirm'].includes(path)){
      const controller=new AbortController();
      const abort=()=>controller.abort();
      res.once('close',abort);
      try{
        const action=path.split('/').at(-1);
        const edits=path.startsWith('/bridge/dav/delete/')?davRemovedEntries:
         path.startsWith('/bridge/dav/create/')?davNewEntries:
         path.startsWith('/bridge/dav/calendar-edit/')?davCalendarEdits:davContactEdits;
        const {status,result}=await edits[action](await json(req,action==='prepare'?12288:4096),controller.signal);
        if(!controller.signal.aborted)return respond(res,status,result);
      }catch{
        if(!controller.signal.aborted)return respond(res,422,{error:'Die Änderung konnte nicht bestätigt werden. Aktualisieren Sie die Serveransicht.'});
      }finally{res.removeListener('close',abort)}
      return;
    }
    if(req.method==='POST'&&path==='/bridge/dav/dns'){
      try{
        const input=await json(req,2048);
        if(!input||Object.keys(input).length!==2||!Object.hasOwn(input,'kind')||!Object.hasOwn(input,'domain'))
          return respond(res,400,{error:'Geben Sie eine E-Mail-Domain und einen Sammlungstyp ein.'});
        const result=await discoverDavDomain(input.kind,input.domain);
        return respond(res,result.status==='invalid'?400:200,result);
      }catch{return respond(res,400,{error:'Die DNS-Suche konnte nicht gestartet werden.'})}
    }
    if(req.method==='GET'&&path==='/bridge/dav/accounts'){
      const {status,result}=await davAccounts.list();
      return respond(res,status,result);
    }
    if(req.method==='POST'&&['/bridge/dav/check','/bridge/dav/read','/bridge/dav/discover','/bridge/dav/save','/bridge/dav/forget','/bridge/dav/status','/bridge/dav/updatePassword'].includes(path)){
      const controller=new AbortController();
      const abort=()=>controller.abort();
      res.once('close',abort);
      try{
        const input=await json(req,20000);
        const action=path.split('/').at(-1);
        const managed=['save','forget','status','updatePassword'].includes(action)||(['check','read'].includes(action)&&Object.hasOwn(input||{},'id'));
        const {status,result}=managed?await davAccounts[action](input,controller.signal):await davBridge(action,input,controller.signal);
        if(!controller.signal.aborted)return respond(res,status,result);
      }catch{
        if(!controller.signal.aborted)return respond(res,400,{error:'Die DAV-Eingaben konnten nicht gelesen werden.'});
      }finally{res.removeListener('close',abort)}
      return;
    }
    if(req.method==='GET'&&path==='/bridge/calendar/google'){
      const vault=await googleCalendar.restore();
      return respond(res,200,{available:!!calendarOAuth,accounts:googleCalendar.list(),vault});
    }
    if(req.method==='POST'&&path==='/bridge/calendar/google/start'){
      if(!calendarOAuth)return respond(res,409,{error:'Google-Anmeldung ist nicht eingerichtet.'});
      try{
        const {email,remember,write}=parseUtf8Json(await rawJson(req,2048,{respondBeforeClose:true}));
        if(remember===true){
          const vault=await googleCalendar.restore();
          if(!vault.available||vault.error)return respond(res,409,{error:vault.error||'Der macOS-Schlüsselbund ist nicht verfügbar.'});
        }
        return respond(res,200,{url:calendarOAuth.start(email,{remember:remember===true,write:write===true})});
      }catch(error){return respond(res,400,{error:error.message})}
    }
    if(req.method==='POST'&&path==='/bridge/calendar/google/forget'){
      try{
        const {id}=await json(req,2048);
        return respond(res,200,{accounts:await googleCalendar.forget(id)});
      }catch(error){return respond(res,400,{error:error.message})}
    }
    if(req.method==='POST'&&path==='/bridge/calendar/google/api/invalidate'){
      try{
        const input=parseUtf8Json(await rawJson(req,1024,{respondBeforeClose:true}));
        if(!input||typeof input!=='object'||Array.isArray(input)||Object.keys(input).length)return respond(res,400,{error:'Ungültiger Google-Freigabeabbruch.'});
        googleCalendarApi.invalidate();return respond(res,200,{ok:true});
      }catch(error){return respond(res,error instanceof RequestBodyTooLarge?413:400,{error:error.message})}
    }
    if(req.method==='POST'&&path==='/bridge/calendar/google/api/execute'){
      const controller=new AbortController(),abort=()=>controller.abort(),closed=()=>{if(!res.writableEnded)abort()};req.once?.('aborted',abort);res.once('close',closed);
      let parsed=false;
      try{
        const body=parseUtf8Json(await rawJson(req,32768,{respondBeforeClose:true}));
        parsed=true;
        if(!body||typeof body!=='object'||Array.isArray(body)||Object.keys(body).sort().join(',')!=='approval,jobId')return respond(res,400,{error:'Ungültiger Google-API-Auftrag.'});
        const result=await googleCalendarApi.execute(body.jobId,body.approval,controller.signal);
        if(!controller.signal.aborted)return respond(res,200,{result});
      }catch(error){if(!controller.signal.aborted)return respond(res,error.status||(error instanceof RequestBodyTooLarge?413:parsed?409:400),{error:error.message})}
      finally{req.removeListener?.('aborted',abort);res.removeListener('close',closed)}return;
    }
    if(req.method==='POST'&&path==='/bridge/availability/api/invalidate'){
      try{const input=parseUtf8Json(await rawJson(req,1024,{respondBeforeClose:true}));if(!input||typeof input!=='object'||Array.isArray(input)||Object.keys(input).length)return respond(res,400,{error:'Ungültiger Freigabeabbruch.'});availabilityApi.invalidate();return respond(res,200,{ok:true})}catch(error){return respond(res,400,{error:error.message})}
    }
    if(req.method==='POST'&&path==='/bridge/availability/api/execute'){
      const controller=new AbortController(),abort=()=>controller.abort(),closed=()=>{if(!res.writableEnded)abort()};req.once?.('aborted',abort);res.once('close',closed);let parsed=false;
      try{const body=parseUtf8Json(await rawJson(req,32768,{respondBeforeClose:true}));parsed=true;if(!body||typeof body!=='object'||Array.isArray(body)||Object.keys(body).sort().join(',')!=='approval,jobId')return respond(res,400,{error:'Ungültiger Verfügbarkeitsauftrag.'});const result=await availabilityApi.execute(body.jobId,body.approval,controller.signal);if(!controller.signal.aborted)return respond(res,200,{result})}
      catch(error){if(!controller.signal.aborted)return respond(res,error instanceof RequestBodyTooLarge?413:error instanceof UnsupportedMediaType?415:parsed?error.status||409:400,{error:parsed?error.message:'Die Eingaben müssen gültiges UTF-8-JSON sein.'})}
      finally{req.removeListener?.('aborted',abort);res.removeListener('close',closed)}return;
    }
    if(req.method==='GET'&&path==='/bridge/dav/freebusy/list'){
      try{return respond(res,200,await davFreeBusy.list(davFreeBusyBrowserOwner))}catch(error){return respond(res,error.status||409,{error:error.message,code:error.code})}
    }
    if(req.method==='POST'&&/^\/bridge\/dav\/freebusy\/(discover|verify|query)$/.test(path)){
      const action=path.split('/').at(-1),controller=new AbortController(),abort=()=>controller.abort(),closed=()=>{if(!res.writableEnded)abort()};req.once?.('aborted',abort);res.once('close',closed);let parsed=false;
      try{const input=parseUtf8Json(await rawJson(req,action==='query'?20000:2048,{respondBeforeClose:true}));parsed=true;controller.signal.throwIfAborted();const result=await davFreeBusy[action](input,davFreeBusyBrowserOwner,controller.signal);if(!controller.signal.aborted)return respond(res,200,result)}
      catch(error){if(!controller.signal.aborted)return respond(res,error instanceof RequestBodyTooLarge?413:error instanceof UnsupportedMediaType?415:parsed?error.status||409:400,{error:parsed?error.message:'Die Eingaben müssen gültiges UTF-8-JSON sein.',code:error.code})}
      finally{req.removeListener?.('aborted',abort);res.removeListener('close',closed)}return;
    }
    if(req.method==='GET'&&path==='/bridge/calendar/google/freebusy/list'){
      try{return respond(res,200,await googleFreeBusy.accounts())}catch(error){return respond(res,409,{error:error.message,code:error.code})}
    }
    if(req.method==='POST'&&/^\/bridge\/calendar\/google\/freebusy\/(start|auth-status|cancel-auth|reload|forget|unremember|query)$/.test(path)){
      const name=path.split('/').at(-1),action=({'auth-status':'authStatus','cancel-auth':'cancelAuth'})[name]||name;
      const controller=new AbortController(),abort=()=>controller.abort(),closed=()=>{if(!res.writableEnded)abort()};req.once?.('aborted',abort);res.once('close',closed);let parsed=false;
      try{const input=parseUtf8Json(await rawJson(req,name==='query'?20000:4096,{respondBeforeClose:true}));parsed=true;controller.signal.throwIfAborted();const result=await googleFreeBusy[action](input,controller.signal);if(!controller.signal.aborted)return respond(res,200,result)}
      catch(error){if(!controller.signal.aborted)return respond(res,error instanceof RequestBodyTooLarge?413:error instanceof UnsupportedMediaType?415:parsed?409:400,{error:parsed?error.message:'Die Eingaben müssen gültiges UTF-8-JSON sein.',code:error.code})}
      finally{req.removeListener?.('aborted',abort);res.removeListener('close',closed)}return;
    }
    if(req.method==='GET'&&['/bridge/mail/gmail-vacation/accounts','/bridge/mail/gmail-vacation/pending'].includes(path)){
      try{return respond(res,200,await gmailVacation[path.endsWith('/pending')?'pending':'accounts']())}
      catch(error){return respond(res,409,{error:error.message,code:error.code})}
    }
    if(req.method==='POST'&&/^\/bridge\/mail\/gmail-vacation\/(start|auth-status|cancel-auth|reload|forget|unremember|read|prepare|confirm|status|cancel|recover|clarify)$/.test(path)){
      const routeAction=path.split('/').at(-1),action=({'auth-status':'authStatus','cancel-auth':'cancelAuth'})[routeAction]||routeAction;
      const controller=new AbortController(),abort=()=>controller.abort();req.once?.('aborted',abort);res.once('close',abort);let parsed=false;
      try{
        const input=parseUtf8Json(await rawJson(req,action==='prepare'?500000:4096,{respondBeforeClose:true}));parsed=true;
        controller.signal.throwIfAborted();const result=await gmailVacation[action](input,controller.signal);
        if(!controller.signal.aborted)return respond(res,200,result);
      }catch(error){if(!controller.signal.aborted)return respond(res,error instanceof RequestBodyTooLarge?413:error instanceof UnsupportedMediaType?415:parsed?409:400,
        {error:!parsed&&!(error instanceof RequestBodyTooLarge)&&!(error instanceof UnsupportedMediaType)?'Die Eingaben müssen gültiges UTF-8-JSON sein.':error.message,code:error.code})}
      finally{req.removeListener?.('aborted',abort);res.removeListener('close',abort)}return;
    }
    if(req.method==='GET'&&path==='/bridge/calendar/google/recurring-create/pending'){
      try{return respond(res,200,await googleRecurringCreate.pending(googleRecurringCreateOwner))}catch(error){return respond(res,409,{error:error.message})}
    }
    if(req.method==='POST'&&/^\/bridge\/calendar\/google\/recurring-create\/(prepare|confirm|received|status|recover|recovery-preview|cancel|close-recovery)$/.test(path)){
      const name=path.split('/').at(-1),action=name==='close-recovery'?'closeRecovery':name==='recovery-preview'?'recoveryPreview':name,controller=new AbortController(),abort=()=>controller.abort(),closed=()=>{if(!res.writableEnded)abort()};req.once?.('aborted',abort);res.once('close',closed);let parsed=false;
      try{const input=parseUtf8Json(await rawJson(req,name==='prepare'?128000:8192,{respondBeforeClose:true}));parsed=true;controller.signal.throwIfAborted();const result=await googleRecurringCreate[action](input,googleRecurringCreateOwner,controller.signal);if(!controller.signal.aborted)return respond(res,200,result)}
      catch(error){if(!controller.signal.aborted)return respond(res,error instanceof RequestBodyTooLarge?413:error instanceof UnsupportedMediaType?415:parsed?409:400,{error:parsed?error.message:'Die Eingaben müssen gültiges UTF-8-JSON sein.',...(error.code==='recurring_additional_consent_required'?{code:error.code}:{})})}
      finally{req.removeListener?.('aborted',abort);res.removeListener('close',closed)}return;
    }
    if(req.method==='GET'&&path==='/bridge/calendar/google/invitation-remove/pending'){
      try{return respond(res,200,await googleInvitationRemove.pending(googleInvitationRemoveOwner))}catch(error){return respond(res,409,{error:error.message})}
    }
    if(req.method==='POST'&&/^\/bridge\/calendar\/google\/invitation-remove\/(read|prepare|confirm|status|recover|recovery-preview|cancel|close-recovery)$/.test(path)){
      const name=path.split('/').at(-1),action={'recovery-preview':'recoveryPreview','close-recovery':'closeRecovery'}[name]||name,controller=new AbortController(),abort=()=>controller.abort(),closed=()=>{if(!res.writableEnded)abort()};req.once?.('aborted',abort);res.once('close',closed);let parsed=false;
      try{const input=parseUtf8Json(await rawJson(req,8192,{respondBeforeClose:true}));parsed=true;controller.signal.throwIfAborted();const result=await googleInvitationRemove[action](input,googleInvitationRemoveOwner,controller.signal);if(!controller.signal.aborted)return respond(res,200,result)}
      catch(error){if(!controller.signal.aborted)return respond(res,error instanceof RequestBodyTooLarge?413:error instanceof UnsupportedMediaType?415:parsed?409:400,{error:parsed?error.message:'Die Eingaben müssen gültiges UTF-8-JSON sein.'})}
      finally{req.removeListener?.('aborted',abort);res.removeListener('close',closed)}return;
    }
    if(req.method==='GET'&&path==='/bridge/calendar/google/series-delete/pending'){
      try{return respond(res,200,await googleSeriesDelete.pending(googleSeriesDeleteOwner))}catch(error){return respond(res,409,{error:error.message})}
    }
    if(req.method==='POST'&&/^\/bridge\/calendar\/google\/series-delete\/(read|prepare|confirm|status|recover|recovery-preview|cancel|close-recovery)$/.test(path)){
      const name=path.split('/').at(-1),action={'recovery-preview':'recoveryPreview','close-recovery':'closeRecovery'}[name]||name,controller=new AbortController(),abort=()=>controller.abort(),closed=()=>{if(!res.writableEnded)abort()};req.once?.('aborted',abort);res.once('close',closed);let parsed=false;
      try{const input=parseUtf8Json(await rawJson(req,8192,{respondBeforeClose:true}));parsed=true;controller.signal.throwIfAborted();const result=await googleSeriesDelete[action](input,googleSeriesDeleteOwner,controller.signal);if(!controller.signal.aborted)return respond(res,200,result)}
      catch(error){if(!controller.signal.aborted)return respond(res,error instanceof RequestBodyTooLarge?413:error instanceof UnsupportedMediaType?415:parsed?409:400,{error:parsed?error.message:'Die Eingaben müssen gültiges UTF-8-JSON sein.'})}
      finally{req.removeListener?.('aborted',abort);res.removeListener('close',closed)}return;
    }
    if(path.startsWith('/bridge/calendar/google/series-split-exceptions/'))return void await googleExceptionsRoute(req,res,path);
    if(req.method==='GET'&&path==='/bridge/calendar/google/series-split/pending'){
      try{return respond(res,200,await googleSeriesSplit.pending(googleSeriesBrowserOwner))}catch(error){return respond(res,409,{error:error.message})}
    }
    if(req.method==='POST'&&/^\/bridge\/calendar\/google\/series-split\/(read|prepare|confirm|recover|prepare-continuation|confirm-continuation|recovery-preview|close-recovery|cancel)$/.test(path)){
      const name=path.split('/').at(-1),action={'prepare-continuation':'prepareContinuation','confirm-continuation':'confirmContinuation','recovery-preview':'recoveryPreview','close-recovery':'closeRecovery'}[name]||name,controller=new AbortController(),abort=()=>controller.abort(),closed=()=>{if(!res.writableEnded)abort()};req.once?.('aborted',abort);res.once('close',closed);let parsed=false;
      try{const input=parseUtf8Json(await rawJson(req,name==='prepare'?240000:8192,{respondBeforeClose:true}));parsed=true;controller.signal.throwIfAborted();const result=await googleSeriesSplit[action](input,googleSeriesBrowserOwner,controller.signal);if(!controller.signal.aborted)return respond(res,200,result)}
      catch(error){if(!controller.signal.aborted)return respond(res,error instanceof RequestBodyTooLarge?413:error instanceof UnsupportedMediaType?415:parsed?409:400,{error:parsed?error.message:'Die Eingaben müssen gültiges UTF-8-JSON sein.'})}
      finally{req.removeListener?.('aborted',abort);res.removeListener('close',closed)}return;
    }
    if(req.method==='GET'&&path==='/bridge/calendar/google/series-timing/pending'){
      try{return respond(res,200,await googleSeriesTiming.pending(googleSeriesBrowserOwner))}catch(error){return respond(res,409,{error:error.message})}
    }
    if(req.method==='POST'&&/^\/bridge\/calendar\/google\/series-timing\/(read|prepare|confirm|status|recover|recovery-preview|cancel|close-recovery)$/.test(path)){
      const name=path.split('/').at(-1),action=name==='close-recovery'?'closeRecovery':name==='recovery-preview'?'recoveryPreview':name,controller=new AbortController(),abort=()=>controller.abort(),closed=()=>{if(!res.writableEnded)abort()};req.once?.('aborted',abort);res.once('close',closed);let parsed=false;
      try{const input=parseUtf8Json(await rawJson(req,8192,{respondBeforeClose:true}));parsed=true;controller.signal.throwIfAborted();const result=await googleSeriesTiming[action](input,googleSeriesBrowserOwner,controller.signal);if(!controller.signal.aborted)return respond(res,200,result)}
      catch(error){if(!controller.signal.aborted)return respond(res,error instanceof RequestBodyTooLarge?413:error instanceof UnsupportedMediaType?415:parsed?409:400,{error:parsed?error.message:'Die Eingaben müssen gültiges UTF-8-JSON sein.'})}
      finally{req.removeListener?.('aborted',abort);res.removeListener('close',closed)}return;
    }
    if(req.method==='GET'&&path==='/bridge/calendar/google/series/pending'){
      try{return respond(res,200,await googleSeries.pending(googleSeriesBrowserOwner))}catch(error){return respond(res,409,{error:error.message})}
    }
    if(req.method==='POST'&&/^\/bridge\/calendar\/google\/series\/(read|prepare|confirm|status|recover|recovery-preview|cancel|close-recovery)$/.test(path)){
      const name=path.split('/').at(-1),action=name==='close-recovery'?'closeRecovery':name==='recovery-preview'?'recoveryPreview':name,controller=new AbortController(),abort=()=>controller.abort(),closed=()=>{if(!res.writableEnded)abort()};req.once?.('aborted',abort);res.once('close',closed);let parsed=false;
      try{const input=parseUtf8Json(await rawJson(req,name==='prepare'?240000:8192,{respondBeforeClose:true}));parsed=true;controller.signal.throwIfAborted();const result=await googleSeries[action](input,googleSeriesBrowserOwner,controller.signal);if(!controller.signal.aborted)return respond(res,200,result)}
      catch(error){if(!controller.signal.aborted)return respond(res,error instanceof RequestBodyTooLarge?413:error instanceof UnsupportedMediaType?415:parsed?409:400,{error:parsed?error.message:'Die Eingaben müssen gültiges UTF-8-JSON sein.'})}
      finally{req.removeListener?.('aborted',abort);res.removeListener('close',closed)}return;
    }
    if(req.method==='GET'&&path==='/bridge/calendar/google/edit/pending'){
      try{return respond(res,200,await googleCalendarEdits.pending(googleEditBrowserOwner))}
      catch(error){return respond(res,409,{error:error.message})}
    }
    if(req.method==='GET'&&path==='/bridge/calendar/google/guests/pending'){
      try{return respond(res,200,await googleGuests.pending(googleGuestsBrowserOwner))}
      catch(error){return respond(res,409,{error:error.message})}
    }
    if(req.method==='POST'&&/^\/bridge\/calendar\/google\/guests\/(read|prepare|confirm|status|recover|cancel|close-recovery)$/.test(path)){
      const name=path.split('/').at(-1),action=name==='close-recovery'?'closeRecovery':name;
      const controller=new AbortController(),abort=()=>controller.abort(),closed=()=>{if(!res.writableEnded)abort()};req.once?.('aborted',abort);res.once('close',closed);let parsed=false;
      try{
        const input=parseUtf8Json(await rawJson(req,name==='prepare'?60000:4096,{respondBeforeClose:true}));parsed=true;
        controller.signal.throwIfAborted();const result=await googleGuests[action](input,googleGuestsBrowserOwner,controller.signal);
        if(!controller.signal.aborted)return respond(res,200,result);
      }catch(error){if(!controller.signal.aborted)return respond(res,error instanceof RequestBodyTooLarge?413:error instanceof UnsupportedMediaType?415:parsed?409:400,
        {error:!parsed&&!(error instanceof RequestBodyTooLarge)&&!(error instanceof UnsupportedMediaType)?'Die Eingaben müssen gültiges UTF-8-JSON sein.':error.message})}
      finally{req.removeListener?.('aborted',abort);res.removeListener('close',closed)}return;
    }
    if(req.method==='GET'&&path==='/bridge/calendar/google/rsvp/pending'){
      try{return respond(res,200,await googleRsvp.pending(googleRsvpBrowserOwner))}
      catch(error){return respond(res,409,{error:error.message})}
    }
    if(req.method==='POST'&&/^\/bridge\/calendar\/google\/rsvp\/(read|prepare|confirm|status|recover|cancel|close-recovery)$/.test(path)){
      const name=path.split('/').at(-1),action=name==='close-recovery'?'closeRecovery':name;
      const controller=new AbortController(),abort=()=>controller.abort(),closed=()=>{if(!res.writableEnded)abort()};req.once?.('aborted',abort);res.once('close',closed);let parsed=false;
      try{
        const input=parseUtf8Json(await rawJson(req,4096,{respondBeforeClose:true}));parsed=true;
        controller.signal.throwIfAborted();const result=await googleRsvp[action](input,googleRsvpBrowserOwner,controller.signal);
        if(!controller.signal.aborted)return respond(res,200,result);
      }catch(error){if(!controller.signal.aborted)return respond(res,error instanceof RequestBodyTooLarge?413:error instanceof UnsupportedMediaType?415:parsed?409:400,
        {error:!parsed&&!(error instanceof RequestBodyTooLarge)&&!(error instanceof UnsupportedMediaType)?'Die Eingaben müssen gültiges UTF-8-JSON sein.':error.message})}
      finally{req.removeListener?.('aborted',abort);res.removeListener('close',closed)}return;
    }
    if(req.method==='GET'&&path==='/bridge/calendar/google/operations/pending'){
      try{return respond(res,200,await googleOperations.pending(googleOperationsBrowserOwner))}
      catch(error){return respond(res,409,{error:error.message})}
    }
    if(req.method==='POST'&&/^\/bridge\/calendar\/google\/operations\/(prepare-create|prepare-delete|confirm|status|recover|cancel|close-recovery)$/.test(path)){
      const name=path.split('/').at(-1),action=({'prepare-create':'prepareCreate','prepare-delete':'prepareDelete','close-recovery':'closeRecovery'})[name]||name;
      const controller=new AbortController(),abort=()=>controller.abort(),closed=()=>{if(!res.writableEnded)abort()};req.once?.('aborted',abort);res.once('close',closed);let parsed=false;
      try{
        const input=parseUtf8Json(await rawJson(req,name==='prepare-create'?80000:4096,{respondBeforeClose:true}));parsed=true;
        controller.signal.throwIfAborted();const result=await googleOperations[action](input,googleOperationsBrowserOwner,controller.signal);
        if(!controller.signal.aborted)return respond(res,200,result);
      }catch(error){if(!controller.signal.aborted)return respond(res,error instanceof RequestBodyTooLarge?413:error instanceof UnsupportedMediaType?415:parsed?409:400,
        {error:!parsed&&!(error instanceof RequestBodyTooLarge)&&!(error instanceof UnsupportedMediaType)?'Die Eingaben müssen gültiges UTF-8-JSON sein.':error.message})}
      finally{req.removeListener?.('aborted',abort);res.removeListener('close',closed)}return;
    }
    if(req.method==='POST'&&/^\/bridge\/calendar\/google\/edit\/(read|prepare|confirm|status|cancel|recover|close-recovery|read-single|prepare-single|confirm-single|recover-single|review-historical|recover-server-single|review-server-single)$/.test(path)){
      const routeAction=path.slice(path.lastIndexOf('/')+1),action=({'close-recovery':'closeRecovery','read-single':'readSingle','prepare-single':'prepareSingle','confirm-single':'confirmSingle','recover-single':'recoverSingle','review-historical':'reviewHistorical','recover-server-single':'recoverServerSingle','review-server-single':'reviewServerSingle'})[routeAction]||routeAction,controller=new AbortController();
      const abort=()=>controller.abort();
      req.once?.('aborted',abort);res.once('close',abort);
      let parsed=false;
      try{
        const input=parseUtf8Json(await rawJson(req,['prepare','prepareSingle'].includes(action)?80000:4096,{respondBeforeClose:true}));
        parsed=true;
        const result=await googleCalendarEdits[action](input,googleEditBrowserOwner,controller.signal);
        if(!controller.signal.aborted)return respond(res,200,result);
      }catch(error){
        if(!controller.signal.aborted)return respond(res,
          error instanceof RequestBodyTooLarge?413:error instanceof UnsupportedMediaType?415:parsed?409:400,
          {error:!parsed&&!(error instanceof RequestBodyTooLarge)&&!(error instanceof UnsupportedMediaType)?'Die Eingaben müssen gültiges UTF-8-JSON sein.':error.message});
      }finally{req.removeListener?.('aborted',abort);res.removeListener('close',abort)}
      return;
    }
    if(req.method==='POST'&&['/bridge/calendar/google/events','/bridge/calendar/google/calendars'].includes(path)){
      const controller=new AbortController();
      const abort=()=>controller.abort();
      res.once('close',abort);
      try{
        const input=await json(req,4096);
        const result=path.endsWith('/calendars')?
         await googleCalendar.calendars(input,controller.signal):await googleCalendar.eventsWithSource(input,controller.signal);
        if(!controller.signal.aborted)return respond(res,200,result);
      }catch(error){
        if(!controller.signal.aborted)return error.googleReauthRequired?
         respond(res,409,{error:error.message,needsReconnect:true}):respond(res,400,{error:error.message,...(error.code==='google-read-source-changed'?{googleReadSourceChanged:true}:{})});
      }finally{res.removeListener('close',abort)}
      return;
    }
    if(req.method==='GET'&&path==='/bridge/api-clients')return respond(res,200,await withManagedClients(managedClientStatus));
    if(req.method==='POST'&&path==='/bridge/api-clients/create')return respond(res,200,await createManagedClient(await json(req,65536)));
    if(req.method==='POST'&&path==='/bridge/api-clients/edit')return respond(res,200,await editManagedClient(await json(req,65536)));
    if(req.method==='POST'&&path==='/bridge/api-clients/pause'){
      const {id,paused}=await json(req,2048);
      return respond(res,200,await setManagedClientPaused(id,paused));
    }
    if(req.method==='POST'&&path==='/bridge/api-clients/rotate'){
      const {id}=await json(req,2048);
      return respond(res,200,await rotateManagedClient(id));
    }
    if(req.method==='POST'&&path==='/bridge/api-clients/revoke'){
      const {id}=await json(req,2048);
      return respond(res,200,await revokeManagedClient(id));
    }
    if(req.method==='GET'&&path==='/bridge/webhook/incoming'){
      await loadInbound();
      const queue=await durableWebhookStatus();
      return respond(res,200,{...inboundStatus(),...(queue?{queue}:{})});
    }
    if(req.method==='POST'&&path==='/bridge/webhook/incoming/configure')return respond(res,200,await updateInbound(await json(req,4096)));
    if(req.method==='POST'&&path==='/bridge/webhook/incoming/queue'){
      const {status,...value}=await configureDurableWebhookQueue(await json(req,4096));
      return respond(res,status,value);
    }
    if(req.method==='GET'&&path==='/bridge/webhook/incoming/pending'){
      const {status,...value}=await listDurableWebhooks();
      return respond(res,status,value);
    }
    if(req.method==='POST'&&path==='/bridge/webhook/incoming/lookup'){
      const input=await json(req,2048);
      if(!validInboundId(input?.id)||!inboundTypes.includes(input?.type)||Object.keys(input).length!==2)
        return respond(res,400,{error:'Erwartet werden Ereignistyp und Ereignis-ID.'});
      const {status,...value}=await lookupDurableWebhook(input.id,{type:input.type});
      return respond(res,status,value);
    }
    if(req.method==='POST'&&path==='/bridge/webhook/incoming/pending/discard'){
      const {status,...value}=await discardDurableWebhook(await json(req,4096));
      return respond(res,status,value);
    }
    if (req.method==='POST'&&path==='/bridge/calendar/reminders'){
      if(!nativeReminders)return respond(res,409,{error:'Öffnen Sie Outlook Lokal über die macOS-App.'});
      const {enabled,reminders,clearedIds=[],preserveDavPending=false}=await json(req,320000);
      const now=Date.now();
      if(typeof enabled!=='boolean'||typeof preserveDavPending!=='boolean'||(!enabled&&preserveDavPending)||!Array.isArray(reminders)||reminders.length>40||(!enabled&&reminders.length)||
        !Array.isArray(clearedIds)||clearedIds.length>40||clearedIds.some(id=>typeof id!=='string'||!id||id.length>1000)||
        reminders.some(item=>!item||typeof item.id!=='string'||item.id.length>1000||
          typeof item.title!=='string'||!item.title.trim()||item.title.length>250||
          !Number.isSafeInteger(item.at)||item.at>now+8*86400000||(item.kind!==undefined&&!['task','dav'].includes(item.kind))||
          (item.kind==='dav'?(typeof item.davToken!=='string'||!/^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/.test(item.davToken||'')||item.itemId!==undefined||item.day!==undefined||item.id!=='dav-reminder-'+item.davToken||Object.keys(item).some(key=>!['id','title','at','kind','davToken'].includes(key))):(item.davToken!==undefined||item.id.startsWith('dav-reminder-')))||
          ((item.itemId!==undefined||item.day!==undefined)&&
           (typeof item.itemId!=='string'||!item.itemId||item.itemId.length>500||/[\x00-\x1f\x7f]/.test(item.itemId)||
            typeof item.day!=='string'||!/^\d{4}-\d{2}-\d{2}$/.test(item.day))))){
        return respond(res,400,{error:'Ungültige Erinnerungen.'});
      }
      const accepted=reminders.filter(item=>item.at>now);
      const nativeId=id=>'outlook-calendar-'+createHash('sha256').update(id).digest('hex');
      const upcoming=accepted.map(({id,title,at,kind,itemId,day,davToken})=>({
        id:nativeId(id),title,at,...(kind?{kind}:{}),...(kind==='dav'?{davToken}:itemId?{itemId,day}:{})
      }));
      const scheduled=new Set(await deliverNativeReminders({enabled,reminders:upcoming,clearedIds:clearedIds.map(nativeId),...(preserveDavPending?{preserveDavPending:true}:{})}));
      return respond(res,200,{received:true,acceptedIds:accepted.filter(item=>scheduled.has(nativeId(item.id))).map(item=>item.id)});
    }
    if(req.method==='GET'&&path==='/bridge/sprachwerk/status'){
      const controller=new AbortController();
      const abort=()=>{if(!res.writableEnded)controller.abort()};
      res.once('close',abort);
      try{
        const {status}=await inspectSprachwerk({resource:import.meta.url,signal:controller.signal});
        if(!controller.signal.aborted&&!res.destroyed)return respond(res,200,status);
      }finally{res.off('close',abort)}
      return;
    }
    if(req.method==='POST'&&path==='/bridge/sprachwerk/open'){
      if(process.platform!=='darwin')return respond(res,409,{error:'Sprachwerk kann über diese Schaltfläche auf dem Mac geöffnet werden.'});
      const controller=new AbortController();
      const abort=()=>controller.abort();
      res.once('close',abort);
      let opened,detected;
      try{
        ({opened,detected}=await openSprachwerkApp({signal:controller.signal}));
        if(controller.signal.aborted||res.destroyed)return;
      }finally{res.off('close',abort)}
      return opened?respond(res,200,{opened:true}):respond(res,409,{
        error:detected
          ?'Sprachwerk wurde gefunden, konnte aber von macOS nicht gestartet werden. Versuchen Sie, die App direkt im Finder zu öffnen.'
          :'Outlook Lokal konnte Sprachwerk nicht öffnen. Legen Sie Sprachwerk.app oder sayittype.app in „Programme“ oder neben Outlook Lokal.app und versuchen Sie es erneut.'
      });
    }
    if (req.method==='POST'&&path==='/bridge/mail/reload'){
      const {confirm}=await json(req,2048);
      if(confirm!==true)return respond(res,400,{error:'Bestätigen Sie das erneute Laden der gespeicherten Konten.'});
      return respond(res,200,await mailbox.reload());
    }
    if(['GET','POST'].includes(req.method)&&path==='/bridge/mail/runtime'){
      try{if(req.method==='POST'){const input=parseUtf8Json(await rawJson(req,128,{respondBeforeClose:true}));if(!input||typeof input!=='object'||Array.isArray(input)||Object.keys(input).length)return respond(res,400,{error:'Diese Prüfung benötigt keine Kontodaten.'})}
        const runtime=await mailRuntimeProbe.check({refresh:req.method==='POST'});if(!res.destroyed&&!res.writableEnded)return respond(res,200,runtime);
      }catch(error){if(!res.destroyed&&!res.writableEnded)return respond(res,error instanceof RequestBodyTooLarge?413:error instanceof UnsupportedMediaType?415:400,{error:'Die lokale Mailvoraussetzung konnte nicht geprüft werden.'})}return;
    }
    if (req.method==='GET'&&path==='/bridge/mail/accounts'){
      const vault=await mailbox.restore();
      return respond(res,200,{accounts:mailbox.list(),vault,googleAvailable:!!google,mailRuntimeCheck:true,yahooAvailable:yahooApp.availability().available,yahooSendAvailable:yahooApp.availability().sendAvailable,yahooSessionAvailable:yahooApp.availability().sessionAvailable,yahooPersistentAvailable:yahooApp.availability().persistentAvailable,fastmailAvailable:fastmailApp.availability().available,fastmailSendAvailable:fastmailApp.availability().sendAvailable,fastmailSessionAvailable:fastmailApp.availability().sessionAvailable,fastmailPersistentAvailable:fastmailApp.availability().persistentAvailable});
    }
    if(req.method==='POST'&&path==='/bridge/mail/google/status'){
      if(!google)return respond(res,409,{error:'Google-Anmeldung ist nicht eingerichtet.'});
      const {state}=await json(req,2048);
      if(typeof state!=='string'||!/^[A-Za-z0-9_-]{43}$/.test(state))return respond(res,400,{error:'Ungültige Google-Anmeldung.'});
      const proof=mailGoogleLifecycle.proof(state);
      if(!proof.settled&&proof.outcome==='unknown'&&google.ownsState(state))proof.outcome='pending';
      return respond(res,200,proof);
    }
    if(req.method==='POST'&&path==='/bridge/mail/google/cancel'){
      if(!google)return respond(res,409,{error:'Google-Anmeldung ist nicht eingerichtet.'});
      const {state}=await json(req,2048);
      if(typeof state!=='string'||!/^[A-Za-z0-9_-]{43}$/.test(state))return respond(res,400,{error:'Ungültige Google-Anmeldung.'});
      return respond(res,200,await mailGoogleLifecycle.cancelAndSettle(state));
    }
    if(req.method==='POST'&&path==='/bridge/mail/google/start'){
      if(!google)return respond(res,409,{error:'Google-Anmeldung ist nicht eingerichtet.'});
      const {email,remember,accountId,connectionRevision,newConnection}=await json(req,2048);
      const vault=await mailbox.restore();
      if(remember===true&&!vault.available)return respond(res,409,{error:'Der macOS-Schlüsselbund ist nicht verfügbar.'});
      const matches=mailbox.list().filter(account=>account.auth==='google'&&account.email.toLowerCase()===String(email||'').toLowerCase());
      if(newConnection!==undefined&&typeof newConnection!=='boolean')return respond(res,400,{error:'Ungültige Kontoeinrichtung.'});
      if(newConnection===true&&(matches.length||accountId!==undefined||connectionRevision!==undefined))
       return respond(res,409,{error:'Für diese Adresse besteht bereits eine Google-Verbindung. Öffnen Sie die Kontenübersicht; die vorhandene Anmeldung wurde nicht geändert.'});
      const target=accountId===undefined?matches[0]:matches.find(account=>account.id===accountId&&account.connectionRevision===connectionRevision);
      if((accountId!==undefined||connectionRevision!==undefined)&&(!target||accountId===undefined))
       return respond(res,409,{error:'Die Kontoverbindung wurde geändert oder getrennt. Starten Sie die Google-Anmeldung in der Kontenübersicht erneut.'});
      const mailConnection=target?{accountId:target.id,connectionRevision:target.connectionRevision}:{newConnection:true};
      return respond(res,200,{url:google.start(email,{remember:remember===true,mailConnection})});
    }
    if(req.method==='POST'&&path==='/bridge/mail/managesieve/inspect'){
      const controller=new AbortController(),abort=()=>controller.abort();req.once('aborted',abort);res.once('close',abort);if(req.aborted)abort();let parsed=false;
      try{
        const input=parseUtf8Json(await rawJson(req,16000,{respondBeforeClose:true}));parsed=true;
        const result=await inspectManageSieve(input,{signal:controller.signal});
        if(!controller.signal.aborted)return respond(res,200,result);
      }catch(error){if(!controller.signal.aborted)return respond(res,error instanceof RequestBodyTooLarge?413:error instanceof UnsupportedMediaType?415:parsed?409:400,{error:parsed?error.message:'Prüfen Sie die Eingaben.',code:error.code})}
      finally{req.removeListener('aborted',abort);res.removeListener('close',abort)}return;
    }
    if(req.method==='POST'&&path==='/bridge/mail/managesieve/discover'){
      const controller=new AbortController(),abort=()=>controller.abort();req.once('aborted',abort);res.once('close',abort);
      try{
        const input=parseUtf8Json(await rawJson(req,2048,{respondBeforeClose:true}));
        if(!input||typeof input!=='object'||Array.isArray(input)||Object.keys(input).some(key=>key!=='domain')||typeof input.domain!=='string'||input.domain.includes('@'))return respond(res,400,{error:'Prüfen Sie die Domain.'});
        const result=await discoverManageSieve(input.domain,{signal:controller.signal});
        if(!controller.signal.aborted)return respond(res,200,manageSieveTargets.offer(result));
      }catch(error){if(!controller.signal.aborted)return respond(res,error instanceof RequestBodyTooLarge?413:error instanceof UnsupportedMediaType?415:400,{error:'Die Anbietersuche konnte nicht gestartet werden.'})}
      finally{req.removeListener('aborted',abort);res.removeListener('close',abort)}return;
    }
    if (req.method==='POST'&&path==='/bridge/mail/discover'){
      const {domain}=await json(req,2048);
      const controller=new AbortController(),{signal}=controller;
      const abort=()=>{if(!res.writableEnded)controller.abort()};
      const timeout=setTimeout(()=>controller.abort(),6000);
      res.once('close',abort);req.once('aborted',abort);if(req.aborted)abort();
      let finishAtDeadline;
      try{
        const values=[null,[],null,{hostedProvider:null}];
        const onCandidate=value=>{values[1]=['autoconfig','well-known'].map(kind=>kind===value.kind?value:values[1].find(item=>item.kind===kind)).filter(Boolean)};
        const tasks=[discoverMail(domain,fetch,{signal}),discoverHostedMail(domain,{signal,onCandidate}),discoverMailSrv(domain,undefined,{signal}),discoverMailMx(domain,undefined,{signal})]
          .map((promise,index)=>Promise.resolve(promise).then(value=>{if(index!==1||value.length)values[index]=value}));
        const deadline=new Promise(resolve=>{finishAtDeadline=resolve;if(signal.aborted)resolve();else signal.addEventListener('abort',resolve,{once:true})});
        await Promise.race([Promise.all(tasks),deadline]);
        const [xml,hostedXml,dns,mx]=values;
        if(res.destroyed||req.aborted)return;
        return respond(res,200,{...boundedMailDiscoveryXml(xml,hostedXml),dns,...mx});
      }catch(error){controller.abort();throw error}
      finally{clearTimeout(timeout);signal.removeEventListener('abort',finishAtDeadline);res.removeListener('close',abort);req.removeListener('aborted',abort)}
    }
    if (req.method==='POST'&&['/bridge/mail/connect','/bridge/mail/verify-settings','/bridge/mail/check-connection'].includes(path)){
      const diagnostic=path==='/bridge/mail/check-connection';
      const controller=new AbortController();
      const {signal}=controller;
      const abort=()=>controller.abort();
      res.once('close',abort);
      if(diagnostic){req.once('aborted',abort);if(req.aborted)abort()}
      try{
        const verifyOnly=path==='/bridge/mail/verify-settings';
        let input;
        if(diagnostic)input=await json(req,2048);
        else{
          const bytes=await rawJson(req,49152,{respondBeforeClose:true});
          input=JSON.parse(bytes.toString('utf8'));
          if(bytes.length>12000){
            const fields=['transportType','bridgeCertificatePem','bridgeCertificateSha256','email','password','smtpPassword','imapHost','imapPort','imapSecurity','imapUser','smtpHost','smtpPort','smtpSecurity','smtpUser','incomingProtocol','providerDomain','remember','accountId','accountSource','connectionRevision','newConnection','receiveOnly','enableSending','receiveRepresentationMode'];
            if(!input||typeof input!=='object'||Array.isArray(input)||input.transportType!=='proton-bridge'||Object.keys(input).some(key=>!fields.includes(key))||typeof input.bridgeCertificatePem!=='string'||Buffer.byteLength(input.bridgeCertificatePem,'utf8')>16384)throw new RequestBodyTooLarge('Anfrage zu groß.');
          }
        }
        signal.throwIfAborted();
        const result=diagnostic?await mailbox.checkConnection(input,{signal}):await mailbox.connect(input,{verifyOnly,signal});
        if(!signal.aborted)return respond(res,200,diagnostic||verifyOnly?result:{account:result});
      }catch(error){
        if(!signal.aborted)return respond(res,400,{error:error.message,...(error.mailCheck?{mailCheck:error.mailCheck}:{}),...(error.mailReceiveIssue?{mailReceiveIssue:error.mailReceiveIssue}:{})});
      }finally{res.removeListener('close',abort);if(diagnostic)req.removeListener('aborted',abort)}
      return;
    }
    if(req.method==='POST'&&['folders','folder-create','folder-rename','folder-delete'].some(action=>path==='/bridge/mail/'+action)){
      try{
        const input=await json(req,path.endsWith('/folder-rename')?4096:2048);
        switch(path){
         case '/bridge/mail/folders':{const folders=await mailbox.folders(input);return respond(res,200,input.folderListMode==='pages-v1'?{folderPage:folders}:{folders});}
         case '/bridge/mail/folder-create':return respond(res,200,await mailbox.createFolder(input));
         case '/bridge/mail/folder-rename':return respond(res,200,await mailbox.renameFolder(input));
         case '/bridge/mail/folder-delete':return respond(res,200,await mailbox.deleteFolder(input));
        }
      }catch(error){
        if(['google-reconnect','disconnected'].includes(error.mailReceiveIssue))return respond(res,400,{error:error.message,mailReceiveIssue:error.mailReceiveIssue,...(error.mailFolderUnconfirmed?{mailFolderUnconfirmed:true}:{})});
        throw error;
      }
    }
    if (req.method==='POST'&&path==='/bridge/mail/repair'){
      const vault=await mailbox.repair(await json(req,2048));
      return respond(res,200,{accounts:mailbox.list(),vault});
    }
    if (req.method==='POST'&&path==='/bridge/mail/unremember'){
      const {id,accountSource,connectionRevision}=await json(req,2048);
      try{
        const account=await mailbox.unremember(id,{accountSource,connectionRevision});
        return respond(res,200,{account});
      }catch(error){
        if(error.mailReceiveIssue==='disconnected')return respond(res,400,{error:error.message,mailReceiveIssue:'disconnected'});
        throw error;
      }
    }
    if (req.method==='POST'&&path==='/bridge/mail/forget'){
      const {id,accountSource,connectionRevision}=await json(req,2048);
      try{
        const forgotten=await mailbox.forget(id,{accountSource,connectionRevision});
        const vault=await mailbox.restore();
        return respond(res,200,{accounts:mailbox.list(),vault,...(forgotten?.warning?{warning:forgotten.warning}:{})});
      }catch(error){
        if(error.mailReceiveIssue==='disconnected')return respond(res,400,{error:error.message,mailReceiveIssue:'disconnected'});
        throw error;
      }
    }
    if (req.method==='POST'&&['/bridge/mail/move','/bridge/mail/copy'].includes(path)){
      try{return respond(res,200,await mailbox.move(await json(req,4096),{copy:path.endsWith('/copy')}))}
      catch(error){return respond(res,400,{error:error.message,mailFolderUnconfirmed:error.mailFolderUnconfirmed===true})}
    }
    if (req.method==='POST'&&path==='/bridge/mail/seen')return respond(res,200,await mailbox.seen(await json(req,4096)));
    if (req.method==='POST'&&path==='/bridge/mail/flagged')return respond(res,200,await mailbox.seen(await json(req,4096),'flagged'));
    if (req.method==='POST'&&['/bridge/mail/receive','/bridge/mail/search','/bridge/mail/search-open','/bridge/mail/download'].includes(path)){
      const controller=new AbortController();
      const abort=()=>controller.abort();
      res.once('close',abort);
      try{
        if(res.destroyed)abort();
        const receiving=path==='/bridge/mail/receive';
        const input=await json(req,receiving?40000:4096),options={signal:controller.signal};
        if(receiving){
          const result=await mailbox.receive(input,options);
          if(!controller.signal.aborted)return respond(res,200,result);
        }else if(path!=='/bridge/mail/download'){
          const result=await mailbox.search(input,{...options,open:path.endsWith('/search-open')});
          if(!controller.signal.aborted)return respond(res,200,result);
        }else{
          const eml=await mailbox.download(input,options);
          if(!controller.signal.aborted){
            res.writeHead(200,{'Content-Type':'message/rfc822','Content-Length':eml.length,
             'Cache-Control':'no-store','X-Content-Type-Options':'nosniff','Content-Disposition':'attachment'});
            return res.end(eml);
          }
        }
      }catch(error){
        if(!controller.signal.aborted){
          if(path==='/bridge/mail/receive')return respond(res,400,{error:error.message,...(error.mailReceiveIssue?{mailReceiveIssue:error.mailReceiveIssue}:{})});
          if(path==='/bridge/mail/search'&&error.mailSearchStale)return respond(res,409,{error:error.message,mailSearchStale:true});
          throw error;
        }
      }finally{res.off('close',abort)}
      return;
    }
    if (req.method==='POST'&&path==='/bridge/mail/send'){
      try{return respond(res,200,{delivery:await mailbox.send(await json(req,3300000))})}
      catch(error){
        if(error.mailReceiveIssue==='google-reconnect')return respond(res,400,{error:error.message,mailReceiveIssue:'google-reconnect'});
        if(error.mailSendRejected===true)return respond(res,400,{error:error.message,mailSendRejected:true});
        throw error;
      }
    }
    if(req.method==='GET'&&path==='/bridge/webhook/outgoing')return respond(res,200,await withOutbound(outboundStatus));
    if(req.method==='POST'&&path==='/bridge/webhook/outgoing/configure')return respond(res,200,await updateOutbound(await json(req,16000)));
    if(req.method==='POST'&&path==='/bridge/webhook/outgoing/test'){
      const {targetId}=await json(req,2048);
      const config=await withOutbound(()=>localOutbound||outbound);
      if(config&&targetId!==outboundTargetId(config))return respond(res,409,{error:'Das Webhook-Ziel hat sich geändert. Öffnen Sie die Einstellungen erneut.'});
      const eventId=randomUUID();
      const outcome=await postWebhook(config,{id:eventId,type:'webhook.test',data:{}});
      return respond(res,outcome.status,outcome.result?{result:{...outcome.result,eventId}}:{error:outcome.error,
        ...(config&&!outcome.webhookDeferred?{eventId}:{}),
        webhookTargetStatus:outcome.webhookTargetStatus,retryAfterAt:outcome.retryAfterAt,webhookDeferred:outcome.webhookDeferred},
        outboundWebhookRetryHeaders(outcome));
    }
    if(req.method==='POST'&&path==='/bridge/webhook/outgoing'){
      const input=await json(req,4096);
      const current=await withOutbound(()=>({config:localOutbound||outbound,managed:!!localOutbound}));
      if(current.config&&(current.managed||input.targetId!=null)&&input.targetId!==outboundTargetId(current.config))
        return respond(res,409,{error:'Das Ereignis gehört zu einem anderen Webhook-Ziel.'});
      const outcome=await deliverWebhook(current.config,input);
      return respond(res,outcome.status,outcome.status===200?{result:outcome.result}:{error:outcome.error,retryable:outcome.retryable,
        retryAfterAt:outcome.retryAfterAt,webhookTargetStatus:outcome.webhookTargetStatus,webhookDeferred:outcome.webhookDeferred},
        outboundWebhookRetryHeaders(outcome));
    }
    if (req.method === 'GET' && path === '/bridge/channels') return respond(res,200,await social.list());
    if (req.method === 'POST' && path === '/bridge/channels/configure') return respond(res,200,await social.save(await json(req,24000)));
    if(req.method==='POST'&&path==='/bridge/channels/whatsapp/setup-phones'){
      const controller=new AbortController(),abort=()=>controller.abort(),closed=()=>{if(!res.writableEnded)abort()};req.once?.('aborted',abort);res.once('close',closed);
      try{const input=parseUtf8Json(await rawJson(req,12000,{respondBeforeClose:true}));controller.signal.throwIfAborted();const outcome=await listWhatsAppSetupPhones(input,fetch,controller.signal);if(!controller.signal.aborted)return respond(res,outcome.status,outcome.result?{result:outcome.result}:{error:outcome.error})}
      catch(error){if(!controller.signal.aborted)return respond(res,error instanceof RequestBodyTooLarge?413:error instanceof UnsupportedMediaType?415:400,{error:'Die Einrichtungseingaben konnten nicht sicher gelesen werden.'})}
      finally{req.removeListener?.('aborted',abort);res.removeListener('close',closed)}return;
    }
    if (req.method === 'POST' && path === '/bridge/channels/check') {
      const outcome=await social.check(await json(req,24000));
      return respond(res,outcome.status,outcome.result?{result:outcome.result}:{error:outcome.error,
        ...(outcome.telegramMigratedChatId?{telegramMigratedChatId:outcome.telegramMigratedChatId}:{})});
    }
    if(req.method==='GET'&&path==='/bridge/channels/telegram/sync/status'){
      const channels=await social.list(),currentBot=channels.channels?.find(item=>item.id==='telegram')?.senderLock?.bot||null;
      return respond(res,200,{result:{...await telegramDeviceSync.status(),currentBot}});
    }
    if(req.method==='GET'&&path==='/bridge/channels/telegram/sync/conversations'){
      const outcome=await telegramDeviceSync.conversations({bot:requestUrl.searchParams.get('bot')||'',query:requestUrl.searchParams.get('query')||'',
        ...(requestUrl.searchParams.has('offset')?{offset:Number(requestUrl.searchParams.get('offset'))}:{}),
        ...(requestUrl.searchParams.has('limit')?{limit:Number(requestUrl.searchParams.get('limit'))}:{})});
      return respond(res,outcome.status,outcome.result?{result:outcome.result}:{error:outcome.error});
    }
    if(req.method==='GET'&&path==='/bridge/channels/telegram/sync/list'){
      const outcome=await telegramDeviceSync.list({bot:requestUrl.searchParams.get('bot')||'',query:requestUrl.searchParams.get('query')||'',
        ...(requestUrl.searchParams.has('offset')?{offset:Number(requestUrl.searchParams.get('offset'))}:{}),
        ...(requestUrl.searchParams.has('limit')?{limit:Number(requestUrl.searchParams.get('limit'))}:{}),
        ...(requestUrl.searchParams.has('chatId')?{chatId:requestUrl.searchParams.get('chatId')}:{}),
        ...(requestUrl.searchParams.has('threadId')?{threadId:/^(?:0|[1-9]\d*)$/.test(requestUrl.searchParams.get('threadId'))?Number(requestUrl.searchParams.get('threadId')):NaN}:{})});
      return respond(res,outcome.status,outcome.result?{result:outcome.result}:{error:outcome.error});
    }
    if(req.method==='GET'&&path==='/bridge/channels/telegram/sync/export'){
      const outcome=await telegramDeviceSync.archive();return respond(res,outcome.status,outcome.result?{result:outcome.result}:{error:outcome.error});
    }
    if(req.method==='POST'&&['attachments','download'].some(action=>path==='/bridge/channels/telegram/sync/'+action)){
      const action=path.split('/').at(-1),input=parseUtf8Json(await rawJson(req,4096,{respondBeforeClose:true}));
      if(!input||typeof input!=='object'||Array.isArray(input)||Object.keys(input).some(key=>!['bot','chatId','messageId','version',...(action==='download'?['sourceVersion','key']:[])].includes(key)))
        return respond(res,400,{error:'Ungültige Telegram-Dateiauswahl.'});
      const selection={bot:input.bot,chatId:input.chatId,messageId:input.messageId,version:input.version},source=await telegramDeviceSync.attachmentSource(selection);
      if(source.status!==200)return respond(res,source.status,{error:source.error});
      if(action==='attachments')return respond(res,200,{result:{bot:source.result.bot,sourceVersion:source.result.sourceVersion,
        items:source.result.items.map(({fileId,uniqueId,...item})=>item)}});
      const file=source.result.items.find(item=>item.key===input.key);
      if(!file||input.sourceVersion!==source.result.sourceVersion)return respond(res,409,{error:'Der Dateianhang wurde inzwischen geändert. Laden Sie die Nachricht neu.'});
      const controller=new AbortController(),closed=()=>{if(!res.writableEnded)controller.abort()};res.once?.('close',closed);
      try{
        const outcome=await social.downloadTelegramFile({bot:source.result.bot,file,signal:controller.signal});
        if(controller.signal.aborted)return;
        if(outcome.status!==200)return respond(res,outcome.status,{error:outcome.error});
        const latest=await telegramDeviceSync.attachmentSource(selection);
        if(latest.status!==200||latest.result.sourceVersion!==source.result.sourceVersion)return respond(res,409,{error:'Die ursprüngliche Nachricht wurde während des Downloads geändert oder entfernt. Die Datei wird nicht übernommen.'});
        res.writeHead(200,{'Content-Type':'application/octet-stream','Content-Length':outcome.result.size,'Content-Disposition':"attachment; filename*=UTF-8''"+encodeURIComponent(file.name),
          'Cache-Control':'no-store','X-Content-Type-Options':'nosniff'});res.end(outcome.result.bytes);return;
      }finally{res.off?.('close',closed)}
    }
    if(req.method==='POST'&&path==='/bridge/channels/telegram/sync/import'){
      let input;try{input=parseUtf8Json(await rawJson(req,16*1024*1024+4096,{respondBeforeClose:true}))}catch(error){
        if(error instanceof RequestBodyTooLarge)return respond(res,413,{error:'Das Telegram-Archiv überschreitet die zulässige Anfragegröße.'});
        if(error instanceof UnsupportedMediaType)return respond(res,415,{error:'Für das Telegram-Archiv wird JSON erwartet.'});
        return respond(res,400,{error:'Das Telegram-Archiv muss gültiges UTF-8-JSON ohne BOM sein.'});
      }
      const outcome=await telegramDeviceSync.importArchive(input);
      return respond(res,outcome.status,outcome.result?{result:outcome.result}:{error:outcome.error});
    }
    if(req.method==='POST'&&['configure','entry','clear','run'].some(action=>path==='/bridge/channels/telegram/sync/'+action)){
      const action=path.split('/').at(-1),input=await json(req,2048);
      if(action==='run'&&(!input||typeof input!=='object'||Array.isArray(input)||Object.keys(input).length))return respond(res,400,{error:'Ungültiger Syncaufruf.'});
      if(action==='configure'&&input?.enabled===true){
        const channels=await social.list();
        if(channels.channels?.find(item=>item.id==='telegram')?.senderLock?.bot!==input.bot)return respond(res,409,{error:'Wählen Sie den derzeit verbundenen Telegram-Bot. Bestehende gespeicherte Eingänge werden nicht umgebunden.'});
      }
      const outcome=await (action==='configure'?telegramDeviceSync.configure(input):action==='entry'?telegramDeviceSync.entry(input):action==='clear'?telegramDeviceSync.clear(input):telegramDeviceSync.requestRun());
      return respond(res,outcome.status,outcome.result?{result:outcome.result}:{error:outcome.error});
    }
    if(req.method==='POST'&&path==='/bridge/channels/telegram/inbox'){
      if(await telegramSyncOwnsCurrentBot())return respond(res,409,{error:'Für diesen Bot läuft die Gerätesynchronisation. Öffnen Sie den dedizierten Telegram-Eingang; der manuelle Abruf bleibt für diesen Bot ausgeschaltet.'});
      const outcome=await social.readTelegramInbox(await json(req,1024));
      return respond(res,outcome.status,outcome.result?{result:outcome.result}:{error:outcome.error});
    }
    if(req.method==='POST'&&path==='/bridge/channels/telegram/start-link'){
      const input=await json(req,1024);
      if(!input||typeof input!=='object'||Array.isArray(input)||Object.keys(input).length)
        return respond(res,400,{error:'Ungültige Telegram-Startanfrage.'});
      const outcome=await social.prepareTelegramStart();
      return respond(res,outcome.status,outcome.result?{result:outcome.result}:{error:outcome.error});
    }
    if(req.method==='POST'&&path==='/bridge/channels/telegram/start-find'){
      if(await telegramSyncOwnsCurrentBot())return respond(res,409,{error:'Für diesen Bot läuft die Gerätesynchronisation. Die Chat-ID der Startnachricht finden Sie im dedizierten Telegram-Eingang.'});
      const outcome=await social.findTelegramStart(await json(req,1024));
      return respond(res,outcome.status,outcome.result?{result:outcome.result}:{error:outcome.error});
    }
    if(req.method==='POST'&&/^\/bridge\/channels\/instagram\/inbox\/(conversations|messages|reply)$/.test(path)){
      const controller=new AbortController(),aborted=()=>{if(!res.writableEnded)controller.abort()};req.once?.('aborted',aborted);res.once?.('close',aborted);
      try{const outcome=await social.instagramInbox(path.split('/').at(-1),await json(req,4096),fetch,controller.signal);
       if(outcome.status===200){controller.signal.throwIfAborted();outcome.assertCurrent()}
       return respond(res,outcome.status,outcome.result?{result:outcome.result}:{error:outcome.error});
      }catch(error){return respond(res,error.status||502,{error:error.status?error.message:'Instagram konnte nicht vollständig gelesen werden.'})}finally{req.removeListener?.('aborted',aborted);res.removeListener?.('close',aborted)}
    }
    if(req.method==='POST'&&/^\/bridge\/channels\/facebook\/inbox\/(conversations|messages|reply)$/.test(path)){
      const controller=new AbortController(),aborted=()=>{if(!res.writableEnded)controller.abort()};
      req.once?.('aborted',aborted);res.once?.('close',aborted);
      try{const outcome=await social.facebookInbox(path.split('/').at(-1),await json(req,4096),fetch,controller.signal);
       if(outcome.status===200){controller.signal.throwIfAborted();outcome.assertCurrent()}
       return respond(res,outcome.status,outcome.result?{result:outcome.result}:{error:outcome.error});
      }catch(error){return respond(res,error.status||502,{error:error.status?error.message:'Messenger konnte nicht vollständig gelesen werden.'})}finally{req.removeListener?.('aborted',aborted);res.removeListener?.('close',aborted)}
    }
    if (req.method === 'POST' && path === '/bridge/channels/recipients') {
      const outcome=await social.listRecipients(await json(req,4096));
      return respond(res,outcome.status,outcome.result?{result:outcome.result}:{error:outcome.error});
    }
    if (req.method === 'POST' && path === '/bridge/channels/whatsapp/templates') {
      const outcome=await social.listWhatsAppTemplates(await json(req,4096));
      return respond(res,outcome.status,outcome.result?{result:outcome.result}:{error:outcome.error});
    }
    if (req.method === 'POST' && path === '/bridge/channels/linkedin/prepare') {
      const outcome=social.prepareLinkedIn(await json(req,196608));
      return respond(res,outcome.status,outcome.result?{result:outcome.result}:{error:outcome.error});
    }
    if (req.method === 'POST' && path === '/bridge/channels/linkedin/send') {
      const outcome=await social.sendLinkedIn(await json(req,1024));
      return respond(res,outcome.status,outcome.result?{result:outcome.result}:
        {error:outcome.error,socialSendUnconfirmed:outcome.unconfirmed===true});
    }
    if (req.method === 'POST' && path === '/bridge/channels/remove') {
      const {channel}=await json(req,2048);
      return respond(res,200,await social.remove(channel));
    }
    if(req.method==='POST'&&['/bridge/channels/telegram/edit','/bridge/channels/telegram/edit-caption'].includes(path)){
      const input=await json(req,65536);
      const outcome=await (path.endsWith('/edit-caption')?social.editTelegramCaption(input):social.editTelegram(input));
      return respond(res,outcome.status,outcome.result?{result:outcome.result}:
        {error:outcome.error,socialSendUnconfirmed:outcome.unconfirmed===true},
        outcome.telegramRetryAfterSeconds?{'Retry-After':String(outcome.telegramRetryAfterSeconds)}:undefined);
    }
    if(req.method==='POST'&&path==='/bridge/channels/reconnect/prepare'){
      const outcome=await social.prepareReconnect(await json(req,4096));
      return respond(res,outcome.status,outcome.result?{result:outcome.result}:{error:outcome.error});
    }
    if(req.method==='POST'&&path==='/bridge/channels/reconnect'){
      const outcome=await social.reconnect(await json(req,16384));
      return respond(res,outcome.status,outcome.result?{result:outcome.result}:{error:outcome.error});
    }
    if (req.method === 'POST' && path === '/bridge/channels/send') {
      let input;try{input=parseUtf8Json(await rawJson(req,22_000_000,{respondBeforeClose:true}))}catch(error){const status=error instanceof RequestBodyTooLarge?413:error instanceof UnsupportedMediaType?415:400;return respond(res,status,{error:status===413?'Anfrage zu groß.':status===415?'JSON erwartet.':'Ungültige Sendedaten.'})}
      const controller=new AbortController(),aborted=()=>{if(!res.writableEnded)controller.abort()};
      if(input?.whatsappReplyContext||input?.channel==='whatsapp'&&input?.template&&input?.attachment){req.once?.('aborted',aborted);res.once?.('close',aborted)}
      let outcome;try{outcome=await social.send(input,undefined,input?.whatsappReplyContext||input?.channel==='whatsapp'&&input?.template&&input?.attachment?controller.signal:undefined)}finally{req.removeListener?.('aborted',aborted);res.removeListener?.('close',aborted)}
      return respond(res,outcome.status,outcome.status===200?{result:outcome.result}:{error:outcome.error,socialSendUnconfirmed:outcome.unconfirmed===true,
        ...(outcome.telegramMigratedChatId?{telegramMigratedChatId:outcome.telegramMigratedChatId}:{}),
        ...(outcome.socialAction?{socialAction:outcome.socialAction}:{}),
        ...(outcome.needsReconnect?{needsReconnect:true,socialRecovery:outcome.socialRecovery}:{}),
        ...(outcome.socialSenderLock?{socialSenderLock:outcome.socialSenderLock}:{})},
        outcome.telegramRetryAfterSeconds?{'Retry-After':String(outcome.telegramRetryAfterSeconds)}:undefined);
    }
    if(req.method==='POST'&&path==='/bridge/heartbeat'){lastPoll=Date.now();return respond(res,200,{online:true})}
    if (req.method === 'GET' && path === '/bridge/next') {
      const mailWritePaused=req.headers['x-outlook-mail-write-paused']==='1';
      lastPoll = Date.now();
      const mailReadCapacity=req.headers['x-outlook-mail-read-capacity']!=='0'&&
        [...jobs.values()].filter(job=>job.claimed&&['mail_read_server_text','mail_search_server'].includes(job.action)).length<2;
      const queued = [...jobs.values()].find(job => !job.claimed&&
        mailApiOwner.mayClaim(job,req.headers['x-outlook-mail-owner'])&&
        (mailReadCapacity||!['mail_read_server_text','mail_search_server'].includes(job.action))&&
        (!mailWritePaused||!mailWriteJob(job)));
      if (!queued) {
        const paused=req.headers['x-outlook-webhook-paused']==='1';
        const job=inboundQueueFile&&!paused?await nextDurableWebhook({mailPaused:mailWritePaused,ownerToken:req.headers['x-outlook-mail-owner']}).catch(()=>null):null;
        return respond(res, 200, {job});
      }
      queued.claimed = true;
      try{await mailApiOwner.claim(queued.id,queued,req.headers['x-outlook-mail-owner'])}
      catch(error){if(jobs.get(queued.id)===queued)queued.claimed=false;return respond(res,409,{error:error.message,code:error.code})}
      if(jobs.get(queued.id)!==queued){await mailApiOwner.abandon(queued.id);return respond(res,200,{job:null})}
      if(googleCalendarApiNames.includes(queued.action))queued.googleApiClaimSession=apiClientSession(queued.client);
      if(availabilityApiNames.includes(queued.action))queued.availabilityClaimSession=apiClientSession(queued.client);
      const {mailAccount,calendarId,taskListId,templateId}=queued.client||{};
      return respond(res, 200, {job:{id:queued.id,action:queued.action,input:queued.input,
       clientScope:{apiClientSession:apiClientSession(queued.client),mailAccount,calendarId,...(taskListId?{taskListId}:{}),...(templateId?{templateId}:{}),
        ...((queued.client?.actions||[]).some(action=>availabilityApiNames.includes(action))?{availabilityPrincipal:!!queued.client?.id&&managedClients.get(queued.client.id)===queued.client,availabilityGoogleSources:structuredClone(queued.client?.availabilityGoogleSources||[]),availabilityDavSources:structuredClone(queued.client?.availabilityDavSources||[]),availabilityActions:(queued.client?.actions||[]).filter(action=>availabilityApiNames.includes(action))}:{}),
        ...((queued.client?.actions||[]).some(action=>googleCalendarApiNames.includes(action))?{googleCalendarPrincipal:!!queued.client?.id&&managedClients.get(queued.client.id)===queued.client,
        googleCalendarSources:structuredClone(queued.client?.googleCalendarSources||[]),googleCalendarPrivateDetails:queued.client?.googleCalendarPrivateDetails===true,
        googleCalendarActions:(queued.client?.actions||[]).filter(action=>googleCalendarApiNames.includes(action))}:{})}}});
    }
    if (req.method === 'POST' && path === '/bridge/result') {
      const result = await json(req, 512000);
      if(!result||typeof result!=='object'||Array.isArray(result)||
         typeof result.id!=='string'||typeof result.ok!=='boolean')
        return respond(res,400,{error:'Erwartet werden eine Aufruf-ID und ein boolescher Ergebnisstatus ok.'});
      if(inboundQueueFile&&typeof result?.id==='string'&&result.id.startsWith('webhook-queue-')){
        const status=await finishDurableWebhook(result,req.headers['x-outlook-mail-owner']).catch(error=>error.code==='mail-api-owner-stale'?409:503);
        return respond(res,status,status===200?{ok:true}:{error:status===503?inboundQueueError:
          status===404?'Aufruf abgelaufen.':'Ungültiges Ergebnis.'});
      }
      const job = jobs.get(result.id);
      if (!job?.claimed) return respond(res, 404, {error:'Aufruf abgelaufen.'});
      const availabilityFinish=availabilityApiNames.includes(job.action);let availabilityFinishAborted=availabilityFinish&&(req.aborted===true||res.destroyed===true&&!res.writableEnded);
      const abortAvailabilityFinish=()=>{availabilityFinishAborted=true},closeAvailabilityFinish=()=>{if(!res.writableEnded)availabilityFinishAborted=true};
      if(availabilityFinish){req.once?.('aborted',abortAvailabilityFinish);res.once('close',closeAvailabilityFinish)}
      try{await mailApiOwner.finish(job.id,job,req.headers['x-outlook-mail-owner'],()=>{
      if(availabilityFinish&&(availabilityFinishAborted||req.aborted===true||res.destroyed===true&&!res.writableEnded))throw Object.assign(new Error('Der Verfügbarkeitsauftrag wurde vor der Ergebnisausgabe beendet.'),{status:409});
      const completion=availabilityFinish?availabilityApi.consumeCompletion(job.id,result):result;
      jobs.delete(job.id);
      clearTimeout(job.timeout);
      const value=job.action==='tools'&&job.client?.actions
        ? (Array.isArray(completion.value)?completion.value.filter(tool=>job.client.actions.includes(tool?.action)):[])
        : completion.value;
      if(job.action!=='tools'&&job.action!=='access.check'&&job.client?.hash&&managedClients.has(job.client.id)){
        managedClientActivity.set(job.client.id,{action:job.action,ok:!!completion.ok,at:new Date().toISOString()});
      }
      if(job.responseFormat==='openapi'&&completion.ok){
        try{respond(job.response,200,buildOpenApi(value,{port}))}
        catch{respond(job.response,502,{error:'Die freigegebene API-Beschreibung ist ungültig. Bitte Outlook Lokal erneut öffnen.'})}
      }else respond(job.response, completion.ok ? 200 : 403, completion.ok ? {result:value} : {error:String(completion.error || 'Aktion abgelehnt.')});
      })}catch(error){if(availabilityFinish&&(availabilityFinishAborted||req.aborted===true||res.destroyed===true&&!res.writableEnded))return;return respond(res,error.status||503,{error:error.message,code:error.code})}
      finally{if(availabilityFinish){req.removeListener?.('aborted',abortAvailabilityFinish);res.removeListener('close',closeAvailabilityFinish)}}
      return respond(res, 200, {ok:true});
    }
    return respond(res, 404, {error:'Unbekannter Endpunkt.'});
  }
  const client=await findApiClient(req.headers.authorization);
  if (!client) return respond(res, 401, {error:'Gültiger API-Schlüssel erforderlich.'});
  if (req.method === 'GET' && path === '/api/v1/status') return respond(res, 200, {online:Date.now()-lastPoll<8000,version:1});
  const match = path.match(/^\/api\/v1\/(tools|call|access|openapi\.json)$/);
  if (!match || req.method !== (match[1] === 'call'?'POST':'GET')) return respond(res, 404, {error:'Unbekannter Endpunkt.'});
  let requestedAccess;
  if(match[1]==='access'){
    const actions=requestUrl.searchParams.getAll('action');
    if(actions.length!==1||!/^[a-z][a-z0-9_]{0,99}$/.test(actions[0]))
      return respond(res,400,{error:'Geben Sie für die Freigabeprüfung genau eine API-Aktion an.'});
    requestedAccess=actions[0];
    if(client.actions&&!client.actions.includes(requestedAccess))
      return respond(res,200,{result:{action:requestedAccess,allowed:false,code:'client_action_denied'}});
  }
  if (Date.now()-lastPoll >= 8000) return respond(res, 503, {error:'Lokalen Outlook-Tab öffnen und geöffnet lassen.'});
  if (jobs.size >= limit) return rejectFullApiQueue(res);
  let body;
  if(match[1]==='call'){
    try{body=await rawJson(req,2_680_000,{respondBeforeClose:true})}
    catch(error){
      if(error instanceof UnsupportedMediaType)
        return respond(res,415,{error:'Die API erwartet den Content-Type application/json.'});
      if(!(error instanceof RequestBodyTooLarge))throw error;
      return respond(res,413,{error:error.message},{Connection:'close'});
    }
  }
  let payload=requestedAccess?{action:'access.check',input:{action:requestedAccess}}:{action:'tools',input:{}};
  if(body){
    try{payload=parseUtf8Json(body)}
    catch{return respond(res,400,{error:'Die API erwartet gültiges JSON in UTF-8 ohne Byte Order Mark.'})}
  }
  if(socialDraftTextActions.includes(payload?.action)){
    if(body?.length>socialDraftJsonLimit)return respond(res,413,{error:'Anfrage zu groß.'});
    if(!validSocialDraftTextEnvelope(payload))return respond(res,400,{error:'Ungültiger Social-Textentwurf. Prüfen Sie Felder und zulässige Textlängen.'});
  }else if(['google_calendar_update_prepare','google_calendar_create_prepare'].includes(payload?.action)){
    if(body?.length>262144)return respond(res,413,{error:'Die Google-Vorbereitung überschreitet die Transportgrenze von 256 KiB.'});
    if(!validGoogleApiPrepareEnvelope(payload))return respond(res,400,{error:payload.action==='google_calendar_create_prepare'?'Ungültige Google-Anlagevorbereitung. Prüfen Sie Quelle, Titel, Beginn/Ende, Privatsicht und erlaubte Textfelder.':'Ungültige Google-Terminvorbereitung. Prüfen Sie Quelle, ETag und erlaubte Änderungsfelder.'});
  }else if(mailEntityBatchActions.has(payload?.action)){
    if(body?.length>mailEntityBatchJsonLimit)return respond(res,413,{error:'Dieser Mail-Stapel überschreitet die Transportgrenze von 256 KiB.'});
    if(!validMailEntityBatchEnvelope(payload))return respond(res,400,{error:'Ungültiger Mail-Stapel. Prüfen Sie bis zu 100 eindeutige Nachrichtenkennungen und die erlaubten Aktionsfelder.'});
  }else if(body?.length>65536&&!['mail_add_draft_attachment','calendar_add_attachment','tasks_add_attachment'].includes(payload?.action))
    return respond(res,413,{error:'Anfrage zu groß.'});
  if (!payload || typeof payload.action !== 'string' || (payload.input!=null&&(typeof payload.input!=='object'||Array.isArray(payload.input)))) {
    return respond(res, 400, {error:'Erwartet werden action und ein optionales input-Objekt.'});
  }
  if (jobs.size >= limit) return rejectFullApiQueue(res);
  if(client.hash&&managedClients.get(client.id)!==client)return respond(res,403,{error:'Dieser API-Schlüssel ist nicht mehr gültig.'});
  if (match[1]==='call'&&(['tools','webhook.incoming','access.check'].includes(payload.action)||(client.actions&&!client.actions.includes(payload.action)))) {
    return respond(res, 403, {error:'Diese Aktion ist für den API-Client nicht freigegeben.'});
  }
  return queueJob(res,payload.action,payload.input||{},client,{responseFormat:match[1]==='openapi.json'?'openapi':'json'});
}

let localServer;
let localServerStopped=false,localServerStop;
// Node-only lifecycle, shared by stdin EOF and the private native identity lane.
export function stopLocalServer(){
  if(localServerStopped)return;
  localServerStopped=true;
  localServerStop?.();
}
// The CLI and the native early entry share one lifecycle. Importing this module
// alone never starts a listener; a native entry calls this after private setup.
export function startLocalServer() {
  if(localServerStopped||localServer)return localServer;
  const activeRequests=new Set();
  const server = createServer((req,res) => {
    const request=handler(req,res).catch(error => {
      if (!res.headersSent && !res.destroyed) respond(res, 400, {error:error.message});
    });
    activeRequests.add(request);
    request.finally(()=>activeRequests.delete(request));
  });
  localServer=server;
  let nativeOwnerEnded=false;
  const stopForNativeOwner=()=>{
    if(nativeOwnerEnded)return;
    nativeOwnerEnded=true;
    retireNativeMailApi()?.catch(()=>{});
    try{contactImport.retire()}catch{process.exitCode=1;console.error('Der Kontaktimport konnte nicht sicher angehalten werden.');}
    try{inboxImages.retire()}catch{process.exitCode=1;console.error('Die Nachrichtenbildverbindung konnte nicht sicher angehalten werden.');}
    try{mailUnsubscribeApp.retire()}catch{process.exitCode=1;console.error('Der private Abmeldeverlauf konnte nicht sicher angehalten werden.');}
    try{smimeComposeApp.retire()}catch{process.exitCode=1;console.error('Der Signaturverlauf konnte nicht sicher angehalten werden.');}
    schedulingRetired=true;
    try{publicConnector.retire()}catch{process.exitCode=1;console.error('Die öffentliche Verbindung konnte nicht sicher angehalten werden.');}
    try{retireHostedGoogleExceptionJournals()}catch{process.exitCode=1;console.error('Der lokale Serienverlauf konnte beim Beenden nicht sicher angehalten werden.');}
    try{retireHostedMetaInboxPush();retireHostedWhatsAppInbox()}catch{process.exitCode=1;console.error('Der WhatsApp-Eingang konnte nicht sicher angehalten werden.');}
    telegramDeviceSync.stop();
    server.close(()=>{});
    server.closeAllConnections?.();
    // A native launcher owns this server. Do not leave its API listening after
    // the launcher's private stdin pipe disappears (including force-quit).
    const force=setTimeout(()=>process.exit(process.exitCode||0),1000);
    force.unref();
    // The terminal handler gate rejects new HTTP claims immediately. Keep the
    // private storage lane usable for receipts of already accepted HTTP/relay
    // work; a CAS after the provider reply is a new lane command, not new work.
    // Existing connection aborts/source loss still keep their original fences.
    Promise.allSettled([...activeRequests]).then(()=>Promise.allSettled([
      ()=>contactImport.drain(),()=>publicConnector.drain(),()=>mailUnsubscribeApp.drain(),()=>inboxImages.drain(),()=>smimeComposeApp.close()
    ].map(drain=>Promise.resolve().then(drain)))).then(results=>{
      if(results.some(row=>row.status==='rejected'))throw Error('Native upstream work did not drain');
      try{retireNativeStorage()}catch{process.exitCode=1;console.error('Die lokale Speicherverbindung konnte nicht sicher angehalten werden.');}
      return Promise.all([drainNativeStorage(),drainNativeMailApi()]);
    }).then(()=>{actualSchedulingStore?.close()}).then(()=>Promise.all([drainHostedGoogleExceptionJournals(),drainHostedWhatsAppInbox(),drainHostedMetaInboxPush()]))
      .catch(()=>{process.exitCode=1;console.error('Der lokale Serienverlauf konnte beim Beenden nicht vollständig abgeschlossen werden.');});
  };
  localServerStop=stopForNativeOwner;
  if(nativeReminderIpc){
    process.stdin.once('end',stopLocalServer);
    process.stdin.once('close',stopLocalServer);
    if(process.stdin.readableEnded||process.stdin.destroyed)stopLocalServer();
  }
  server.on('error', error => {
    console.error(error.code==='EADDRINUSE'
      ?'Der lokale Port '+port+' ist bereits belegt. Dieser lokale Server konnte nicht starten. Falls Outlook Lokal schon läuft, beenden Sie die bisherige App über „Outlook Lokal > Beenden“ und öffnen Sie anschließend die gewünschte App aus dem entpackten Ordner. Browser-Neuladen allein wechselt die App-Version nicht.'
      :'Lokaler Server konnte nicht starten ('+error.code+').');
    process.exitCode=1;
  });
  if(!nativeOwnerEnded)server.listen(port, '127.0.0.1', () => {
    if(nativeOwnerEnded)return;
    telegramDeviceSync.start();
    try{publicConnector.start()}catch{process.exitCode=1;console.error('Die öffentliche Verbindung bleibt angehalten. Prüfen Sie die Connector-Einstellung.');}
    console.log('Outlook im Browser koppeln: '+pairingUrl());
    if(process.platform==='darwin'&&process.argv.includes('--open')){
      const opening=spawn('/usr/bin/open',[pairingUrl()],{stdio:'ignore'});
      opening.on('error',()=>{});
    }
    if (clientsFile)console.log(clients.length+' API-Clients geladen.');
    else console.log('API-Schlüssel: '+clients[0].key);
  });
  server.on('close',()=>telegramDeviceSync.stop());
  return server;
}

if (process.argv[1] && pathToFileURL(process.argv[1]).href === import.meta.url) {
  startLocalServer();
}
