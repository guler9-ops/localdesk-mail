import {isNativeProtectionClient} from './NativeProtectionClient.mjs';
import {createSmimeProtectionService} from './SmimeProtectionService.mjs';
import {smimeProtectionRoutes} from './SmimeProtectionRoutes.mjs';
import {mkdir} from 'node:fs/promises';
import {dirname,isAbsolute,resolve} from 'node:path';
import {isNativeSigningClient} from './NativeSigningClient.mjs';
import {openSignDispatchJournal} from './SignDispatchJournal.mjs';
import {createSmimeComposeService} from './SmimeComposeService.mjs';
import {smimeComposeRoutes} from './SmimeComposeRoutes.mjs';
import {createSignJournalOperations} from './SignJournalOperations.mjs';
import {signJournalRoutes} from './SignJournalRoutes.mjs';
// journalPath remains the server-owned v1 conflict locator. The new constructor
// creates its separate fresh journal-v2 profile; it never reads/adopts v1 rows.
export async function createSmimeComposeApp({manager,signer,protector,certificateStore,journalPath,...routes}={}){
 let journal,service=null,protection=null,operations=null,startupError;
 if(isNativeSigningClient(signer)||isNativeProtectionClient(protector)){
  try{
   if(isNativeSigningClient(signer))signer.current();if(isNativeProtectionClient(protector))protector.current();if(typeof journalPath!=='string'||!isAbsolute(journalPath)||resolve(journalPath)!==journalPath)throw Error('Invalid private journal path');
   await mkdir(dirname(journalPath),{recursive:true,mode:0o700});journal=openSignDispatchJournal(journalPath);journal.list();
   if(isNativeSigningClient(signer)){
   const actual=createSmimeComposeService({manager,signer,journal});
   service=Object.freeze({...actual,availability(){try{journal.history(routes.browserOwner);return actual.availability()}catch{return {available:false,reason:'Der lokale Signaturverlauf ist angehalten. Starte die native App erneut und prüfe den freien Speicher.'}}}});
   }
   if(isNativeProtectionClient(protector))protection=createSmimeProtectionService({manager,protector,journal,store:certificateStore});
   operations=createSignJournalOperations({journal});
  }catch(error){startupError=error;try{await journal?.close()}catch{}journal=undefined;service=null;protection=null;operations=null}
 }
 const protectedRoute=smimeProtectionRoutes({...routes,service:protection});
 const signing=smimeComposeRoutes({...routes,service}),history=signJournalRoutes({...routes,operations,startupError});
 return Object.freeze({async route(req,res){return await history(req,res)||await protectedRoute(req,res)||await signing(req,res)},retire(){protection?.retire();operations?.retire();journal?.retire()},async drain(){await journal?.drain()},async close(){protection?.retire();operations?.retire();await journal?.close()}});
}
