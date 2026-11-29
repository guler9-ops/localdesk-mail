import {fileURLToPath} from 'node:url';
import {configuredSources} from './MailStorageConfiguration.mjs';
import {readOnlyInspector,interpretInspection} from './MailStorageInspection.mjs';
import {bootstrapStorage} from './MailStorageBootstrap.mjs';
import {migrationRoutes} from './MailStorageRoutes.mjs';
import {nativeStorageOwnerFor} from './NativeStorageBootstrap.mjs';
import {storageOwner} from './NativeStorageOwner.mjs';
// Called only with the real captured bridge configuration before legacy writer
// constructors. Neither fallback inspection nor browser pairing mints an owner.
export async function createMailStorageApp({port,submissionPath,folderOverride,transferOverride,onActivated,owner,browserAuthorized,parseJson,bodyErrorStatus,respond}={}){
 let configuration,capability=null;
 try{configuration=configuredSources({submissionPath,folderOverride,transferOverride});capability=await nativeStorageOwnerFor(configuration)}catch{}
 const inspect=capability?async(current,{signal}={})=>{signal?.throwIfAborted();if(current.proposalDigest!==configuration.proposalDigest)throw Error('Storage configuration changed');const data=await storageOwner(capability).inspect();signal?.throwIfAborted();return interpretInspection(current,data)}:readOnlyInspector({port,binary:fileURLToPath(new URL('./Outlook-Storage-Inspector',import.meta.url))});
 const {service,admission}=await bootstrapStorage({submissionPath,folderOverride,transferOverride,ownerCapability:capability,inspect,onActivated});
 return Object.freeze({service,admission,route:migrationRoutes({service,owner,browserAuthorized,parseJson,bodyErrorStatus,respond})});
}
