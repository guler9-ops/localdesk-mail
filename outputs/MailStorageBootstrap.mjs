import {configuredSources} from './MailStorageConfiguration.mjs';import {createMigrationService,blockedStorageAdmission} from './MailStorageMigration.mjs';
export async function bootstrapStorage({submissionPath,folderOverride,transferOverride,inspect,onActivated,ownerCapability}={}){
 let configuration;try{configuration=configuredSources({submissionPath,folderOverride,transferOverride})}catch{
  const admission=blockedStorageAdmission(),fail=()=>{throw Object.assign(Error('Die konfigurierte lokale Speicherung muss geprüft werden. Andere Mailfunktionen bleiben verfügbar.'),{code:'storage-configuration'})},status=async()=>({phase:'blocked',eligible:false,reason:'configuration-invalid'});
  return {admission,service:Object.freeze({status,preview:status,confirm:fail,recover:fail,startup:async()=>admission})};
 }
 const service=createMigrationService({configuration,inspect,onActivated,ownerCapability});return {service,admission:await service.startup()};
}
