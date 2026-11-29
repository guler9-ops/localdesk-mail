export const legacySourceStorageKeys=Object.freeze({mail:'outlook-demo-mail',folders:'outlook-demo-folders',parents:'outlook-demo-mail-folder-parents',favorites:'outlook-demo-favorites',composeRecovery:'outlook-demo-compose-recovery'});

// Invoked only under the coordinator's verified legacy writer lease, never on reload.
export function createLegacySnapshotReader({storage,registryFromSources,sourceLease}){
 if(typeof storage?.getItem!=='function'||typeof registryFromSources!=='function')throw Object.assign(new Error('Explicit legacy storage and reviewed registry builder required'),{code:'integration'});
 return async()=>{
  const sources={};for(const [name,key]of Object.entries(legacySourceStorageKeys)){sourceLease?.assertSourceCapture();const raw=storage.getItem(key);if(raw!=null&&typeof raw!=='string')throw Object.assign(new Error('Invalid raw legacy storage value'),{code:'validation'});sources[name]=raw??null;}
  const registry=await registryFromSources(Object.freeze({...sources}));return {version:1,sources,registry};
 };
}
