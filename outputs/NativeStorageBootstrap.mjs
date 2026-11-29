import {openNativeStorageOwner,storageOwner} from './NativeStorageOwner.mjs';
let armed;
const fail=()=>Object.assign(Error('Die private Speicherverbindung muss in der zugelassenen lokalen App neu geöffnet werden.'),{code:'storage-bootstrap'});
// Process-local early-entry registration. No ENV switch, renderer receipt or
// supplied owner can arm this. Root's admitted existing supervisor/FD sealer is
// a separate mandatory prerequisite, not proved by calling this function.
export function prepareNativeStorageBootstrap(){
 if(armed)throw fail();let retired=false,opening,capability,digest;
 const bind=configuration=>{
  if(retired)throw fail();if(digest&&digest!==configuration?.proposalDigest)throw fail();digest=configuration?.proposalDigest;
  return opening??=openNativeStorageOwner(configuration).then(value=>{capability=value;if(retired){storageOwner(value).retire();throw fail()}return value});
 };
 const retire=()=>{if(retired)return;retired=true;if(capability)storageOwner(capability).retire()};
 const drain=async()=>{if(!retired)throw fail();if(opening)try{await opening}catch{}if(capability){const value=storageOwner(capability);value.retire();await value.drain()}};
 armed=Object.freeze({bind,retire,drain});return Object.freeze({retire,drain});
}
export async function nativeStorageOwnerFor(configuration){return armed?armed.bind(configuration):null}
export function retireNativeStorage(){armed?.retire()}
export async function drainNativeStorage(){await armed?.drain()}
