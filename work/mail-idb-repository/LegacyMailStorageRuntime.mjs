import {legacySourceStorageKeys} from './LegacySnapshotReader.mjs';
const keys=new Set(Object.values(legacySourceStorageKeys));
const operations=new Set(['write','workspace','replay']);
export function createLegacyMailStorageRuntime({barrier,storage,sourceLease}){
 if(!barrier||typeof barrier.guardArea!=='function'||typeof barrier.assertSourceWrite!=='function')throw new TypeError('A reviewed legacy source barrier is required');
 let activeFlush=null;
 const snapshot=()=>{if(!storage||typeof storage.getItem!=='function')throw Object.assign(new Error('Verified source storage required'),{code:'integration'});return Object.fromEntries([...keys].map(key=>[key,storage.getItem(key)??null]));};
 const same=(a,b)=>a&&b&&Reflect.ownKeys(a).length===keys.size&&Reflect.ownKeys(b).length===keys.size&&[...keys].every(key=>Object.hasOwn(a,key)&&Object.hasOwn(b,key)&&a[key]===b[key]);
 const assertAuthorization=token=>{if(typeof barrier.assertFlushAuthorization!=='function'||barrier.assertFlushAuthorization(token)!==undefined)throw Object.assign(new Error('Controlled authorization must be verified synchronously'),{code:'integration'});};
 return Object.freeze({
 readSourceSnapshot:snapshot,
 prepareRecoveryFlush(payload){
  if(!payload||Reflect.ownKeys(payload).length!==2||!Object.hasOwn(payload,'authorization')||!Object.hasOwn(payload,'expectedSources')||typeof barrier.assertFlushAuthorization!=='function')throw Object.assign(new Error('Typed controlled flush and verified barrier required'),{code:'integration'});
  const {authorization}=payload;
  assertAuthorization(authorization);
  sourceLease?.assertControlledRecovery();
  if(activeFlush||!same(payload.expectedSources,snapshot()))throw Object.assign(new Error('Source changed before controlled recovery flush'),{code:'conflict'});
  const expectedSources=Object.freeze(Object.fromEntries([...keys].map(key=>[key,payload.expectedSources[key]])));
  if(barrier.guardArea('legacy-mail-storage',authorization)!==undefined||barrier.assertSourceWrite(legacySourceStorageKeys.composeRecovery,authorization)!==undefined)throw Object.assign(new Error('Controlled source guards must be synchronous'),{code:'integration'});
  let used=false;
  return Object.freeze({run(operation){
   if(used||activeFlush||typeof operation!=='function')throw Object.assign(new Error('Recovery flush permit is single use'),{code:'integration'});
   used=true;
   assertAuthorization(authorization);
   if(!same(expectedSources,snapshot()))throw Object.assign(new Error('Source changed before controlled recovery flush'),{code:'conflict'});
   activeFlush={authorization,writes:0};
   try{
    const result=operation();
    if(result?.then)throw Object.assign(new Error('Controlled legacy recovery flush must be synchronous'),{code:'integration'});
    assertAuthorization(authorization);
    const after=snapshot();
    if([...keys].some(key=>key!==legacySourceStorageKeys.composeRecovery&&after[key]!==expectedSources[key]))throw Object.assign(new Error('Unrelated source changed during recovery flush'),{code:'conflict'});
    return result;
   }finally{activeFlush=null;}
  }});
 },
 guard(payload){
  if(!payload||typeof payload!=='object'||Array.isArray(payload)||Reflect.ownKeys(payload).length!==2||!Object.hasOwn(payload,'key')||!Object.hasOwn(payload,'operation')||!keys.has(payload.key)||!operations.has(payload.operation))throw Object.assign(new Error('Invalid legacy source-write hook payload'),{code:'integration'});
  const authorization=activeFlush&&payload.key===legacySourceStorageKeys.composeRecovery&&payload.operation==='write'?activeFlush.authorization:undefined;
  if(sourceLease){if(authorization!==undefined)sourceLease.assertControlledRecovery();else sourceLease.assertImmediateLegacy();}
  if(authorization!==undefined)assertAuthorization(authorization);
  if(authorization!==undefined&&activeFlush.writes)throw Object.assign(new Error('Controlled recovery permit allows one source write'),{code:'integration'});
  if(barrier.guardArea('legacy-mail-storage',authorization)!==undefined||barrier.assertSourceWrite(payload.key,authorization)!==undefined)throw Object.assign(new Error('Legacy source guards must admit synchronously'),{code:'integration'});
  if(authorization!==undefined)activeFlush.writes++;
 }});
}
