import {createNativeBuildTransitionFacade} from './mail-idb-repository/NativeBuildTransitionFacade.mjs';
import {createSourceBuildTransitionPort} from './mail-idb-repository/SourceBuildTransition.mjs';
import {legacySourceStorageKeys} from './mail-idb-repository/LegacySnapshotReader.mjs';
const fail=(code,message)=>Object.assign(new Error(message),{code});
// Trusted Native startup only. This gate runs before the original page program
// and never initializes Source, admits a writer, or activates an API job owner.
export function createNativeBuildTransitionStartup({nativeConnection,indexedDB,locks,crypto,databaseName='outlook-local-unified-mail-v1'}={}){
 const native=nativeConnection,lifetime=new AbortController();let pending;
 const identityKeys=['clientId','generation','origin','profileId','buildId'];
 function live(identity){if(lifetime.signal.aborted)throw fail('transition-closed','Mail startup was closed');if(identity&&native.host.assertContext(native.context,identity)!==true)throw fail('transition-context','Native document changed during startup');}
 async function run(){
  live();
  // A genuinely older private host has no transition service. Existing Source
  // initialize/build guards remain mandatory and still reject old-build rows.
  if(!native?.buildTransitions)return true;
  const identity=await native.host.identify(native.context);live(identity);
  if(!identity||Object.keys(identity).sort().join(',')!==[...identityKeys].sort().join(',')||identity.origin!==native.origin||identity.profileId!==native.profileId||identity.buildId!==native.buildId)throw fail('transition-context','Native startup identity differs');
  const text=JSON.stringify({origin:native.origin,profileId:native.profileId,keys:Object.values(legacySourceStorageKeys).sort()});
  const digest=await crypto.subtle.digest('SHA-256',new TextEncoder().encode(text));live(identity);
  const scopeKey=Array.from(new Uint8Array(digest),b=>b.toString(16).padStart(2,'0')).join('');
  const facade=createNativeBuildTransitionFacade({nativeConnection:native,host:native.host,context:native.context,scopeKey,locks,signal:lifetime.signal,createSourcePort:({assertAuthorization})=>createSourceBuildTransitionPort({indexedDB,crypto,databaseName,assertAuthorization})});
  try{await facade.assertBuildReady();live(identity);return true}catch(error){live(identity)}
  // The compiled Native policy decides which exact predecessor is approved.
  // Source CAS and Native commit are awaited separately; any error blocks the
  // page. In particular, unknown CAS/commit is never cancelled or reset here.
  const {review}=await facade.reviewBuildTransition();live(identity);
  const authorization=await facade.prepareBuildTransition(review);live(identity);
  await facade.transitionReviewedBuild(authorization);live(identity);
  await facade.commitBuildTransition(authorization);live(identity);
  await facade.assertBuildReady();live(identity);return true;
 }
 return Object.freeze({prepare(){live();return pending??=run()},close(){lifetime.abort(fail('transition-closed','Mail startup was closed'))}});
}
