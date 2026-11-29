import {openNativeStorageChannel,isNativeStorageCoordinator} from './NativeStorageChannel.mjs';
import {nativeFolderJournal} from './MailStorageFolderJournal.mjs';
import {nativeTransferJournal} from './MailStorageTransferJournal.mjs';
import {createHash} from 'node:crypto';
const owners=new WeakMap(),hex=x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x),fail=()=>Object.assign(Error('Die tatsächliche lokale Speicherquelle ist nicht durch die native App zugelassen. Andere Mailbereiche bleiben verfügbar.'),{code:'storage-owner-unavailable'});
export function storageOwner(capability,{harness=false}={}){const value=owners.get(capability);if(harness||!value)throw fail();return value}
// No proxy/stream/path issuer or test bool is accepted. Configuration is a
// restriction on the actual native source proof, never its authority.
export async function openNativeStorageOwner(configuration){
 const captured=structuredClone(configuration);
 if(captured?.layout!=='same-parent'||captured.injected||!hex(captured.proposalDigest)||!Array.isArray(captured.sources)||captured.sources.length!==2)throw fail();
 const proxy=await openNativeStorageChannel(),proof=proxy.proof;
 if(!isNativeStorageCoordinator(proxy)||proof.configDigest!==captured.proposalDigest||captured.sources.some((row,index)=>row.role!==['folders','transfers'][index]||row.path!==proof.root+'/'+proof.sourceNames[row.role]||row.configuredPath!==row.path)){await proxy.close();throw fail()}
 const expected=createHash('sha256').update(JSON.stringify(captured.sources)).digest('hex');if(expected!==captured.proposalDigest){await proxy.close();throw fail()}
 let retired=false,pair;
 const current=async()=>{if(retired)throw fail();proxy.assertAlive();const status=await proxy.call('status');proxy.assertAlive();if(!status||!['legacy','planned','frozen','staged','active'].includes(status.phase)||!Object.hasOwn(status,'transitionId')||status.transitionId!==null&&!hex(status.transitionId)){retired=true;await proxy.close();throw fail()}return true};
 const validateTransition=result=>{if(!result||!['planned','frozen','staged','active'].includes(result.phase)||!hex(result.transitionId))throw fail();return result};
 const value=Object.freeze({kind:'native',epoch:proxy.session,profileIdentity:proof.profileIdentity,sourceSetDigest:proof.sourceSetDigest,configDigest:proof.configDigest,current,
  async inspect(){if(retired)throw fail();proxy.assertAlive();const result=await proxy.call('inspect');proxy.assertAlive();return result},
  async begin(expected,{signal}={}){await current();signal?.throwIfAborted();const prepared=await proxy.call('prepare-sources',{expected});await current();signal?.throwIfAborted();if(!Array.isArray(prepared?.sources)||prepared.sources.length!==2||prepared.sources.some((row,index)=>row.role!==['folders','transfers'][index]||row.name!==proof.sourceNames[row.role]))throw fail();return validateTransition(await proxy.call('begin',{expectedSources:prepared.sources.map(({image,...row})=>row)}))},
  async recover(transitionId){if(!hex(transitionId))throw fail();await current();return validateTransition(await proxy.call('recover',{transitionId}))},
  async stage(transitionId){if(!hex(transitionId))throw fail();await current();return validateTransition(await proxy.call('stage',{transitionId}))},
  async activate(transitionId){if(!hex(transitionId))throw fail();await current();return proxy.call('activate',{transitionId})},
  async snapshot(){await current();return proxy.call('read')},
  async facades(){await current();return pair??=Promise.all([nativeFolderJournal(proxy),nativeTransferJournal(proxy)]).then(([folderJournal,transferJournal])=>Object.freeze({folderJournal,transferJournal}))},
  retire(){if(retired)return;retired=true;proxy.retire()},async drain(){if(!retired)throw fail();await proxy.finished},
  toJSON(){throw fail()}
 });const capability=Object.freeze({toJSON(){throw fail()}});owners.set(capability,value);return capability;
}
