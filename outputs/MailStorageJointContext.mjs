import {isNativeStorageCoordinator} from './NativeStorageChannel.mjs';import {validateLegacyImage,validateLegacyRow} from './MailStorageLegacySchema.mjs';import {validateTreeRow} from './MailStorageTreeRowSchema.mjs';import {validateLegacyTransferImage,validateLegacyTransferRow,validateTransferRow} from './MailStorageTransferSchema.mjs';
const contexts=new WeakMap(),facades=new WeakMap(),kinds=new WeakMap();const clone=x=>structuredClone(x),canonical=x=>Array.isArray(x)?x.map(canonical):x&&typeof x==='object'?Object.fromEntries(Object.keys(x).sort().map(key=>[key,canonical(x[key])])):x,stable=x=>JSON.stringify(canonical(x));
const fail=()=>Object.assign(Error('Der gemeinsame native Verlauf ist nicht konsistent.'),{code:'joint-journal'});
export const isJointPair=(folder,transfer)=>kinds.get(folder)==='folders'&&kinds.get(transfer)==='transfers'&&facades.get(folder)===facades.get(transfer);
export const isJointFolder=value=>kinds.get(value)==='folders';
export function registerFacade(value,ctx,kind){kinds.set(value,kind);facades.set(value,ctx)}
export async function jointContext(proxy){
 if(!isNativeStorageCoordinator(proxy))throw TypeError('Actual private joint native coordinator required');let initial=contexts.get(proxy);if(initial)return initial;
 initial=(async()=>{const preview=await proxy.call('legacy'),sourceRows=preview.sources;if(!Array.isArray(sourceRows)||sourceRows.length!==2)throw fail();const originals={folders:validateLegacyImage(sourceRows[0].image),transfers:validateLegacyTransferImage(sourceRows[1].image)},byId=Object.fromEntries(Object.entries(originals).map(([ns,data])=>[ns,new Map(data.rows.map(row=>[row.id,row]))]));
  const ctx={queue:Promise.resolve(),active:new Set(),originals,byId,proxy,sourceRecords:sourceRows.map(({image,...row})=>row)};
  ctx.decode=image=>{
   if(image?.version!==3||!Array.isArray(image.legacySources?.sources)||image.legacySources.sources.length!==2||image.legacySources.sources.some(({originalFlags,...row},i)=>{const {originalFlags:ignored,...expected}=ctx.sourceRecords[i];return stable(row)!==stable(expected)})||!image.treeEpochs||Object.values(image.treeEpochs).some(x=>!Number.isSafeInteger(x)||x<0))throw fail();
   const data={folders:clone(image.folders),transfers:clone(image.transfers),treeEpochs:clone(image.treeEpochs)};
   for(const ns of ['folders','transfers']){const current=data[ns];if(!current?.resources||!Array.isArray(current.rows)||current.rows.length>originals[ns].rows.length+50||new Set(current.rows.map(row=>row.id)).size!==current.rows.length||Object.values(current.resources).some(x=>!Number.isSafeInteger(x)||x<0))throw fail();
    for(const row of current.rows){const old=byId[ns].get(row.id);if(old){(ns==='folders'?validateLegacyRow:validateLegacyTransferRow)(row);const mutable=ns==='folders'?['state','revision','dispatchedAt','completedAt','resultId','detail']:['state','revision','dispatchEmailState','dispatchedAt','completedAt','verificationRequired','items'];for(const key of Object.keys(old))if(!mutable.includes(key)&&JSON.stringify(row[key])!==JSON.stringify(old[key]))throw fail();if(ns==='transfers'){if(row.items.length!==old.items.length)throw fail();for(let i=0;i<row.items.length;i++)for(const key of Object.keys(old.items[i]))if(!['state','reason','reportedAccepted'].includes(key)&&row.items[i][key]!==old.items[i][key])throw fail()}}
     else (ns==='folders'?validateTreeRow:validateTransferRow)(row);
     const entries=ns==='folders'?[row]:row.items;if(entries.some(item=>!Object.hasOwn(current.resources,item.resource)||item.resourceVersion>current.resources[item.resource]))throw fail();
    }
    if(originals[ns].rows.some(row=>!current.rows.some(next=>next.id===row.id))||Object.entries(originals[ns].resources).some(([key,value])=>!Object.hasOwn(current.resources,key)||current.resources[key]<value))throw fail();
   }return data;
  };
  ctx.transaction=(ns,fn)=>{const work=ctx.queue.then(async()=>{proxy.assertAlive();const snapshot=await proxy.call('read'),whole=ctx.decode(snapshot.image),view={...whole[ns],treeEpochs:whole.treeEpochs,otherRows:whole[ns==='folders'?'transfers':'folders'].rows};const result=await fn(view);if(result.write){const payload={...whole,[ns]:{resources:view.resources,rows:view.rows},treeEpochs:view.treeEpochs};ctx.decode({...snapshot.image,...payload});await proxy.call('cas',{expected:snapshot.receipt,payload})}return clone(result.value)});ctx.queue=work.catch(()=>{});return work};return ctx;
 })();contexts.set(proxy,initial);return initial;
}
