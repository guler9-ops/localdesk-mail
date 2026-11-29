import {canonicalJSON} from './UnifiedSnapshot.mjs';
import {describeUnifiedPagedSnapshot,readUnifiedPayloadPages,readUnifiedMailPages,checkedUnifiedPageLimits,fingerprintUnifiedPagedSnapshot} from './UnifiedPagedSnapshot.mjs';
const fail=(code,message)=>Object.assign(new Error(message),{code});
const clone=value=>structuredClone(value),emptyDigest='0'.repeat(64),kind='unified-paged-v1';
export function createUnifiedChunkImporter({transaction,prepare,writePrepared,crypto,assertMailFolders,limits}){
 const p=checkedUnifiedPageLimits(limits),encoder=new TextEncoder();
 const hash=async text=>Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256',encoder.encode(text))),n=>n.toString(16).padStart(2,'0')).join('');
 const key=(id,...parts)=>JSON.stringify([id,...parts]);
 const progress=row=>({id:row.id,kind,state:row.state,sourceHash:row.sourceHash,nextPage:row.nextPage,expectedPages:row.manifest.pages,counts:{...row.counts},expectedCounts:{...row.manifest.counts},percent:row.manifest.pages?Math.floor(row.nextPage*100/row.manifest.pages):100});
 const lease=ctx=>{if(ctx.sourceLease&&(ctx.sourceLease.mode!=='legacy'||ctx.sourceLease.exclusive.purpose!=='migration'))throw fail('source-conflict','Unified pages require the existing exclusive legacy migration lease');};
 async function unifiedPagedProgress(id){return transaction(['unifiedChunkImports'],'readonly',ctx=>ctx.get('unifiedChunkImports',id,row=>{if(!row||row.kind!==kind)throw fail('missing','Unified paged import not found');ctx.set(progress(row));}));}
 async function stageUnifiedBundlePages(input,{sourceLeaseFence,onProgress=()=>{},assertCurrent=async()=>{},signal,resumeId}={}){
  if(typeof onProgress!=='function'||typeof assertCurrent!=='function')throw fail('validation','Unified import callbacks must be functions');
  const described=await describeUnifiedPagedSnapshot(input,{crypto,limits:p,assertCurrent,signal}),preflightBlobs=new Set();
  for(const page of readUnifiedMailPages(described.snapshot,{...p,maxPageBytes:Math.max(1,p.maxPageBytes-64)})){
   signal?.throwIfAborted();await assertCurrent();for(const original of page){const checked=await prepare(original);for(const blob of checked.blobs)preflightBlobs.add(blob.id);if(preflightBlobs.size>10000)throw fail('limit','Too many unique attachment blobs');}
  }
  for(const recovery of described.recoveries){signal?.throwIfAborted();await prepare(recovery);}
  const opts={allowRolledBack:true,sourceLeaseFence};let id;
  const publish=async row=>{await onProgress(clone(row));signal?.throwIfAborted();await assertCurrent();};
  try{
   const initial=await transaction(['unifiedChunkImports','unifiedStages','meta','unifiedAuthority'],'readwrite',ctx=>{lease(ctx);const found={};let remaining=3;const ready=()=>{if(--remaining)return;const head=found.head?.revision||0,epoch=found.journal?.epoch||0,authority=found.authority;
    if(authority&&!(authority.state==='rolledback'&&authority.rollbackHead===head&&authority.rollbackJournalEpoch===epoch))throw fail('authority','Unified authority already exists');
    if(!authority&&(head!==0||epoch!==0))throw fail('reconciliation','Unchanged empty unified target required');
    id=described.sourceHash+'-paged-'+head+'-'+epoch;if(resumeId!==undefined&&resumeId!==id)throw fail('source-changed','Original source or target changed before resume');
    ctx.get('unifiedChunkImports',id,old=>{
     if(old&&(old.kind!==kind||old.sourceHash!==described.sourceHash||canonicalJSON(old.manifest)!==canonicalJSON(described.manifest)||old.baseHead!==head||old.baseJournalEpoch!==epoch||old.state==='active'))throw fail('conflict','Unified staged import differs from the current source');
     const row=old?{...old,state:old.nextPage===old.manifest.pages?'prepared':'receiving'}:{id,kind,state:described.manifest.pages?'receiving':'prepared',sourceHash:described.sourceHash,baseHead:head,baseJournalEpoch:epoch,manifest:described.manifest,nextPage:0,digest:emptyDigest,counts:{raw:0,mail:0,recovery:0},blobIds:[]};
     ctx.tx.objectStore('unifiedChunkImports').put(row);ctx.get('unifiedStages',id,stage=>{
      if(stage&&(stage.kind!==kind||stage.sourceHash!==row.sourceHash))throw fail('conflict','Unified stage changed');
      ctx.tx.objectStore('unifiedStages').put({id,kind,state:row.state,sourceHash:row.sourceHash,baseHead:head,baseJournalEpoch:epoch,registry:described.snapshot.registry,sources:described.manifest.sources,records:[],counts:{mail:row.manifest.counts.mail,recovery:row.manifest.counts.recovery,folders:described.snapshot.registry.customFolders.length},...(sourceLeaseFence?{sourceLeaseFence:clone(sourceLeaseFence)}:{})});ctx.set(progress(row));
     });
    });
   };for(const [name,store,nameKey]of [['head','meta','head'],['journal','meta','journalEpoch'],['authority','unifiedAuthority','active']])ctx.get(store,nameKey,row=>{found[name]=row;ready();});},opts);
   await publish(initial);let ordinal=0,current=initial;
   for(const page of readUnifiedPayloadPages(described,p)){
    if(ordinal++<initial.nextPage)continue;signal?.throwIfAborted();await assertCurrent();
    const number=ordinal-1,digest=await hash(canonicalJSON(page)),prepared=[];
    for(let index=0;index<page.entries.length;index++){
     const original=page.entries[index];let part;
     if(page.kind==='mail'){const value=await prepare(original);part={...value,mailId:original.id};}
     else if(page.kind==='recovery'){await prepare(original);part={message:clone(original)};}
     else part={raw:clone(original)};
     prepared.push({id:key(id,page.kind,page.kind==='mail'?original.id:page.kind==='recovery'?original.id:key(number,index)),importId:id,kind:page.kind,page:number,...part});
    }
    const observed=await transaction(['unifiedChunkImports'],'readonly',ctx=>ctx.get('unifiedChunkImports',id,row=>ctx.set(row)));if(!observed||observed.kind!==kind)throw fail('missing','Unified staged import disappeared');const prefix=await hash(observed.digest+':'+digest);
    current=await transaction(['unifiedChunkImports','unifiedChunkPages','unifiedChunkRows','unifiedStages'],'readwrite',ctx=>{lease(ctx);ctx.get('unifiedChunkImports',id,row=>{
     if(!row||row.kind!==kind||row.state!=='receiving'||row.nextPage!==number||row.digest!==observed.digest)throw fail('conflict','Unified page prefix changed');
     ctx.get('unifiedStages',id,stage=>{if(!stage||stage.kind!==kind||stage.state!=='receiving'||canonicalJSON(stage.sourceLeaseFence)!==canonicalJSON(sourceLeaseFence))throw fail('source-conflict','Unified stage belongs to another source capture');});
     const blobs=new Set(row.blobIds);for(const part of prepared)for(const blob of part.blobs||[])blobs.add(blob.id);if(blobs.size>10000)throw fail('limit','Too many unique attachment blobs');
     let pending=prepared.length;for(const part of prepared)ctx.get('unifiedChunkRows',part.id,old=>{if(old)throw fail('validation','Duplicate unified source row');if(--pending)return;
      const counts={...row.counts,[page.kind]:row.counts[page.kind]+prepared.length},done=number+1===row.manifest.pages;
      if(done&&(prefix!==row.manifest.digest||canonicalJSON(counts)!==canonicalJSON(row.manifest.counts)))throw fail('conflict','Final unified page manifest differs');
      for(const item of prepared)ctx.tx.objectStore('unifiedChunkRows').put(item);
      ctx.tx.objectStore('unifiedChunkPages').put({id:key(id,number),importId:id,page:number,kind:page.kind,digest,rowIds:prepared.map(item=>item.id)});
      const next={...row,state:done?'prepared':'receiving',nextPage:number+1,digest:prefix,counts,blobIds:[...blobs]};ctx.tx.objectStore('unifiedChunkImports').put(next);if(done)ctx.get('unifiedStages',id,stage=>ctx.tx.objectStore('unifiedStages').put({...stage,state:'prepared'}));ctx.set(progress(next));
     });
    });},opts);await publish(current);
   }
   const final=await unifiedPagedProgress(id);return {id,sourceHash:final.sourceHash,baseHead:Number(id.split('-').at(-2)),baseJournalEpoch:Number(id.split('-').at(-1)),paged:true,counts:{mail:final.expectedCounts.mail,recovery:final.expectedCounts.recovery,folders:described.snapshot.registry.customFolders.length},progress:final};
  }catch(cause){if(id)try{await transaction(['unifiedChunkImports'],'readwrite',ctx=>{lease(ctx);ctx.get('unifiedChunkImports',id,row=>{if(row&&row.state!=='active')ctx.tx.objectStore('unifiedChunkImports').put({...row,state:'paused'});});},opts)}catch{}throw cause;}
 }
 async function readUnifiedPagedOriginals(id){
  const data=await transaction(['unifiedStages','unifiedChunkImports'],'readonly',ctx=>{const value={};ctx.set(value);ctx.get('unifiedStages',id,row=>value.stage=row);ctx.get('unifiedChunkImports',id,row=>value.import=row);});
  if(data.stage?.kind!==kind||!data.import||data.import.nextPage!==data.import.manifest.pages||canonicalJSON(data.stage.sources)!==canonicalJSON(data.import.manifest.sources))throw fail('corrupt','Unified original pages are incomplete');
  const parts=Object.fromEntries(Object.entries(data.stage.sources).map(([name,value])=>[name,value===null?null:new Array(value.parts)]));
  for(let number=0;number<data.import.manifest.pages;number++)await transaction(['unifiedChunkPages','unifiedChunkRows'],'readonly',ctx=>ctx.get('unifiedChunkPages',key(id,number),page=>{if(!page||page.importId!==id||page.page!==number||!Array.isArray(page.rowIds)||page.rowIds.length>p.maxPageRecords||new Set(page.rowIds).size!==page.rowIds.length)throw fail('corrupt','Unified original page receipt missing');if(page.kind!=='raw')return;for(const rowId of page.rowIds)ctx.get('unifiedChunkRows',rowId,row=>{if(!row?.raw||!Object.hasOwn(parts,row.raw.key)||parts[row.raw.key]===null||!Number.isSafeInteger(row.raw.index)||row.raw.index<0||row.raw.index>=data.stage.sources[row.raw.key].parts||typeof row.raw.text!=='string'||row.raw.text.length>Math.max(1,Math.floor(p.maxPageBytes/8)))throw fail('corrupt','Unified original source part missing');parts[row.raw.key][row.raw.index]=row.raw.text;});}));
  const sources={};for(const [name,value]of Object.entries(parts)){if(value!==null&&Array.from({length:value.length},(_,index)=>index).some(index=>!Object.hasOwn(value,index)))throw fail('corrupt','Unified original source part missing');sources[name]=value===null?null:value.join('');if(value!==null&&sources[name].length!==data.stage.sources[name].length)throw fail('corrupt','Unified original source length differs');}
  const snapshot={version:1,sources,registry:data.stage.registry};if(await fingerprintUnifiedPagedSnapshot(snapshot,{crypto})!==data.stage.sourceHash)throw fail('corrupt','Unified original snapshot differs');return snapshot;
 }
 async function activateUnifiedPagedBundle({id,sourceHash,expectedHead,expectedJournalEpoch,sourceLeaseFence}){
  await readUnifiedPagedOriginals(id);
  return transaction(['unifiedStages','unifiedAuthority','unifiedChunkImports','unifiedChunkPages','unifiedChunkRows','records','blobs','recovery','folderRegistry','attempts','meta'],'readwrite',ctx=>{lease(ctx);ctx.get('unifiedStages',id,stage=>{
   if(stage?.kind!==kind||stage.state!=='prepared'||stage.sourceHash!==sourceHash||stage.baseHead!==expectedHead||stage.baseJournalEpoch!==expectedJournalEpoch||canonicalJSON(stage.sourceLeaseFence)!==canonicalJSON(sourceLeaseFence))throw fail('conflict','Paged unified proposal changed');
   ctx.get('unifiedChunkImports',id,row=>{
    if(row?.kind!==kind||row.state!=='prepared'||row.nextPage!==row.manifest.pages||row.digest!==row.manifest.digest||canonicalJSON(row.counts)!==canonicalJSON(row.manifest.counts))throw fail('conflict','Paged unified import is incomplete');
    const found={};let pending=7;const ready=()=>{if(--pending)return;const head=found.head?.revision||0,epoch=found.journal?.epoch||0,authority=found.authority,pristine=!authority&&head===0&&epoch===0||authority?.state==='rolledback'&&authority.rollbackHead===head&&authority.rollbackJournalEpoch===epoch;
     if(!pristine||head!==expectedHead||epoch!==expectedJournalEpoch||found.registry||found.records||found.recovery||found.attempts)throw fail('conflict','Unified target contains changed data');
     let mail=0,recovery=0,raw=0;const mailIds=new Set(),recoveryIds=new Set();
     const finish=()=>{
      if(mail!==row.manifest.counts.mail||recovery!==row.manifest.counts.recovery||raw!==row.manifest.counts.raw)throw fail('corrupt','Prepared unified records are incomplete');
      const nextHead=head+1,nextEpoch=epoch+1;ctx.tx.objectStore('folderRegistry').put({id:'active',revision:1,config:stage.registry});ctx.tx.objectStore('meta').put({id:'head',revision:nextHead});ctx.tx.objectStore('meta').put({id:'journalEpoch',epoch:nextEpoch});
      const receipt={id:'active',version:1,state:'active',stageId:id,sourceHash,activatedHead:nextHead,activatedJournalEpoch:nextEpoch,registryRevision:1,counts:{mail,recovery,folders:stage.registry.customFolders.length}};
      if(ctx.sourceLease)ctx.tx.objectStore('meta').put({...ctx.sourceLease,mode:'idb'});ctx.tx.objectStore('unifiedAuthority').put(receipt);ctx.tx.objectStore('unifiedStages').put({...stage,state:'active'});ctx.tx.objectStore('unifiedChunkImports').put({...row,state:'active'});ctx.set({receipt,fence:{head:nextHead,journalEpoch:nextEpoch,registryRevision:1,activationId:id}});
     };
     const pageAt=number=>{
      if(number===row.manifest.pages){finish();return;}
      ctx.get('unifiedChunkPages',key(id,number),page=>{
       if(!page||page.importId!==id||page.page!==number||!['raw','mail','recovery'].includes(page.kind)||!Array.isArray(page.rowIds)||!page.rowIds.length||page.rowIds.length>p.maxPageRecords||new Set(page.rowIds).size!==page.rowIds.length)throw fail('corrupt','Unified activation page receipt differs');
       let remaining=page.rowIds.length;
       for(const rowId of page.rowIds)ctx.get('unifiedChunkRows',rowId,part=>{
        if(!part||part.id!==rowId||part.importId!==id||part.page!==number||part.kind!==page.kind)throw fail('corrupt','Unified activation row differs');
        if(part.kind==='raw')raw++;
        else if(part.kind==='mail'){
         if(typeof part.value?.id!=='string'||part.value.id!==part.mailId||mailIds.has(part.mailId))throw fail('corrupt','Unified mail identity differs');mailIds.add(part.mailId);assertMailFolders(part.value,stage.registry);writePrepared(ctx,part,()=>ctx.putRecord({id:part.value.id,revision:1,value:part.value}));mail++;
        }else{
         if(typeof part.message?.id!=='string'||part.message.folder!=='Entwürfe'||recoveryIds.has(part.message.id))throw fail('corrupt','Unified recovery identity differs');recoveryIds.add(part.message.id);ctx.tx.objectStore('recovery').put({id:part.message.id,generation:1,retired:0,message:part.message});recovery++;
        }
        if(!--remaining)pageAt(number+1);
       });
      });
     };pageAt(0);
    };
    for(const [name,store,entry]of [['head','meta','head'],['journal','meta','journalEpoch'],['authority','unifiedAuthority','active'],['registry','folderRegistry','active']])ctx.get(store,entry,value=>{found[name]=value;ready();});
    for(const name of ['records','recovery','attempts']){const request=ctx.tx.objectStore(name).openCursor();request.onsuccess=()=>{try{found[name]=!!request.result;ready();}catch(cause){ctx.fail(cause)}};}
   });
  });},{allowRolledBack:true,sourceLeaseFence});
 }
 return {stageUnifiedBundlePages,unifiedPagedProgress,readUnifiedPagedOriginals,activateUnifiedPagedBundle};
}
