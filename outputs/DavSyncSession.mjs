import {createHash} from 'node:crypto';
import {collectDavChanges} from './DavSyncRun.mjs';

const failed=kind=>({ok:false,kind});
const digest=data=>createHash('sha256').update(data).digest('hex');

export function davSyncSession(journal,run){
 async function recover(id,pending,baseAppliedPendingId,signal,fullSnapshot){
  const changes=[];
  const refs=pending.changes.filter(row=>row.kind==='upsert');
  let bytes=0;
  changes.push(...pending.changes.filter(row=>row.kind==='remove'));
  // Recover a staged batch without widening the request or accepting a changed version.
  for(const item of refs){
   signal?.throwIfAborted();
   const fetched=await run(id,'multiget',{items:[{href:item.href,etag:item.etag}]},signal);
   signal?.throwIfAborted();
   if(!fetched?.ok)return fetched;
   const records=fetched.records;
   const record=records?.[0];
   if(records?.length!==1||record?.href!==item.href||typeof record.data!=='string'||typeof record.etag!=='string')return failed('partial');
   if(item.etag!==record.etag||item.digest!==digest(record.data))return failed('changed');
   bytes+=Buffer.byteLength(record.data);
   if(bytes>8_000_000)return failed('limit');
   changes.push({...record,kind:'upsert'});
  }
  return {ok:true,pendingId:pending.id,baseAppliedPendingId,changes,fullSnapshot};
 }
 return {
  async prepare(id,signal){
   signal?.throwIfAborted();
   const {checkpoint,pending}=await journal.open(id);
   if(pending){
    const replayed=await recover(id,pending,checkpoint.appliedPendingId,signal,checkpoint.token===null&&checkpoint.appliedPendingId===null&&checkpoint.resources.length===0);
    return replayed.ok?replayed:{...replayed,pendingId:pending.id};
   }
   const result=await collectDavChanges(
    (action,options,signal)=>run(id,action,options,signal),checkpoint,{signal});
   if(!result.ok)return result;
   signal?.throwIfAborted();
   try{
    const staged=await journal.stage(id,{baseRevision:checkpoint.revision,
     nextToken:result.cursor.token,resources:result.cursor.resources,changes:result.changes.map(change=>
      change.kind==='upsert'?{href:change.href,kind:change.kind,etag:change.etag,digest:digest(change.data)}:change)});
    return {ok:true,pendingId:staged.pending.id,baseAppliedPendingId:checkpoint.appliedPendingId,changes:result.changes,fullSnapshot:checkpoint.token===null&&checkpoint.appliedPendingId===null&&checkpoint.resources.length===0};
   }catch(error){
    if(['stale','pending'].includes(error.code))return failed(error.code);
    throw error;
   }
  },
  async commit(id,pendingId){
   const {checkpoint}=await journal.commit(id,pendingId);
   return {ok:true,appliedPendingId:checkpoint.appliedPendingId};
  },
  async discard(id,pendingId){
   await journal.discard(id,pendingId);
   return {ok:true};
  }
 };
}
