import {legacySourceStorageKeys} from './LegacySnapshotReader.mjs';
export const requiredLegacyWriterAreas=Object.freeze(['legacy-mail-storage','composer-recovery','composer-file-read','mail-send','mail-receive','mail-status-sync','mail-folder-actions','mail-account-actions','calendar-mail','api-webhook-mail','mail-timers']);
const error=(code,message)=>Object.assign(new Error(message),{code});

// Registration is an explicit source-audit contract, not discovery of arbitrary JS
// aliases. Production activation must not claim coverage until all entrances are wired.
export function createLegacyWriterBarrier({buildId}){
 if(typeof buildId!=='string'||!buildId)throw error('integration','Reviewed runtime build identifier required');
 const covered=new Set(),jobs=new Set(),sourceKeys=new Set(Object.values(legacySourceStorageKeys));let paused=false,retired=false,authorization;
 function assertWritable(token){if(retired||paused&&token!==authorization)throw error('migration-frozen','Legacy mail writes are paused or retired');}
 return {
  confirmCoverage(area,reviewedBuildId){if(reviewedBuildId!==buildId||!requiredLegacyWriterAreas.includes(area))throw error('integration','Writer audit does not match this build/area');covered.add(area);},
  guardArea(area,token){if(!covered.has(area))throw error('untracked','Legacy writer area is not registered');assertWritable(token);},
  assertSourceWrite(key,token){if(sourceKeys.has(key))assertWritable(token);},
  assertFlushAuthorization(token){if(!paused||retired||typeof token!=='symbol'||token!==authorization)throw error('migration-frozen','No current controlled legacy flush authorization');},
  assertAuditBuild(reviewedBuildId){if(reviewedBuildId!==buildId)throw error('integration','Native source participant does not match this runtime audit build');},
  run(area,operation,{abort}={}){
   if(!covered.has(area))return Promise.reject(error('untracked','Legacy asynchronous writer is not registered'));
   try{assertWritable();}catch(cause){return Promise.reject(cause);}
   const job={abort,promise:null};jobs.add(job);job.promise=Promise.resolve().then(()=>{assertWritable();return operation();}).finally(()=>jobs.delete(job));return job.promise;
  },
  pauseLegacyWrites(){
   paused=true;const token=Symbol('controlled-legacy-flush');authorization=token;
   return {flush:callback=>callback(token),resume(){if(!retired){paused=false;authorization=undefined;}},commit(mode){if(!['idb','blocked'].includes(mode))throw error('integration','Invalid retirement disposition');retired=true;paused=true;authorization=undefined;}};
  },
  abortRequests(){for(const job of jobs)job.abort?.();},
  async settleRequests(){while(jobs.size)await Promise.allSettled([...jobs].map(job=>job.promise));},
  assertNoUnknownWriters:()=>requiredLegacyWriterAreas.every(area=>covered.has(area))&&jobs.size===0,
  status:()=>({paused,retired,pending:jobs.size,uncovered:requiredLegacyWriterAreas.filter(area=>!covered.has(area))})
 };
}
