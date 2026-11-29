// Integration seam only: consumers must explicitly await initialization/reload.
// A post-migration storage failure must block writes, never revive stale legacy mail.
export function createMailStorageCoordinator({repository,readLegacy,pageSize=100}){
 let snapshot=null,authority='unknown',busy=false;
 const error=(code,message)=>Object.assign(new Error(message),{code});
 const clone=value=>JSON.parse(JSON.stringify(value));
 async function hydrate(){
  let after=null,head,records=[];
  do{
   const page=await repository.list({after,limit:pageSize,...(head===undefined?{}:{expectedHead:head})});head=page.head;
   for(const item of page.items){const full=await repository.get(item.message.id);if(!full||full.revision!==item.revision)throw error('conflict','Mail changed while loading');records.push(full);}
   after=page.next;
  }while(after!==null);
  // Includes empty results and changes during final hydration.
  await repository.list({limit:1,expectedHead:head});
  snapshot={head,records};return {mode:'repository',writable:true,...clone(snapshot)};
 }
 async function reload(){
  if(busy)throw error('busy','Mail initialization is already running');busy=true;
  try{const result=await hydrate();authority='repository';return result;}catch(cause){snapshot=null;throw error('reload-failed','Mail storage unavailable; retry loading before making changes. '+cause.message);}finally{busy=false;}
 }
 async function start({allowMigration=false}={}){
  if(busy)throw error('busy','Mail initialization is already running');busy=true;
  let raw;
  try{
   const status=await repository.status();
   if(status.head>0||status.migrations.some(m=>m.state==='active')){authority='repository';return await hydrate();}
   raw=await readLegacy();
   if(!allowMigration){authority='legacy';return {mode:'legacy',writable:false,raw,migrationRequired:true};}
   const staged=await repository.stageMigration(raw??'[]');
   await repository.activateMigration(staged.id);authority='repository';return await hydrate();
  }catch(cause){
   snapshot=null;
   // Never assume empty/legacy when DB status itself cannot be read.
   if(authority==='repository')throw error('reload-failed','Migrated mail could not be loaded. '+cause.message);
   return {mode:'recovery',writable:false,raw:raw??null,error:cause.code||'storage',message:cause.message};
  }finally{busy=false;}
 }
 async function importLegacyPages({manifest,readPage,onProgress=()=>{},signal}={}){
  if(busy)throw error('busy','Mail initialization is already running');
  if(typeof readPage!=='function'||typeof onProgress!=='function')throw error('validation','Paged source and progress callback required');
  busy=true;let progress;
  const publish=async next=>{progress=next;await onProgress(clone(next));signal?.throwIfAborted();};
  try{
   signal?.throwIfAborted();progress=await repository.beginChunkImport(manifest);
   if(progress.state==='active'){authority='repository';await publish(progress);return {mode:'repository-imported',writable:false,hydrationRequired:true,progress:clone(progress)};}
   if(progress.state==='paused')progress=await repository.resumeChunkImport(progress.id);
   await publish(progress);
   while(progress.nextPage<progress.expectedPages){
    signal?.throwIfAborted();const page=progress.nextPage,records=await readPage(page);signal?.throwIfAborted();
    const next=await repository.appendChunkImport({id:progress.id,page,records});await publish(next);
   }
   signal?.throwIfAborted();const result=await repository.activateChunkImport(progress.id);authority='repository';snapshot=null;await publish(result);
   // Existing hydrate still materializes full messages; do not silently do that for a large import.
   return {mode:'repository-imported',writable:false,hydrationRequired:true,progress:clone(result)};
  }catch(cause){if(signal?.aborted&&progress&&progress.state!=='active')await repository.pauseChunkImport(progress.id);throw cause;}
  finally{busy=false;}
 }
 return {start,reload,importLegacyPages,current(){return snapshot?clone(snapshot):null;}};
}
