const error=(code,message)=>Object.assign(new Error(message),{code});

// Publish mailDriver to the existing UI ONLY in the startup coordinator's onReady.
// The raw driver stays private; it may prepare snapshots while public writes are gated.
export function createCoordinatedDriverBinding({driver,getCoordinator}){
 if(!driver||typeof getCoordinator!=='function')throw error('integration','Private driver and coordinator getter required');
 let cache;
 const failReady=()=>{throw error('not-ready','Maildaten werden neu geladen. Warten Sie einen Moment.');};
 const readable=(metadataOnly=false)=>{if(!metadataOnly&&driver.readCategoryRenameSnapshot?.()?.phase==='restart-required')throw error('category-recovery','Reopen the app after the category operation');if(!metadataOnly&&driver.readWorkspaceRestoreSnapshot?.()?.operationId)throw error('workspace-recovery','Workspace mail is unavailable until recovery completes');const status=getCoordinator()?.current();if(!cache||!['active','blocked'].includes(status?.mode))failReady();return cache;};
 const clone=value=>JSON.parse(JSON.stringify(value));
 const sameMailFence=(left,right)=>left.head===right.head&&left.registryRevision===right.registryRevision&&left.activationId===right.activationId;
 const mailDriver={readCategoryRenameSnapshot:()=>{readable(true);return driver.readCategoryRenameSnapshot()},readWorkspaceRestoreSnapshot:()=>{readable(true);return driver.readWorkspaceRestoreSnapshot()},readFastmailFollowupSnapshot:()=>clone(readable().followup),readFastmailReconciliationSnapshot:()=>clone(readable().reconciliation),readSenderSweepSnapshot:()=>clone(readable().sweeps),readSnapshot:()=>readable().mail,readFolderSnapshot:()=>clone(readable().registry),readRecoverySnapshot:()=>clone(readable().recovery),
  bindingFor(id){const value=readable(),revision=value.revisions.get(id);if(!revision)throw error('conflict','Die Nachricht ist nicht mehr vorhanden.');return {head:value.fence.head,revision};},
  folderBinding(){const value=readable();return {head:value.fence.head,revision:value.registry.revision};},
  recoveryGeneration(id){return readable().generations.get(id)||0;}
 };
 for(const name of ['renameCategory','recoverCategoryRename','restoreWorkspace','fileCalendarReplies','changeMailCategories','changeMailSnooze','applyReceivedMail','commitMailSend','claimMailSend','resolveMailSend','changeFastmailFollowup','undoFastmailFollowup','reconcileFastmailViews','undoFastmailReconciliation','initializeSenderSweeps','changeSenderSweeps','runSenderSweep','undoSenderSweep','commitDraft','putRecovery','retireRecovery','changeDraftTrash','changeMetadata','changeLocalTransfer','changeFolders'])mailDriver[name]=async(...args)=>{
  const coordinator=getCoordinator(),status=coordinator?.current(),journalOnly=['putRecovery','retireRecovery'].includes(name);
  if(status?.publishing)throw error('not-ready','Die Mailansicht wird gerade gebunden. Aktion danach erneut ausführen.');
  // Independent recovery generations must remain durable while an active snapshot
  // reloads; ordinary mail commands still require full readiness. Live authority is
  // additionally checked by the repository transaction, including after rollback.
  if(journalOnly){if(status?.snapshot?.receipt?.state!=='active'||['rolledback','closed','quiescing','prepared','activating','rollingback'].includes(status.mode))failReady();}
  else{
   if(!cache||status?.mode!=='active')failReady();const binding={...cache.fence};await coordinator.whenIdle();await coordinator.checkForChanges();await coordinator.whenIdle();
   if(coordinator.current().writable!==true)failReady();if(!sameMailFence(binding,cache.fence))throw error('conflict','Die Nachricht wurde inzwischen geändert. Bitte neu laden.');
  }
  let result;try{result=await driver[name](...args)}catch(error){if(name==='restoreWorkspace')await coordinator.whenIdle();throw error}await coordinator.whenIdle();
  if(coordinator.current().writable!==true)throw Object.assign(error('reload-failed','Änderung gespeichert. Bitte die Maildaten neu laden.'),{durable:true});
  return result&&typeof result==='object'?{...result,...('messages'in result?{messages:driver.readSnapshot().filter(m=>m.recoverableAt==null)}:{}),...('registry'in result?{registry:driver.readFolderSnapshot()}:{}),...('sweeps'in result?{sweeps:driver.readSenderSweepSnapshot()}:{}),...('reconciliation'in result?{reconciliation:driver.readFastmailReconciliationSnapshot()}:{}),...('followup'in result?{followup:driver.readFastmailFollowupSnapshot()}:{})}:result;
 };
 mailDriver.allows=capability=>!!cache&&getCoordinator()?.current().mode==='active'&&driver.allows(capability);
 mailDriver.reload=()=>getCoordinator().reload();
 // Split legacy initializers are intentionally not exposed after unified activation.
 return {mailDriver:Object.freeze(mailDriver),async prepareSnapshot(snapshot,tools){
  await driver.whenIdle();const mail=await driver.adoptStartupSnapshot(snapshot,tools);
  cache={mail,followup:driver.readFastmailFollowupSnapshot(),reconciliation:driver.readFastmailReconciliationSnapshot(),sweeps:driver.readSenderSweepSnapshot(),registry:clone(snapshot.registry),recovery:clone(snapshot.recoveries.map(row=>row.message)),generations:new Map(snapshot.recoveries.map(row=>[row.message.id,row.generation])),revisions:new Map(snapshot.records.map(row=>[row.message.id,row.revision])),fence:{...snapshot.fence}};return mail;
 }};
}
