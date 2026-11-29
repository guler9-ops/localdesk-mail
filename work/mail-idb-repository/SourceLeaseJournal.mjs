export const sourceLeaseKey='origin-source-lease';
const fail=(code,message)=>Object.assign(new Error(message),{code});
const id=value=>typeof value==='string'&&/^[A-Za-z0-9_-]{1,160}$/.test(value);
const scope=value=>typeof value==='string'&&/^[a-f0-9]{64}$/.test(value);
const epoch=value=>Number.isSafeInteger(value)&&value>=1;
const copy=value=>JSON.parse(JSON.stringify(value));
const identity=value=>value&&id(value.clientId)&&id(value.generation)&&id(value.instance)&&id(value.buildId);
const sameIdentity=(a,b)=>a.clientId===b.clientId&&a.generation===b.generation&&a.instance===b.instance&&a.buildId===b.buildId;
export function validateSourceLease(row){
 if(!row||row.id!==sourceLeaseKey||row.version!==1||!scope(row.scopeKey)||!id(row.buildId)||!epoch(row.epoch)||!['legacy','idb','blocked'].includes(row.mode)||!Array.isArray(row.members)||row.members.length>128)throw fail('corrupt','Invalid persistent source lease');
 const seen=new Set();for(const member of row.members){if(!identity(member)||member.buildId!==row.buildId||!epoch(member.epoch)||member.epoch>row.epoch||!['legacy','idb'].includes(member.kind)||!['writer','paused'].includes(member.phase)||member.phase==='paused'&&!id(member.challenge)||seen.has(member.clientId))throw fail('corrupt','Invalid persistent source participant');seen.add(member.clientId);}
 if(row.exclusive&&(!identity(row.exclusive)||row.exclusive.buildId!==row.buildId||!id(row.exclusive.nonce)||row.exclusive.epoch!==row.epoch||!['legacy-writers','all-mail-writers'].includes(row.exclusive.scope)||!['migration','bind','rollback'].includes(row.exclusive.purpose)))throw fail('corrupt','Invalid exclusive source owner');
 return row;
}
export function assertSourceFence(row,fence){
 validateSourceLease(row);const owner=row.exclusive;
 if(!fence||!owner||fence.scopeKey!==row.scopeKey||fence.epoch!==row.epoch||fence.nonce!==owner.nonce||!sameIdentity(fence,owner))throw fail('source-conflict','Source lease changed');return true;
}
export function assertSourceWriter(row,fence){
 validateSourceLease(row);const member=row.members.find(value=>value.clientId===fence?.clientId);
 if(row.exclusive||!member||member.phase!=='writer'||member.epoch!==row.epoch||fence.epoch!==row.epoch||fence.scopeKey!==row.scopeKey||!sameIdentity(member,fence)||member.kind!==row.mode)throw fail('source-conflict','Source writer admission is no longer current');return true;
}
export function createSourceLeaseJournal({transaction,assertAdmin}){
 const write=(operation,input,body)=>transaction(['meta','unifiedAuthority'],'readwrite',ctx=>{
  assertAdmin(operation,input);
  ctx.get('meta',sourceLeaseKey,row=>ctx.get('unifiedAuthority','active',authority=>body(ctx,row,authority)));
 },{allowRolledBack:true,sourceLeaseInternal:true,suppressNotification:true});
 const currentMode=authority=>authority?.state==='active'?'idb':authority?.state==='rolledback'?'blocked':'legacy';
 const put=(ctx,row)=>{validateSourceLease(row);ctx.tx.objectStore('meta').put(row);ctx.set(copy(row));};
 const bump=row=>{if(!epoch(row.epoch+1))throw fail('limit','Source epoch exhausted');return row.epoch+1;};
 return Object.freeze({
  read:()=>transaction(['meta'],'readonly',ctx=>ctx.get('meta',sourceLeaseKey,row=>ctx.set(row?copy(validateSourceLease(row)):null))),
  initialize({scopeKey,buildId}){if(!scope(scopeKey)||!id(buildId))throw fail('validation','Invalid source scope/build');return write('initialize',{scopeKey,buildId},(ctx,row,authority)=>{if(row){validateSourceLease(row);if(row.scopeKey!==scopeKey||row.buildId!==buildId)throw fail('source-conflict','Different source scope/audited build');ctx.set(copy(row));return;}put(ctx,{id:sourceLeaseKey,version:1,scopeKey,buildId,epoch:1,mode:currentMode(authority),members:[],exclusive:null});});},
  enroll(input){
   if(!identity(input)||!['legacy','idb'].includes(input.kind))throw fail('validation','Invalid writer enrollment');
   return write('enroll',input,(ctx,row,authority)=>{validateSourceLease(row);if(row.exclusive||row.mode!==input.kind||row.mode!==currentMode(authority)||row.buildId!==input.buildId)throw fail('source-conflict','Source authority/audited build does not admit this writer');const old=row.members.find(value=>value.clientId===input.clientId);if(old?.phase==='writer'&&!sameIdentity(old,input))throw fail('source-conflict','Another instance owns this client');const member={...input,epoch:row.epoch,phase:'writer'};put(ctx,{...row,members:[...row.members.filter(value=>value.clientId!==input.clientId),member]});});
  },
  pause(input){
   if(!identity(input)||!epoch(input.epoch)||!id(input.challenge))throw fail('validation','Invalid participant pause');
   return write('pause',input,(ctx,row)=>{validateSourceLease(row);const old=row.members.find(value=>value.clientId===input.clientId);if(row.exclusive||!old||old.phase!=='writer'||old.epoch!==row.epoch||input.epoch!==row.epoch||!sameIdentity(old,input))throw fail('source-conflict','Participant changed before pause');put(ctx,{...row,members:row.members.map(value=>value===old?{...old,phase:'paused',challenge:input.challenge}:value)});});
  },
  leave(input){return write('leave',input,(ctx,row)=>{validateSourceLease(row);const old=row.members.find(value=>value.clientId===input.clientId);if(row.exclusive||!old||!sameIdentity(old,input))throw fail('source-conflict','Participant changed before leaving');put(ctx,{...row,members:row.members.filter(value=>value!==old)});});},
  claim(input){
   if(!identity(input)||!epoch(input.expectedEpoch)||!id(input.challenge)||!id(input.nonce)||!['legacy-writers','all-mail-writers'].includes(input.scope)||!['migration','bind','rollback'].includes(input.purpose)||!Array.isArray(input.roster)||input.roster.length>128||input.roster.some(value=>!identity(value)))throw fail('validation','Invalid exclusive claim');
   return write('claim',input,(ctx,row,authority)=>{
    validateSourceLease(row);if(row.epoch!==input.expectedEpoch||row.mode!==currentMode(authority)||row.buildId!==input.buildId||input.roster.some(value=>value.buildId!==row.buildId))throw fail('source-conflict','Source epoch/authority/audited build changed');
    const live=new Map(input.roster.map(value=>[value.clientId,value]));if(live.size!==input.roster.length)throw fail('validation','Duplicate census client');
    for(const value of input.roster){const member=row.members.find(member=>sameIdentity(member,value));if((!member||member.phase!=='paused'||member.challenge!==input.challenge)&&input.recover!==true)throw fail('unknown-source-client','Census client has no current quiescence acknowledgement');}
    const stale=row.members.filter(value=>!live.has(value.clientId)||live.get(value.clientId).generation!==value.generation);
    if((stale.length||row.exclusive)&&input.recover!==true)throw fail('source-recovery-required','Explicit crash recovery required');
    if(row.exclusive&&input.roster.some(value=>value.clientId===row.exclusive.clientId&&value.generation===row.exclusive.generation))throw fail('source-owner-live','Previous source owner is still present');
    const nextEpoch=bump(row),exclusive={clientId:input.clientId,generation:input.generation,instance:input.instance,buildId:input.buildId,nonce:input.nonce,epoch:nextEpoch,scope:input.scope,purpose:input.purpose};
    const members=input.roster.map(value=>({...value,kind:row.mode==='idb'?'idb':'legacy',epoch:row.epoch,phase:'paused',challenge:input.challenge}));
    put(ctx,{...row,epoch:nextEpoch,members,exclusive});
   });
  },
  release(fence){return write('release',fence,(ctx,row,authority)=>{assertSourceFence(row,fence);put(ctx,{...row,epoch:bump(row),mode:currentMode(authority),exclusive:null});});}
  ,recover(input){
   if(!identity(input)||!epoch(input.expectedEpoch)||!id(input.challenge)||!Array.isArray(input.roster)||input.roster.some(value=>!identity(value)))throw fail('validation','Invalid explicit source recovery');
   return write('recover',input,(ctx,row,authority)=>{
    validateSourceLease(row);if(!row.exclusive||row.epoch!==input.expectedEpoch||row.buildId!==input.buildId||input.roster.some(value=>value.buildId!==row.buildId))throw fail('source-conflict','Abandoned source owner/audited build changed');
    if(input.roster.some(value=>value.clientId===row.exclusive.clientId&&value.generation===row.exclusive.generation))throw fail('source-owner-live','Previous native document still exists');
    const mode=currentMode(authority),nextEpoch=bump(row),members=input.roster.map(value=>({...value,kind:mode==='idb'?'idb':'legacy',epoch:nextEpoch,phase:'paused',challenge:input.challenge}));
    put(ctx,{...row,epoch:nextEpoch,mode,members,exclusive:null});
   });
  }
 });
}
