// One local category command. No provider, generic mail replacement or schema migration.
const ownErrors=new WeakMap(),fail=(code,message)=>{const error=Object.assign(Error(message),{code});ownErrors.set(error,message);return error},copy=x=>JSON.parse(JSON.stringify(x));
export const categoryRenameKey='mail-category-rename-v1';
export const categoryRenameCompleteKey='mail-category-rename-complete-v1';
const completeKey=categoryRenameCompleteKey;
export const categoryReferenceKeysV1=Object.freeze(['calendar-drafts','deleted-events','mail-searches','calendar-saved-searches','deleted-contacts','contact-view','mail-quick-steps','events','contacts','rules','layout','categories','category-colors'].map(k=>'outlook-demo-'+k));
export const categoryReferenceKeysV2=Object.freeze([...categoryReferenceKeysV1,'outlook-demo-tasks','outlook-demo-deleted-tasks']);
// Protection covers both generations; a pending v1 payload keeps exactly its 13 domains.
export const categoryReferenceKeys=categoryReferenceKeysV2;
function referenceKeys(version){if(version===1)return categoryReferenceKeysV1;if(version===2)return categoryReferenceKeysV2;throw fail('validation','Unsupported category reference version')}
export function categoryReferenceVersion(values){
 if(!Array.isArray(values))throw fail('validation','Exact category reference domains required');
 const keys=values.map(row=>row?.key);
 for(const version of [1,2]){const expected=referenceKeys(version);if(keys.length===expected.length&&new Set(keys).size===keys.length&&expected.every(key=>keys.includes(key)))return version}
 throw fail('validation','Exact category reference domains required');
}
function taskReferenceCategories(value,deleted){
 if(!Array.isArray(value))throw fail('validation','Invalid task category reference');
 for(const entry of value){const task=deleted?entry?.task:entry;if(!task||typeof task!=='object'||Array.isArray(task))throw fail('validation','Invalid task category reference');
  if(Object.hasOwn(task,'categories')){const categories=task.categories;if(!Array.isArray(categories)||categories.length>100||new Set(categories).size!==categories.length||categories.some(v=>!name(v)||!v))throw fail('validation','Invalid task categories')}
 }
}
const exact=(v,keys)=>v&&typeof v==='object'&&!Array.isArray(v)&&Object.keys(v).length===keys.length&&keys.every(k=>Object.hasOwn(v,k));
const name=v=>typeof v==='string'&&v.length<=60&&!/[\x00-\x1f\x7f]/.test(v)&&v.trim()===v;
const guard=fn=>{if(typeof fn!=='function'||fn()!==true)throw fail('conflict','The category operation changed')};
export function assertCategoryRenameIdle(row){if(row!==undefined&&row!==null)throw fail('category-recovery','Finish category recovery before other mail writes')}
function localPlan(values,version){
 const keys=referenceKeys(version);
 if(!Array.isArray(values)||values.length!==keys.length||new Set(values.map(v=>v?.key)).size!==values.length)throw fail('validation','Exact category reference domains required');let bytes=0;
 for(const row of values){if(!exact(row,['key','before','after'])||!keys.includes(row.key)||![row.before,row.after].every(v=>v===null||typeof v==='string'))throw fail('validation','Invalid category reference');for(const v of [row.before,row.after])if(v!==null){bytes+=new TextEncoder().encode(v).length;const parsed=JSON.parse(v);if(version===2&&['outlook-demo-tasks','outlook-demo-deleted-tasks'].includes(row.key))taskReferenceCategories(parsed,row.key==='outlook-demo-deleted-tasks')}}
 if(bytes>16_000_000)throw fail('category-limit','Category references exceed 16 MB; nothing was changed');return copy(values);
}
function validateReferenceProjection(rows,from,to){
 const canonical=v=>JSON.stringify(v&&typeof v==='object'?Array.isArray(v)?v.map(x=>JSON.parse(canonical(x))):Object.fromEntries(Object.keys(v).sort().map(k=>[k,JSON.parse(canonical(v[k]))])):v);
 const rename=names=>[...new Set(names.flatMap(n=>n===from?(to?[to]:[]):[n]))],update=item=>{if(item?.categories?.includes(from))item.categories=rename(item.categories);return item};
 const registry=rows.find(r=>r.key==='outlook-demo-categories'),oldNames=registry.before===null?['Rot','Blau','Grün','Gelb']:JSON.parse(registry.before);
 if(!Array.isArray(oldNames)||!oldNames.includes(from)||to&&oldNames.some(n=>n!==from&&n.toLowerCase()===to.toLowerCase()))throw fail('conflict','Category registry differs');
 for(const row of rows){if(row.before===row.after)continue;const key=row.key.slice('outlook-demo-'.length);let value=row.before===null?(key==='categories'?oldNames:key==='category-colors'?{}:null):JSON.parse(row.before);if(value===null)throw fail('category-recovery','Persist the original reference before changing this category');
  switch(key){
   case'categories':value=rename(value);break;
   case'category-colors':{const after=JSON.parse(row.after);value=Object.fromEntries(Object.entries(value).filter(([n])=>n!==from));if(to){const color=after[to];if(!['blue','green','red','yellow','orange','purple','pink','gray'].includes(color))throw fail('validation','Invalid category colour');value[to]=color}break;}
   case'events':case'contacts':case'calendar-drafts':value=value.map(update);break;
   case'tasks':value=value.map(update);break;
   case'deleted-tasks':value=value.map(row=>({...row,task:update(row.task)}));break;
   case'deleted-contacts':value=value.map(row=>({...row,contact:update(row.contact)}));break;
   case'deleted-events':value=value.map(row=>({...row,items:row.items.map(entry=>({...entry,item:update(entry.item)}))}));break;
   case'mail-searches':value=to?value.map(row=>row.filters?.category===from?{...row,filters:{...row.filters,category:to}}:row):value.filter(row=>row.filters?.category!==from);break;
   case'calendar-saved-searches':if(to)value=value.map(row=>row.state.calendarCategoryView===from?{...row,state:{...row.state,calendarCategoryView:to}}:row);break;
   case'contact-view':if(value.category===from){delete value.category;if(to)value.category=to}break;
   case'mail-quick-steps':if(to)value=value.map(row=>({...row,...(row.category===from?{category:to}:{}),...(row.removeCategory===from?{removeCategory:to}:{})}));break;
   case'rules':for(const rule of value){for(const condition of [rule,rule.additional,rule.exception])if(condition?.field==='hasCategory'&&condition.match===from){if(to)condition.match=to;else rule.enabled=false}const actions=[rule.action||'move',...(rule.also||[])];for(const [action,field]of[['categorize','category'],['uncategorize','removeCategory']])if(actions.includes(action)&&rule[field]===from){if(to)rule[field]=to;else rule.enabled=false}}break;
   case'layout':if(value.mailQuickClickCategory===from)value.mailQuickClickCategory=to||'';if(value.mailHighlights?.some(r=>r.condition==='category'&&r.match===from))value.mailHighlights=value.mailHighlights.flatMap(r=>r.condition==='category'&&r.match===from?(to?[{...r,match:to}]:[]):[r]);break;
   default:throw fail('validation','Unknown category reference domain');
  }
  if(canonical(value)!==canonical(JSON.parse(row.after)))throw fail('validation','Only category reference changes are supported');
 }
 const afterNames=JSON.parse(registry.after);if(canonical(afterNames)!==canonical(rename(oldNames)))throw fail('validation','Category registry projection differs');
}
function validIntent(v){
 if(!exact(v,['id','version','operationId','phase','from','to','fence','workspace','membership'])||v.id!==categoryRenameKey||![1,2].includes(v.version)||!['prepared','mail-committed'].includes(v.phase)||typeof v.operationId!=='string'||!v.operationId||v.operationId.length>200||!name(v.from)||!v.from||!name(v.to)||v.from===v.to||!exact(v.fence,['head','journalEpoch','registryRevision','activationId'])||!['head','journalEpoch','registryRevision'].every(k=>Number.isSafeInteger(v.fence[k])&&v.fence[k]>=0)||typeof v.fence.activationId!=='string'||!v.fence.activationId||!Array.isArray(v.membership)||v.membership.length>100000)throw fail('category-recovery','Category intent is invalid');localPlan(v.workspace,v.version);validateReferenceProjection(v.workspace,v.from,v.to);let bytes=0;const known=new Set();
 for(const r of v.membership){if(!exact(r,['store','id','revision','retired','categories'])||!['records','recovery'].includes(r.store)||typeof r.id!=='string'||!r.id||r.id.length>600||!Number.isSafeInteger(r.revision)||r.revision<0||!Number.isSafeInteger(r.retired)||r.retired<0||r.categories!==null&&(!Array.isArray(r.categories)||r.categories.length>100||new Set(r.categories).size!==r.categories.length||r.categories.some(n=>!name(n)||!n)))throw fail('category-recovery','Category membership is invalid');const id=r.store+':'+r.id;if(known.has(id))throw fail('category-recovery','Duplicate category membership');known.add(id);bytes+=new TextEncoder().encode(JSON.stringify(r)).length;if(bytes>8_000_000)throw fail('category-limit','Category membership exceeds 8 MB')}
 return v;
}
// Pure codecs only: no transaction, storage or authority is obtained here.
export function validateCategoryRenameIntent(value){return copy(validIntent(value))}
export function validateCategoryRenameWorkspace({from,to,workspace,version=categoryReferenceVersion(workspace)}){
 if(!name(from)||!from||!name(to)||from===to)throw fail('validation','Invalid category rename');
 const values=localPlan(workspace,version);validateReferenceProjection(values,from,to);return{version,workspace:values};
}
export function createMailCategoryRename({transaction,bump,bumpJournal}){
 function readCategoryRename(){return transaction(['meta'],'readonly',ctx=>ctx.get('meta',categoryRenameKey,v=>ctx.set(v===undefined?null:copy(validIntent(v)))))}
 function scan(ctx,done,visit,from){const rows=[];let left=2,bytes=0;
  for(const store of ['records','recovery']){const q=ctx.tx.objectStore(store).openCursor();q.onerror=()=>ctx.fail(q.error);q.onsuccess=()=>{try{const cursor=q.result;if(!cursor){if(!--left){rows.sort((a,b)=>a.store<b.store?-1:a.store>b.store?1:a.id<b.id?-1:a.id>b.id?1:0);done(rows)}return}const row=cursor.value,message=store==='records'?row.value:row.message,categories=message&&Object.hasOwn(message,'categories')?message.categories:null;
    if(store==='records'&&(!message||message.id!==row.id)||store==='recovery'&&message&&message.id!==row.id||store==='recovery'&&message&&row.generation<=row.retired)throw fail('category-recovery','Original mail row is inconsistent');const meta={store,id:row.id,revision:store==='records'?row.revision:row.generation,retired:store==='records'?0:row.retired,categories};if(typeof meta.id!=='string'||!Number.isSafeInteger(meta.revision)||meta.revision<0||!Number.isSafeInteger(meta.retired)||meta.retired<0||categories!==null&&(!Array.isArray(categories)||categories.length>100||categories.some(n=>!name(n)||!n)))throw fail('category-recovery','Mail category metadata is invalid');bytes+=new TextEncoder().encode(JSON.stringify(meta)).length;if(rows.length>=100000||bytes>8_000_000)throw fail('category-limit','Category membership is too large; nothing was changed');const next=()=>{rows.push(copy(meta));visit?.({store,row,message});cursor.continue()};if(store==='records'&&message?.categories?.includes(from)&&row.attemptId)ctx.get('attempts',row.attemptId,attempt=>{if(attempt?.state==='unconfirmed')throw fail('unconfirmed','An unresolved send must remain unchanged');next()});else next();
   }catch(e){ctx.fail(e)}}}
 }
 function current(ctx,fence,done){const got={};let left=3;const finish=()=>{if(!--left){if(got.head?.revision!==fence.head||got.journal?.epoch!==fence.journalEpoch||got.registry?.revision!==fence.registryRevision)throw fail('conflict','Mail metadata changed during category operation');done()}};ctx.get('meta','head',v=>{got.head=v;finish()});ctx.get('meta','journalEpoch',v=>{got.journal=v;finish()});ctx.get('folderRegistry','active',v=>{got.registry=v;finish()})}
 async function beginCategoryRename({id,from,to,workspace,fence,assertCurrent}){
  const version=categoryReferenceVersion(workspace),values=localPlan(workspace,version);if(typeof id!=='string'||!id||id.length>200||!name(from)||!from||!name(to)||from===to)throw fail('validation','Invalid category rename');guard(assertCurrent);
  return transaction(['meta','records','recovery','attempts','folderRegistry'],'readwrite',ctx=>ctx.get('meta',categoryRenameKey,prior=>{assertCategoryRenameIdle(prior);current(ctx,fence,()=>scan(ctx,(membership)=>{guard(assertCurrent);const intent=validIntent({id:categoryRenameKey,version,operationId:id,phase:'prepared',from,to,fence:copy(fence),workspace:values,membership});ctx.tx.objectStore('meta').put(intent);ctx.set(copy(intent))},undefined,from))}),{requireActivationBinding:true,expectedActivationId:fence.activationId,categoryRenameInternal:true,suppressNotification:true});
 }
 function commitCategoryRename({id,expectedActivationId,assertCurrent}){return transaction(['meta','records','recovery','attempts','folderRegistry'],'readwrite',ctx=>ctx.get('meta',categoryRenameKey,value=>{
  const intent=validIntent(value);if(intent.operationId!==id||intent.phase!=='prepared')throw fail('category-recovery','Wrong category commit phase');if(intent.fence.activationId!==expectedActivationId)throw fail('conflict','Category activation changed');current(ctx,intent.fence,()=>scan(ctx,(membership)=>{if(JSON.stringify(membership)!==JSON.stringify(intent.membership))throw fail('conflict','Mail category membership changed');guard(assertCurrent);
   bump(ctx,head=>bumpJournal(ctx,journalEpoch=>{const committed={...intent,phase:'mail-committed',fence:{...intent.fence,head,journalEpoch}};ctx.tx.objectStore('meta').put(committed);ctx.set(copy(committed))}));
  },({store,row,message})=>{if(!message?.categories?.includes(intent.from))return;const categories=[...new Set(message.categories.flatMap(n=>n===intent.from?(intent.to?[intent.to]:[]):[n]))];if(store==='records')ctx.putRecord({...row,revision:row.revision+1,value:{...message,categories}});else ctx.tx.objectStore(store).put({...row,generation:row.generation+1,message:{...message,categories}})},intent.from));
 }),{requireActivationBinding:true,expectedActivationId,categoryRenameInternal:true,suppressNotification:true})}
 function finishCategoryRename({id,expectedActivationId,rollback=false,assertCurrent}){return transaction(['meta','folderRegistry'],'readwrite',ctx=>ctx.get('meta',categoryRenameKey,value=>{const intent=validIntent(value);if(intent.fence.activationId!==expectedActivationId||intent.operationId!==id||intent.phase!==(rollback?'prepared':'mail-committed'))throw fail('category-recovery','Wrong category completion phase');current(ctx,intent.fence,()=>{guard(assertCurrent);ctx.tx.objectStore('meta').put({id:completeKey,version:1,operationId:id,rollback,fence:intent.fence});ctx.tx.objectStore('meta').delete(categoryRenameKey);ctx.set({finished:true,rollback})})}),{requireActivationBinding:true,expectedActivationId,categoryRenameInternal:true})}
 return{readCategoryRename,beginCategoryRename,commitCategoryRename,finishCategoryRename};
}
// Before classic Main: inspect only an existing database, never create/upgrade it.
export async function readEarlyCategoryRename({indexedDB,databaseName}){
 if(typeof indexedDB?.databases!=='function')throw fail('integration','Actual database census required');const names=await indexedDB.databases();if(!names.some(d=>d.name===databaseName))return false;
 return new Promise((resolve,reject)=>{const q=indexedDB.open(databaseName);q.onupgradeneeded=()=>{q.transaction.abort();reject(fail('category-recovery','Existing mail database changed'))};q.onerror=()=>reject(q.error);q.onsuccess=()=>{const db=q.result;let tx;try{tx=db.transaction(['meta'],'readonly');const r=tx.objectStore('meta').get(categoryRenameKey);let pending=false;r.onsuccess=()=>{pending=r.result!==undefined};tx.oncomplete=()=>{db.close();resolve(pending)};tx.onabort=()=>{db.close();reject(tx.error||fail('category-recovery','Category status unavailable'))}}catch(e){db.close();reject(e)}}});
}
export function createMailCategoryRenameRuntime({sourceLease,provider,getDriver,storage,startupLocked=false,onState=()=>{}}){
 if(!sourceLease||['status','captureWriter','assertWriter'].some(k=>typeof sourceLease[k]!=='function')||!provider||typeof getDriver!=='function'||['getItem','setItem','removeItem'].some(k=>typeof storage?.[k]!=='function'))throw fail('integration','Actual category source integration required');
 let phase=startupLocked?'startup-locked':'ready',operation=null,recoveryDriver=null,closed=false,pause=null;
 const status=()=>({phase,blocked:phase!=='ready',pending:!!operation}),notify=()=>{try{onState(status())}catch{}};
 const errorText=(error,language)=>{if(!ownErrors.has(error))return null;if(language!=='de')return error.message;return ({'The category operation changed':'Die Kategorieänderung wurde inzwischen geändert.','Finish category recovery before other mail writes':'Schließen Sie die Kategorie-Wiederherstellung vor weiteren Mailänderungen ab.','Category references are paused until recovery completes':'Die lokalen Kategorieverweise sind bis zum Abschluss der Wiederherstellung gesperrt.','Wait for the category operation before closing':'Warten Sie vor dem Schließen auf die Kategorieänderung.','The original category form or source changed':'Das ursprüngliche Kategorienformular oder der Speicher wurde geändert.','A category reference changed outside this operation':'Ein Kategorieverweis wurde außerhalb dieses Vorgangs geändert. Es werden keine fremden Daten überschrieben.','Category reference write was not confirmed':'Das Speichern des Kategorieverweises wurde nicht bestätigt.','Category reference result changed':'Der gespeicherte Kategorieverweis wurde inzwischen geändert.','Committed category changes cannot be rolled back':'Bestätigte Kategorieänderungen können nicht zurückgesetzt werden.','Category writer unavailable':'Der aktuelle Kategorienspeicher ist nicht verfügbar.','An unresolved send must remain unchanged':'Eine unbestätigte Sendung muss unverändert bleiben.','Persist the original reference before changing this category':'Speichern Sie die ursprünglichen Verweise, bevor Sie diese Kategorie ändern.','Category references exceed 16 MB; nothing was changed':'Die Kategorieverweise überschreiten 16 MB. Es wurde nichts geändert.','Category membership is too large; nothing was changed':'Der Kategorie-Bestand überschreitet die Grenze. Es wurde nichts geändert.'})[error.message]||error.message};
 function assertStorageWrite(key,controlled){if(categoryReferenceKeys.includes(String(key))&&phase!=='ready'&&!controlled)throw fail('category-recovery','Category references are paused until recovery completes')}
 function assertCloseReady(){if(operation)throw fail('category-busy','Wait for the category operation before closing')}
 function capture(driver,capability=true){if(closed||!driver||sourceLease.status().kind!=='idb'||capability&&driver.allows('mail.categoryRename')!==true)throw fail('not-ready','Category writer unavailable');const fence=sourceLease.captureWriter();sourceLease.assertWriter(fence);return{driver,fence}}
 function check(own,isCurrent){if(closed||sourceLease.status().kind!=='idb'||isCurrent()!==true)throw fail('conflict','The original category form or source changed');sourceLease.assertWriter(own.fence);return true}
 function valuesCurrent(rows){for(const row of rows){const raw=storage.getItem(row.key);if(raw!==row.before&&raw!==row.after)throw fail('category-recovery','A category reference changed outside this operation')}return true}
 async function apply(rows,guard,rollback=false){valuesCurrent(rows);for(const row of rows){guard();valuesCurrent(rows);const target=rollback?row.before:row.after;if(storage.getItem(row.key)!==target){if(target===null)storage.removeItem(row.key);else storage.setItem(row.key,target)}if(storage.getItem(row.key)!==target)throw fail('category-recovery','Category reference write was not confirmed')}guard();return verify(rows,rollback)}
 function verify(rows,rollback=false){for(const row of rows)if(storage.getItem(row.key)!==(rollback?row.before:row.after))throw fail('category-recovery','Category reference result changed');return true}
 async function execute(driver,input,recovering=false){if(operation||closed)throw fail('category-busy','Category operation unavailable');const own=capture(driver),current=()=>check(own,input.isCurrent);current();phase=recovering?'recovering':'running';pause=provider.pause();notify();
  const task=(async()=>{try{provider.abortRequests();await provider.settleRequests();current();const args={...input,assertCurrent:current,applyLocal:(rows,guard)=>apply(rows,guard,!!input.rollback),assertLocal:rows=>verify(rows,!!input.rollback)};const result=await(recovering?driver.recoverCategoryRename(args):driver.renameCategory(args));current();phase=recovering?'restart-required':'ready';recoveryDriver=recovering?driver:null;if(recovering)pause.commit();else pause.resume();notify();return result;
   }catch(error){let receipt;try{receipt=driver.readCategoryRenameSnapshot()}catch{phase='recovery';recoveryDriver=driver;pause.commit();notify();throw error}if(receipt){phase=receipt.phase==='restart-required'?'restart-required':'recovery';recoveryDriver=driver;pause.commit()}else if(error.durable){phase='restart-required';pause.commit()}else{phase='ready';pause.resume()}notify();throw error}finally{operation=null;notify()}})();operation=task;return task;
 }
 return Object.freeze({status,errorText,assertStorageWrite,assertCloseReady,run(input){if(phase!=='ready'||typeof input.isCurrent!=='function')throw fail('category-recovery','Finish current category recovery first');return execute(getDriver(),input)},recover(input){if(phase!=='recovery'||typeof input.isCurrent!=='function'||!recoveryDriver)throw fail('category-recovery','No current category recovery');return execute(recoveryDriver,input,true)},adopt(driver){const receipt=driver.readCategoryRenameSnapshot?.();if(receipt&&!operation){recoveryDriver=driver;phase='recovery';provider.pause().commit();notify();return true}if(!receipt&&phase==='startup-locked'){phase='ready';notify()}return false},receipt:()=>recoveryDriver?.readCategoryRenameSnapshot?.()||null,async close(){closed=true;if(operation)await operation.catch(()=>{})}});
}
