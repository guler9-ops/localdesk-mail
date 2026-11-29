import {randomBytes} from 'node:crypto';import {jointContext,registerFacade,isJointFolder} from './MailStorageJointContext.mjs';import {validateTreeRow} from './MailStorageTreeRowSchema.mjs';
const fail=(code='folder-journal',message='Der gemeinsame native Verlauf ist nicht sicher verfügbar.')=>Object.assign(Error(message),{code}),clone=structuredClone,terminal=new Set(['accepted','rejected','cancelled','clarified']);
export const isNativeFolderJournal=isJointFolder;
export async function nativeFolderJournal(proxy,{now=Date.now,maxNewRows=50}={}){const ctx=await jointContext(proxy);const transaction=fn=>ctx.transaction('folders',fn);
 const lookup=(data,id,owner)=>data.rows.find(row=>row.id===id&&row.owner===owner);
 const fresh=(row,revision)=>{if(!row||row.revision!==revision)throw fail('folder-stale','Diese Bestätigung ist nicht mehr aktuell.');return row};
 const blocked=(data,identity,id)=>data.rows.some(row=>row.id!==id&&row.source.identity===identity&&['dispatching','unknown'].includes(row.state))||data.otherRows.some(row=>row.source.identity===identity&&row.items.some(item=>['pending','unknown'].includes(item.state)));
 function prepared(data,id,owner,revision){const row=fresh(lookup(data,id,owner),revision),tree=data.treeEpochs[row.source.identity]||0,fence=ctx.byId.folders.has(row.id)?0:row.treeEpoch;if(row.state!=='prepared'||now()<row.createdAt||now()-row.createdAt>300000||row.resourceVersion!==data.resources[row.resource]||fence!==tree||blocked(data,row.source.identity,id))throw fail('folder-stale','Ein anderer oder unklarer Ordnerauftrag hat diese Bestätigung überholt.');return row}
 const journal=Object.freeze({
  assertAlive:()=>proxy.assertAlive(),
  assertCurrent:()=>proxy.call('guard'),
  list:owner=>transaction(data=>({value:data.rows.filter(row=>row.owner===owner)})),
  get:(id,owner)=>transaction(data=>({value:lookup(data,id,owner)||null})),
  inspect:(id,owner,revision)=>transaction(data=>{if(ctx.active.has(id))throw fail('folder-active','Dieser Auftrag läuft bereits.');return {value:prepared(data,id,owner,revision)}}),
  prepare:input=>transaction(data=>{
   if(blocked(data,input.source.identity))throw fail('folder-blocked','Ein früherer Auftrag für dieses Konto ist unklar. Prüfen und klären Sie ihn zuerst ausdrücklich.');
   while(data.rows.filter(row=>!ctx.byId.folders.has(row.id)).length>=maxNewRows){const index=data.rows.findIndex(row=>!ctx.byId.folders.has(row.id)&&terminal.has(row.state)&&!ctx.active.has(row.id));if(index<0)throw fail('folder-capacity','Der neue Ordnerverlauf ist voll. Ursprüngliche Aufträge bleiben erhalten.');data.rows.splice(index,1)}
   const row={...clone(input),id:randomBytes(32).toString('hex'),revision:randomBytes(32).toString('hex'),resourceVersion:data.resources[input.resource]||0,treeEpoch:data.treeEpochs[input.source.identity]||0,state:'prepared',createdAt:now()};if(data.rows.some(old=>old.id===row.id))throw fail();data.resources[row.resource]=row.resourceVersion;validateTreeRow(row);data.rows.push(row);return {write:true,value:row};
  }),
  async dispatch(id,owner,revision,operation){
   if(ctx.active.has(id))throw fail('folder-active','Dieser Auftrag läuft bereits.');ctx.active.add(id);
   try{const row=await transaction(data=>{const row=prepared(data,id,owner,revision),tree=data.treeEpochs[row.source.identity]||0;if(tree>=Number.MAX_SAFE_INTEGER||data.resources[row.resource]>=Number.MAX_SAFE_INTEGER)throw fail();data.treeEpochs[row.source.identity]=tree+1;data.resources[row.resource]++;Object.assign(row,{state:'dispatching',dispatchedAt:now(),revision:randomBytes(32).toString('hex')});return {write:true,value:row}});proxy.assertAlive();await proxy.call('guard');proxy.assertAlive();return await operation(row)}finally{ctx.active.delete(id)}
  },
  settle:(id,owner,revision,changes)=>transaction(data=>{const row=fresh(lookup(data,id,owner),revision);if(row.state!=='dispatching'||!changes||Object.keys(changes).some(key=>!['state','resultId','detail'].includes(key))||!['accepted','rejected','unknown'].includes(changes.state))throw fail();Object.assign(row,clone(changes),{revision:randomBytes(32).toString('hex'),completedAt:now()});return {write:true,value:row}}),
  cancel:(id,owner,revision)=>transaction(data=>{const row=fresh(lookup(data,id,owner),revision);if(row.state!=='prepared'||ctx.active.has(id))throw fail('folder-active','Ein begonnener Auftrag kann nicht zurückgenommen werden.');Object.assign(row,{state:'cancelled',detail:'cancelled',revision:randomBytes(32).toString('hex'),completedAt:now()});return {write:true,value:row}}),
  clarify:(id,owner,revision,{confirm=false}={})=>transaction(data=>{const row=fresh(lookup(data,id,owner),revision);if(confirm!==true||!['dispatching','unknown'].includes(row.state)||ctx.active.has(id))throw fail('folder-active','Laufender oder nicht ausdrücklich bestätigter Auftrag bleibt unverändert.');Object.assign(row,{state:'clarified',detail:'manually-clarified',revision:randomBytes(32).toString('hex'),completedAt:now()});return {write:true,value:row}})
 });await transaction(()=>({value:null}));registerFacade(journal,ctx,'folders');return journal;
}
