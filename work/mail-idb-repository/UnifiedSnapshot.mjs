import {validateRegistry,assertMailFolders} from './FolderRegistry.mjs';
const fail=(code,message)=>Object.assign(new Error(message),{code});
export const sourceKeys=Object.freeze(['mail','folders','parents','favorites','composeRecovery']);
export function canonicalJSON(value){return JSON.stringify(value,(_,item)=>item&&typeof item==='object'&&!Array.isArray(item)?Object.fromEntries(Object.entries(item).sort(([a],[b])=>a<b?-1:a>b?1:0)):item);}
export function decodeUnifiedSnapshot(input){
 if(!input||Array.isArray(input)||Object.keys(input).some(k=>!['version','sources','registry'].includes(k))||input.version!==1||!input.sources||Array.isArray(input.sources)||Object.keys(input.sources).length!==sourceKeys.length||Object.keys(input.sources).some(k=>!sourceKeys.includes(k)))throw fail('validation','Invalid unified migration snapshot');
 const snapshot=JSON.parse(JSON.stringify(input)),encoder=new TextEncoder();let total=0;
 for(const key of sourceKeys){const raw=snapshot.sources[key];if(raw!==null&&typeof raw!=='string')throw fail('validation','Raw source must be string or null');const bytes=raw===null?0:encoder.encode(raw).length;total+=bytes;if(bytes>(['mail','composeRecovery'].includes(key)?32000000:256000))throw fail('limit','Legacy source exceeds limit');}
 if(total>65000000)throw fail('limit','Unified legacy snapshot exceeds limit');
 const config=validateRegistry(snapshot.registry),parse=(key,fallback)=>{try{return snapshot.sources[key]===null?fallback:JSON.parse(snapshot.sources[key]);}catch{throw fail('validation','Legacy '+key+' is not valid JSON');}};
 for(const [key,value]of [['folders',config.customFolders],['parents',config.parents],['favorites',config.favorites]])if(snapshot.sources[key]!==null&&canonicalJSON(parse(key,null))!==canonicalJSON(value))throw fail('validation','Reviewed folder configuration differs from raw '+key+' source');
 const records=parse('mail',[]),recoveries=parse('composeRecovery',[]);
 if(!Array.isArray(records)||records.length>10000||records.some(m=>!m||typeof m.id!=='string')||new Set(records.map(m=>m.id)).size!==records.length)throw fail('validation','Invalid or duplicate mail rows');
 if(!Array.isArray(recoveries)||recoveries.length>1000||recoveries.some(m=>!m||typeof m.id!=='string'||m.folder!=='Entwürfe')||new Set(recoveries.map(m=>m.id)).size!==recoveries.length)throw fail('validation','Invalid or duplicate compose recovery rows');
 for(const message of records)assertMailFolders(message,config);
 for(const message of [...records,...recoveries]){
  if(message.attachments!=null&&(!Array.isArray(message.attachments)||message.attachments.some(a=>!a||typeof a!=='object'||Array.isArray(a))))throw fail('validation','Invalid legacy attachments');
  if((message.attachments||[]).some(a=>a.repositoryBlob))throw fail('validation','Legacy snapshot requires attachment bytes');
 }
 return {snapshot:{...snapshot,registry:config},records,recoveries};
}
