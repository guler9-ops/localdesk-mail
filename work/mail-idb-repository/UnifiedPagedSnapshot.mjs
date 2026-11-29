import {decodeUnifiedSnapshot,canonicalJSON} from './UnifiedSnapshot.mjs';
import {assertMailFolders} from './FolderRegistry.mjs';
const fail=(code,message)=>Object.assign(new Error(message),{code});
const encoder=new TextEncoder();
export const unifiedPageLimits=Object.freeze({maxRecords:10000,maxBytes:32000000,maxPageRecords:500,maxPageBytes:2000000});
export function checkedUnifiedPageLimits(input={}){
 const value={...unifiedPageLimits,...input};
 if(Object.keys(value).some(k=>!Object.hasOwn(unifiedPageLimits,k))||Object.entries(value).some(([k,v])=>!Number.isSafeInteger(v)||v<1||v>unifiedPageLimits[k]))throw fail('validation','Invalid bounded unified import limits');
 return Object.freeze(value);
}
export function normalizeUnifiedPagedSnapshot(input){
 const mail=input?.sources?.mail;
 const decoded=decodeUnifiedSnapshot({...input,sources:{...input?.sources,mail:null}});
 if(mail!==null&&typeof mail!=='string')throw fail('validation','Raw mail source must be string or null');
 const snapshot={...decoded.snapshot,sources:{...decoded.snapshot.sources,mail}};
 let total=0;for(const [name,raw]of Object.entries(snapshot.sources)){const bytes=raw===null?0:encoder.encode(raw).length;total+=bytes;if(bytes>(['mail','composeRecovery'].includes(name)?32000000:256000))throw fail('limit','Legacy source exceeds limit');}
 if(total>65000000)throw fail('limit','Unified legacy snapshot exceeds limit');
 return {snapshot,recoveries:decoded.recoveries};
}
// The original bounded raw source remains intact. Only one decoded page is retained.
export function* readUnifiedMailPages(snapshot,limits={}){
 const p=checkedUnifiedPageLimits(limits),raw=snapshot.sources.mail;if(raw===null)return;
 let index=0,count=0,bytes=0,page=[],pageBytes=2;const ids=new Set();
 const white=()=>{while(index<raw.length&&/[ \t\r\n]/.test(raw[index]))index++};
 white();if(raw[index++]!=='[')throw fail('validation','Legacy mail must be a JSON array');white();
 if(raw[index]===']'){index++;white();if(index!==raw.length)throw fail('validation','Unexpected trailing mail source bytes');return;}
 for(;;){
  white();if(raw[index]!=='{')throw fail('validation','Legacy mail rows must be JSON objects');
  const start=index,stack=[];let quoted=false,escaped=false;
  for(;index<raw.length;index++){
   const char=raw[index];if(index-start>p.maxPageBytes)throw fail('page-message-too-large','One mail row exceeds the page limit; use the unchanged single-snapshot migration.');
   if(quoted){if(escaped)escaped=false;else if(char==='\\')escaped=true;else if(char==='"')quoted=false;continue;}
   if(char==='"'){quoted=true;continue;}
   if(char==='{'||char==='['){stack.push(char);continue;}
   if(char==='}'||char===']'){const before=stack.pop();if(before!==(char==='}'?'{':'['))throw fail('validation','Invalid nested mail JSON');if(!stack.length){index++;break;}}
  }
  if(quoted||stack.length||index>raw.length)throw fail('validation','Incomplete mail JSON');
  let record;try{record=JSON.parse(raw.slice(start,index))}catch{throw fail('validation','Invalid mail JSON row')}
  if(!record||typeof record.id!=='string'||ids.has(record.id))throw fail('validation','Invalid or duplicate mail row');ids.add(record.id);
  assertMailFolders(record,snapshot.registry);
  if(record.attachments!=null&&(!Array.isArray(record.attachments)||record.attachments.some(a=>!a||typeof a!=='object'||Array.isArray(a)||a.repositoryBlob)))throw fail('validation','Legacy attachments require original inline bytes');
  const size=encoder.encode(canonicalJSON(record)).length;
  if(size+2>p.maxPageBytes)throw fail('page-message-too-large','One mail row exceeds the page limit; use the unchanged single-snapshot migration.');
  if(++count>p.maxRecords||(bytes+=size)>p.maxBytes)throw fail('limit','Unified source exceeds the existing migration limits');
  if(page.length&&(page.length>=p.maxPageRecords||pageBytes+size+1>p.maxPageBytes)){yield page;page=[];pageBytes=2;}
  pageBytes+=size+(page.length?1:0);page.push(record);white();const delimiter=raw[index++];
  if(delimiter===']'){white();if(index!==raw.length)throw fail('validation','Unexpected trailing mail source bytes');break;}
  if(delimiter!==',')throw fail('validation','Invalid mail array delimiter');
 }
 if(page.length)yield page;
}
function* packRows(records,p){
 let page=[],bytes=2;
 for(const record of records){const size=encoder.encode(canonicalJSON(record)).length;if(size+2>p.maxPageBytes)throw fail('page-message-too-large','One source row exceeds the page limit; use the unchanged single-snapshot migration.');if(page.length&&(page.length>=p.maxPageRecords||bytes+size+1>p.maxPageBytes)){yield page;page=[];bytes=2;}bytes+=size+(page.length?1:0);page.push(record);}
 if(page.length)yield page;
}
export function* readUnifiedPayloadPages(normalized,limits={}){
 const p=checkedUnifiedPageLimits(limits),payloadLimits={...p,maxPageBytes:Math.max(1,p.maxPageBytes-64)},width=Math.max(1,Math.floor(p.maxPageBytes/8));
 function* raws(){for(const [key,text]of Object.entries(normalized.snapshot.sources)){if(text===null)continue;for(let offset=0,index=0;offset<text.length;offset+=width,index++)yield {key,index,text:text.slice(offset,offset+width)};}}
 for(const entries of packRows(raws(),payloadLimits))yield {kind:'raw',entries};
 for(const entries of readUnifiedMailPages(normalized.snapshot,payloadLimits))yield {kind:'mail',entries};
 for(const entries of packRows(normalized.recoveries,payloadLimits))yield {kind:'recovery',entries};
}
export async function fingerprintUnifiedPagedSnapshot(input,{crypto=globalThis.crypto}={}){
 const {snapshot}=normalizeUnifiedPagedSnapshot(input);return Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256',encoder.encode(canonicalJSON(snapshot)))),n=>n.toString(16).padStart(2,'0')).join('');
}
export async function describeUnifiedPagedSnapshot(input,{crypto=globalThis.crypto,limits,assertCurrent=async()=>{},signal}={}){
 const normalized=normalizeUnifiedPagedSnapshot(input);
 const hash=async value=>Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256',encoder.encode(value))),n=>n.toString(16).padStart(2,'0')).join('');
 let pages=0,bytes=0,digest='0'.repeat(64);const counts={raw:0,mail:0,recovery:0};
 for(const page of readUnifiedPayloadPages(normalized,limits)){signal?.throwIfAborted();await assertCurrent();const text=canonicalJSON(page);counts[page.kind]+=page.entries.length;bytes+=encoder.encode(text).length;digest=await hash(digest+':'+await hash(text));pages++;}
 signal?.throwIfAborted();await assertCurrent();
 const width=Math.max(1,Math.floor(checkedUnifiedPageLimits(limits).maxPageBytes/8));
 const sources=Object.fromEntries(Object.entries(normalized.snapshot.sources).map(([key,value])=>[key,value===null?null:{length:value.length,parts:Math.ceil(value.length/width)}]));
 return {...normalized,manifest:{version:1,counts,bytes,pages,digest,sources},sourceHash:await hash(canonicalJSON(normalized.snapshot))};
}
