// Pure DTO planning only. The caller must have obtained a COMPLETE bounded listing
// and enforce its existing account/source/request lifecycle before and after IO.
// A digest/cursor is consistency metadata, never a capability or authorization.
import {createHash} from 'node:crypto';
const fail=(code,message)=>Object.assign(new Error(message),{code});
const object=v=>v&&typeof v==='object'&&!Array.isArray(v)&&Object.getPrototypeOf(v)===Object.prototype;
const keys=(v,names)=>object(v)&&Object.keys(v).length===names.length&&names.every(k=>Object.hasOwn(v,k));
const hash=v=>createHash('sha256').update(JSON.stringify(v)).digest('hex');
const hex=v=>typeof v==='string'&&/^[a-f0-9]{32}$/.test(v);
const text=v=>typeof v==='string'&&v.length>0&&v.length<=128;
const bools=['inbox','trash','archive','sent','pathTruncated','parentHidden','mayRename','mayDelete','mayCreateChild','hierarchyAvailable'];
const fields=['key','name','source','displayName','parentKey',...bools];
function checkedBinding(binding){
 if(!keys(binding,['accountId','accountSource','connectionRevision'])||!text(binding.accountId)||!hex(binding.accountSource)||!text(binding.connectionRevision))throw fail('folder-binding','Invalid folder-list account binding');
 return [binding.accountId,binding.accountSource,binding.connectionRevision];
}
function checkedRows(rows){
 if(!Array.isArray(rows)||rows.length>10000)throw fail('folder-total-limit','The complete listing exceeds the 10000-folder model limit');
 const seen=new Set();let bytes=2;
 return rows.map(row=>{
  if(!object(row)||Object.keys(row).some(k=>!fields.includes(k))||typeof row.key!=='string'||!row.key||row.key.length>340||typeof row.name!=='string'||!row.name||row.name.length>1000||!hex(row.source)||('displayName'in row&&(typeof row.displayName!=='string'||row.displayName.length>6000))||('parentKey'in row&&row.parentKey!==null&&(typeof row.parentKey!=='string'||row.parentKey.length>340))||bools.some(k=>k in row&&typeof row[k]!=='boolean')||seen.has(row.key))throw fail('folder-response','Invalid or duplicate complete-list folder DTO');
  seen.add(row.key);
  const result=Object.fromEntries(fields.filter(k=>Object.hasOwn(row,k)).map(k=>[k,row[k]]));
  bytes+=Buffer.byteLength(JSON.stringify(result))+(seen.size>1?1:0);
  if(bytes>4*1024*1024)throw fail('folder-total-limit','The complete listing exceeds the 4MiB model limit');
  return result;
 });
}
const encode=v=>Buffer.from(JSON.stringify(v)).toString('base64url');
function decode(value){
 if(typeof value!=='string'||value.length>1024||!/^[A-Za-z0-9_-]+$/.test(value))throw fail('folder-cursor','Invalid folder-list continuation');
 try{const row=JSON.parse(Buffer.from(value,'base64url').toString('utf8'));if(encode(row)!==value||!keys(row,['version','bindingDigest','listingDigest','offset'])||row.version!==1||!/^[a-f0-9]{64}$/.test(row.bindingDigest)||!/^[a-f0-9]{64}$/.test(row.listingDigest)||!Number.isSafeInteger(row.offset)||row.offset<=0)throw Error();return row;}catch{throw fail('folder-cursor','Invalid folder-list continuation');}
}
export function planFolderListPage(completeRows,binding,{cursor=null,pageSize=200,maximumBytes=65536}={}){
 if(!Number.isSafeInteger(pageSize)||pageSize<1||pageSize>200||!Number.isSafeInteger(maximumBytes)||maximumBytes<1024||maximumBytes>65536)throw fail('folder-page-limit','Invalid folder-list page bounds');
 const bindingDigest=hash(checkedBinding(binding)),rows=checkedRows(completeRows),listingDigest=hash(rows),total=rows.length;
 let offset=0;
 if(cursor!==null){const old=decode(cursor);if(old.bindingDigest!==bindingDigest)throw fail('folder-account-changed','The folder-list account binding changed');if(old.listingDigest!==listingDigest)throw fail('folder-list-changed','The complete folder listing changed; restart explicitly');if(old.offset>=total)throw fail('folder-cursor','Continuation is past the complete list');offset=old.offset;}
 const envelope=folders=>{const end=offset+folders.length;return {version:1,bindingDigest,listingDigest,offset,total,folders,complete:end===total,next:end<total?encode({version:1,bindingDigest,listingDigest,offset:end}):null};};
 let result=envelope([]);
 for(let index=offset;index<total&&index<offset+pageSize;index++){
  const candidate=envelope([...result.folders,rows[index]]);
  if(Buffer.byteLength(JSON.stringify(candidate))>maximumBytes)break;
  result=candidate;
 }
 if(!result.folders.length&&total!==offset)throw fail('folder-page-budget','A folder DTO cannot fit in the bounded response');
 if(Buffer.byteLength(JSON.stringify(result))>maximumBytes)throw fail('folder-page-budget','The page envelope exceeds its bounded response');
 return result;
}

// Private manager-owned cache. No persistence, connection creation or authority.
export function storeFolderListSnapshot(cache,rows,binding,now,owner){
 if(!(cache instanceof Map)||!Number.isFinite(now)||!owner)throw fail('folder-snapshot','Invalid private listing cache');
 const first=planFolderListPage(rows,binding),key=first.bindingDigest;
 for(const [id,value] of cache)if(now<value.at||now-value.at>=60000)cache.delete(id);
 cache.delete(key);
 while(cache.size>=2)cache.delete(cache.keys().next().value);
 // Clone the complete validated rows, not the caller's mutable output.
 cache.set(key,{rows:checkedRows(rows),binding:{...binding},at:now,owner});
 return first;
}
export function readFolderListSnapshot(cache,binding,cursor,now,owner){
 const key=hash(checkedBinding(binding)),snapshot=cache.get(key);
 if(!snapshot||snapshot.owner!==owner||!Number.isFinite(now)||now<snapshot.at||now-snapshot.at>=60000){if(snapshot)cache.delete(key);throw fail('folder-snapshot-expired','Die Ordnerliste ist abgelaufen. Öffnen Sie die Serverordner erneut.');}
 return planFolderListPage(snapshot.rows,binding,{cursor});
}
