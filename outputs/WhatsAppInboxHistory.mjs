// Pagination positions bind one already selected source and one retained journal revision.
// They carry no provider permission and never create a reply context.
export const whatsappHistoryLimits=Object.freeze({pageRows:100,journalRows:10000,journalBytes:16*1024*1024,archiveBytes:17*1024*1024});
const fail=(status,message)=>{throw Object.assign(Error(message),{status})};
const sourceKey=source=>JSON.stringify([source.waba,source.phone,source.epoch]);
const validRevision=value=>typeof value==='string'&&/^[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}$/.test(value);
const order=(a,b)=>b.message.timestamp-a.message.timestamp||a.id.localeCompare(b.id);
const cursor=(source,revision,offset)=>Buffer.from(JSON.stringify({version:1,source:sourceKey(source),revision,offset})).toString('base64url');
function readCursor(value,source,revision,total){
 if(value==null)return 0;
 if(typeof value!=='string'||value.length>1024||!/^[A-Za-z0-9_-]+$/.test(value))fail(400,'Der Seitenzeiger ist ungültig. Laden Sie den WhatsApp-Eingang neu.');
 let decoded;try{const bytes=Buffer.from(value,'base64url');if(bytes.toString('base64url')!==value)throw Error();decoded=JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(bytes))}catch{fail(400,'Der Seitenzeiger ist ungültig. Laden Sie den WhatsApp-Eingang neu.')}
 if(!decoded||Object.keys(decoded).sort().join(',')!=='offset,revision,source,version'||decoded.version!==1||!Number.isSafeInteger(decoded.offset)||decoded.offset<0||decoded.offset>total)fail(400,'Die angeforderte WhatsApp-Seite ist ungültig.');
 if(decoded.revision!==revision||decoded.source!==sourceKey(source))fail(409,'Der gespeicherte Eingang wurde geändert. Laden Sie die erste Seite neu.');
 return decoded.offset;
}
function snapshot(rows){
 if(!Array.isArray(rows)||rows.length>whatsappHistoryLimits.journalRows||!validRevision(rows.revision))fail(409,'Laden Sie den WhatsApp-Eingang mit dem aktuellen lokalen Speicher neu.');
 return rows.slice().sort(order);
}
export function whatsappHistoryPage(rows,source,{cursor:after=null,limit=whatsappHistoryLimits.pageRows}={}){
 if(!Number.isSafeInteger(limit)||limit<1||limit>whatsappHistoryLimits.pageRows)fail(400,'Wählen Sie eine Seitengröße von 1 bis 100 Nachrichten.');
 const ordered=snapshot(rows),offset=readCursor(after,source,rows.revision,ordered.length),selected=ordered.slice(offset,offset+limit),end=offset+selected.length;
 return {rows:selected,page:{revision:rows.revision,offset,limit,total:ordered.length,nextCursor:end<ordered.length?cursor(source,rows.revision,end):null},usage:rows.usage?structuredClone(rows.usage):null};
}
export function whatsappHistoryArchive(rows,source,{revision,acknowledgeExport,now=Date.now()}={}){
 if(acknowledgeExport!==true)fail(400,'Bestätigen Sie den ausdrücklichen Export der gespeicherten WhatsApp-Originaldaten.');
 const ordered=snapshot(rows);if(revision!==rows.revision)fail(409,'Der gespeicherte Eingang wurde geändert. Laden Sie ihn vor dem Export neu.');
 const archive={format:'outlook-whatsapp-inbox-archive',version:1,source:structuredClone(source),journalRevision:rows.revision,exportedAt:new Date(now).toISOString(),order:'timestamp-desc-id-asc',records:structuredClone(ordered)};
 const bytes=Buffer.byteLength(JSON.stringify(archive));if(bytes>whatsappHistoryLimits.archiveBytes)fail(413,'Der WhatsApp-Archivexport überschreitet die lokale Exportgrenze von 17 MiB.');
 return {source:structuredClone(source),revision:rows.revision,contentType:'application/json',filename:'WhatsApp-Eingang-'+new Date(now).toISOString().slice(0,10)+'.json',bytes,total:ordered.length,archive,usage:rows.usage?structuredClone(rows.usage):null};
}
