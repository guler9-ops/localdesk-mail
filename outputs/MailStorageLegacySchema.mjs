const queues=new Map(),claims=new Map(),MAX=500_000,ROWS=50;
const states=new Set(['prepared','dispatching','accepted','rejected','unknown','cancelled','clarified']);
const terminal=new Set(['accepted','rejected','cancelled','clarified']);
const fail=(code='folder-journal',message='Der lokale Ordnerverlauf kann nicht sicher gespeichert werden. Es wurde keine neue Ordneränderung begonnen.')=>Object.assign(new Error(message),{code});
const digest=x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x);
const object=x=>x&&typeof x==='object'&&!Array.isArray(x);
const exact=(x,keys)=>object(x)&&Object.keys(x).every(key=>keys.includes(key));
const id=x=>typeof x==='string'&&/^[A-Za-z0-9_-]{1,255}$/.test(x);
const name=x=>typeof x==='string'&&[...x].length>=1&&[...x].length<=45&&!/[\p{Cc}\p{Cs}/\\]/u.test(x)&&x.toUpperCase()!=='INBOX';
const stamp=x=>Number.isSafeInteger(x)&&x>=0;
function validate(row){
 if(!exact(row,['id','revision','owner','source','resource','resourceVersion','operation','name','previousName','mailboxId','mailboxRole','mailboxState','state','createdAt','dispatchedAt','completedAt','resultId','detail'])||!digest(row.id)||!digest(row.revision)||!digest(row.owner)||!digest(row.resource)||!stamp(row.resourceVersion)||!exact(row.source,['accountId','accountSource','revision','identity','email'])||typeof row.source.accountId!=='string'||row.source.accountId.length>100||!digest(row.source.identity)||typeof row.source.email!=='string'||row.source.email.length>254||!/^\S+@\S+$/.test(row.source.email)||typeof row.source.accountSource!=='string'||!/^[a-f0-9]{32}$/.test(row.source.accountSource)||typeof row.source.revision!=='string'||row.source.revision.length>128||!row.source.revision||!['create','rename','delete'].includes(row.operation)||!name(row.name)||typeof row.previousName!=='string'||row.previousName.length>1000||!(row.mailboxId===null||id(row.mailboxId))||!(row.mailboxRole===null||typeof row.mailboxRole==='string'&&/^[a-z][a-z0-9-]{0,40}$/.test(row.mailboxRole))||typeof row.mailboxState!=='string'||!/^[\x21-\x7e]{1,256}$/.test(row.mailboxState)||!states.has(row.state)||!stamp(row.createdAt)||row.dispatchedAt!==undefined&&!stamp(row.dispatchedAt)||row.completedAt!==undefined&&!stamp(row.completedAt)||row.resultId!==undefined&&!id(row.resultId)||row.detail!==undefined&&!['state-mismatch','denied','not-empty','has-children','provider-rejected','response-unconfirmed','cancelled','manually-clarified'].includes(row.detail))throw fail();return row;
}
function decode(raw){let data;try{data=JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(raw))}catch{throw fail()}if(!exact(data,['version','resources','rows'])||data.version!==1||!object(data.resources)||Object.keys(data.resources).length>ROWS||Object.entries(data.resources).some(([key,value])=>!digest(key)||!stamp(value))||!Array.isArray(data.rows)||data.rows.length>ROWS)throw fail();data.rows.forEach(validate);if(new Set(data.rows.map(x=>x.id)).size!==data.rows.length||data.rows.some(row=>!Object.hasOwn(data.resources,row.resource)||row.resourceVersion>data.resources[row.resource]))throw fail();return data}

export function validateLegacyImage(value){const raw=Buffer.from(JSON.stringify(value));if(raw.length>MAX)throw fail();return decode(raw)}
export const validateLegacyRow=validate;
