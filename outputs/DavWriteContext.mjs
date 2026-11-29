import {createHash} from 'node:crypto';
export const davReceiptDigest=value=>createHash('sha256').update(value).digest('hex');
const hex=value=>typeof value==='string'&&/^[a-f0-9]{64}$/.test(value);
const text=(value,max)=>typeof value==='string'&&[...value].length<=max&&!/[\p{Cc}\p{Cs}]/u.test(value);
const relative=value=>typeof value==='string'&&value.startsWith('/')&&!value.startsWith('//')&&value.length<=2048&&!/[^a-zA-Z0-9._~!$&'()*+,;=:@/%-]|%(?![\da-fA-F]{2})/.test(value);
const uid=value=>typeof value==='string'&&/^urn:uuid:[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/.test(value);
const exact=(value,keys)=>value&&typeof value==='object'&&!Array.isArray(value)&&Object.keys(value).sort().join()===keys.slice().sort().join();
export function davWriteTargetDigest(source,reference){
 return davReceiptDigest(JSON.stringify([source.accountId,source.sourceIdentityDigest,source.operation==='create'?'create':'resource',reference.value]));
}
export function davCreateIntentDigest(input,kind){
 if(kind==='caldav'&&input.classification==='PRIVATE'){const {classification,...ordinary}=input;return davReceiptDigest(JSON.stringify(['caldav-class-private-v1',davCreateIntentDigest(ordinary,kind)]))}
 if(kind==='caldav'&&input.dateRange!==undefined)return davReceiptDigest(JSON.stringify(['caldav-date-v1',String(input.name||'').trim(),input.dateRange?.start,input.dateRange?.endExclusive,input.location||'',String(input.notes||'').replace(/\r\n?/g,'\n')]));
 if(kind==='caldav'&&input.clientMeeting!==undefined)return davReceiptDigest(JSON.stringify(['caldav-client-managed-meeting-v1',String(input.name||'').trim(),input.start,input.end,input.clientMeeting]));
 if(kind==='caldav'&&(input.location||input.notes))return davReceiptDigest(JSON.stringify(['caldav-details-v1',String(input.name||'').trim(),input.start,input.end,input.location||'',String(input.notes||'').replace(/\r\n?/g,'\n')]));
 return davReceiptDigest(JSON.stringify(kind==='caldav'?['caldav',String(input.name||'').trim(),input.start,input.end]:['carddav',String(input.name||'').trim(),input.email||'',input.phone||'']));
}
const clean=(value,max)=>[...String(value||'').replace(/[\p{Cc}\p{Cs}]/gu,' ').replace(/\s+/g,' ').trim()].slice(0,max).join('');
function sourceLabel(data,kind){
 if(typeof data!=='string')return '';
 const unfolded=data.replace(/(?:\r\n|\r|\n)[ \t]/g,''),expression=kind==='caldav'?/^SUMMARY(?:;[^:\r\n]*)?:(.*)$/im:/^(?:[A-Z0-9-]+\.)?FN(?:;[^:\r\n]*)?:(.*)$/im;
 const match=expression.exec(unfolded);return match?clean(match[1].replace(/\\[nN]/g,' ').replace(/\\([\\,;])/g,'$1'),160):'';
}
export function createDavWriteContext(source,{input,config,account,data,association=false}){
 const reference={type:source.operation==='create'?'uid':'href',value:source.operation==='create'?input.uid:input.href};
 const details={accountName:clean(account?.name||new URL(config.url).hostname,300),server:new URL(config.url).host,reference,
  label:association?'Nachträglich zugeordneter Vorgang':source.operation==='create'?clean(input.name,160):sourceLabel(data,source.kind)||'Eintrag ohne gespeicherten Titel',
  scope:source.operation==='create'?'new':association?'unknown':source.kind==='carddav'?'contact':input.scope||'single',
  occurrence:!association&&input.scope==='instance'?String(input.recurrenceWall||input.recurrenceId||''):'',period:!association&&source.kind==='caldav'&&source.operation==='create'?{start:input.dateRange?input.dateRange.start:input.start,end:input.dateRange?input.dateRange.endExclusive:input.end}:{start:'',end:''},provenance:association?'association':'prepared'};
 if(!association&&source.operation==='create'&&source.kind==='caldav'&&input.classification==='PRIVATE')details.classification='PRIVATE';
 if(!validDavWriteContext(details,source))throw Error('Der Vorgang kann nicht eindeutig zugeordnet werden.');return details;
}
export function validDavWriteContext(details,source){
 const fields=['accountName','server','reference','label','scope','occurrence','period','provenance'];
 const privateCreate=exact(details,[...fields,'classification'])&&details.classification==='PRIVATE'&&source.kind==='caldav'&&source.operation==='create'&&details.provenance==='prepared';
 if(!(exact(details,fields)||privateCreate)||!text(details.accountName,300)||!details.accountName||!text(details.server,300)||!details.server||!text(details.label,160)||!details.label||!text(details.occurrence,40)||!['prepared','association'].includes(details.provenance)||!exact(details.reference,['type','value'])||!exact(details.period,['start','end'])||!text(details.period.start,30)||!text(details.period.end,30))return false;
 try{if(new URL('https://'+details.server).host!==details.server)return false}catch{return false}
 if(source.operation==='create'?(details.reference.type!=='uid'||!uid(details.reference.value)):(details.reference.type!=='href'||!relative(details.reference.value)))return false;
 if(source.operation==='create'&&details.scope!=='new'||source.kind==='carddav'&&source.operation!=='create'&&!['contact','unknown'].includes(details.scope)||source.kind==='caldav'&&source.operation!=='create'&&!['single','series','instance','unknown'].includes(details.scope)||details.scope==='unknown'&&details.provenance!=='association'||details.scope!=='instance'&&details.occurrence)return false;
 if(source.operation==='create'&&source.kind==='caldav'&&details.provenance==='prepared'){try{const dates=davCreateDateRange({start:details.period.start,endExclusive:details.period.end});if(!dates&&(!details.period.start||!details.period.end||new Date(details.period.start).toISOString()!==details.period.start||new Date(details.period.end).toISOString()!==details.period.end||details.period.end<=details.period.start))return false}catch{return false}}else if(details.period.start||details.period.end)return false;
 return davWriteTargetDigest(source,details.reference)===source.targetDigest;
}
export function davWriteContextDigest(row){
 const d=row.details;return davReceiptDigest(JSON.stringify([row.recoveryId,row.owner,row.accountId,row.sourceIdentityDigest,row.kind,row.operation,row.targetDigest,row.createdAt,row.state,row.providerAccepted,row.sourceChanged,d?[d.accountName,d.server,d.reference.type,d.reference.value,d.label,d.scope,d.occurrence,d.period.start,d.period.end,d.provenance]:null,row.intentDigest||null,...(d?.classification?['caldav-classification-v1',d.classification]:[])]));
}
export function validDavWriteAssociation(value,source){
 return exact(value,['type','value'])&&(source.operation==='create'?value.type==='uid'&&uid(value.value):value.type==='href'&&relative(value.value))&&davWriteTargetDigest(source,value)===source.targetDigest;
}
export {hex as validDavReceiptDigest};
export function davUnconfirmedCreates(rows,source){
 return rows.filter(row=>row.owner===source.owner&&row.sourceIdentityDigest===source.sourceIdentityDigest&&row.kind===source.kind&&row.operation==='create'&&row.providerAccepted===null&&['dispatching','reviewed'].includes(row.state));
}
export function davMatchingCreateIntents(rows,source,intentDigest){
 return rows.filter(row=>row.owner===source.owner&&row.sourceIdentityDigest===source.sourceIdentityDigest&&row.kind===source.kind&&row.operation==='create'&&((row.providerAccepted===null&&['dispatching','reviewed'].includes(row.state)&&(row.state==='dispatching'||!row.intentDigest||row.intentDigest===intentDigest))||(row.providerAccepted===true&&row.intentDigest&&row.intentDigest===intentDigest))).sort((a,b)=>a.recoveryId.localeCompare(b.recoveryId));
}
export function davNewCreateContext(source,uid,intentDigest,matching){
 return davReceiptDigest(JSON.stringify([source.accountId,source.sourceIdentityDigest,uid,intentDigest,matching.map(davWriteContextDigest)]));
}
export function validDavNewCreateAuthorization(source,uid,intentDigest,matching,input){
 return input?.acknowledgeNewIntent===true&&Array.isArray(input.previousRecoveries)&&JSON.stringify(input.previousRecoveries)===JSON.stringify(matching.map(row=>row.recoveryId))&&input.newIntentContext===davNewCreateContext(source,uid,intentDigest,matching);
}

export function createDavCreateDateTools(){
 const monthDays=(year,month)=>[31,year%4===0&&(year%100!==0||year%400===0)?29:28,31,30,31,30,31,31,30,31,30,31][month-1];
 function davCreateValidDate(value){if(typeof value!=='string'||!/^\d{4}-\d{2}-\d{2}$/.test(value))return false;const [year,month,day]=value.split('-').map(Number);return year>=1&&year<=9999&&month>=1&&month<=12&&day>=1&&day<=monthDays(year,month)}
 function davCreateDateShift(value,direction){
  if(!davCreateValidDate(value)||![-1,0,1].includes(direction))return null;let [year,month,day]=value.split('-').map(Number);day+=direction;
  if(day>monthDays(year,month)){day=1;if(++month>12){month=1;year++}}else if(day<1){if(--month<1){month=12;year--}day=monthDays(year,month)}
  const shifted=String(year).padStart(4,'0')+'-'+String(month).padStart(2,'0')+'-'+String(day).padStart(2,'0');return davCreateValidDate(shifted)?shifted:null;
 }
 function davCreateDateRange(value){return value&&typeof value==='object'&&!Array.isArray(value)&&Object.keys(value).sort().join() === 'endExclusive,start'&&davCreateValidDate(value.start)&&davCreateValidDate(value.endExclusive)&&value.endExclusive>value.start?{start:value.start,endExclusive:value.endExclusive}:null}
 function davCreateInclusiveRange(start,lastDay){if(lastDay==='')lastDay=start;if(!davCreateValidDate(start)||!davCreateValidDate(lastDay)||lastDay<start)return null;const endExclusive=davCreateDateShift(lastDay,1);return endExclusive?{start,endExclusive}:null}
 function davCreateDateLabel(value){return davCreateValidDate(value)?value.slice(8,10)+'.'+value.slice(5,7)+'.'+value.slice(0,4):''}
 return Object.freeze({davCreateValidDate,davCreateDateShift,davCreateDateRange,davCreateInclusiveRange,davCreateDateLabel});
}

export const {davCreateValidDate,davCreateDateShift,davCreateDateRange,davCreateInclusiveRange,davCreateDateLabel}=createDavCreateDateTools();
