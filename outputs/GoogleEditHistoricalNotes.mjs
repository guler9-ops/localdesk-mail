import {createHash} from 'node:crypto';
// A historical note records an unresolved association, never a successful or
// absent provider write. Original event changes remain in `original` when known.
export const googleEditHistoricalKind='google-edit-historical-unknown-v1';
const digest=value=>typeof value==='string'&&/^[a-f0-9]{64}$/.test(value);
const exact=(value,keys)=>value&&typeof value==='object'&&!Array.isArray(value)&&Object.keys(value).sort().join(',')===[...keys].sort().join(',');
const fail=()=>Object.assign(Error('Die historische Google-Änderung kann nicht sicher zugeordnet werden. Der Beleg bleibt erhalten.'),{code:'google-edit-historical'});
const text=(value,max)=>typeof value==='string'&&value.length>0&&value.length<=max&&!/[\x00-\x1f\x7f]/.test(value);
export const canonicalGoogleEditChanges=value=>JSON.stringify(value&&typeof value==='object'?Array.isArray(value)?value.map(v=>JSON.parse(canonicalGoogleEditChanges(v))):Object.fromEntries(Object.keys(value).sort().map(k=>[k,JSON.parse(canonicalGoogleEditChanges(value[k]))])):value);
export const googleEditChangesDigest=value=>createHash('sha256').update(canonicalGoogleEditChanges(value)).digest('hex');
export function validateGoogleEditHistoricalAssociation(value,{stored=false}={}){
 const fields=['version','kind','scopeKey','originActivationId','changesDigest','formDigest',...(stored?['provenance']:[])];
 if(!exact(value,fields)||value.version!==1||value.kind!=='historical-edit-unknown'||!digest(value.scopeKey)||!text(value.originActivationId,200)||!digest(value.changesDigest)||!digest(value.formDigest)||stored&&!['existing','missing'].includes(value.provenance))throw fail();return value;
}
export function validateGoogleEditHistoricalRow(row,validateOriginal){
 if(!exact(row,['id','kind','owner','version','state','createdAt','expiresAt','source','changes','effects','association','original'])||row.kind!==googleEditHistoricalKind||!digest(row.id)||!digest(row.owner)||!Number.isSafeInteger(row.version)||row.version<1||row.state!=='reviewed'||!Number.isSafeInteger(row.createdAt)||row.createdAt<0||!Number.isSafeInteger(row.expiresAt)||row.expiresAt-row.createdAt!==300000||row.changes!==null)throw fail();
 const s=row.source;if(!exact(s,['accountId','identity','generation','calendarId','providerId','eventId','etag'])||!['accountId','identity','generation'].every(k=>digest(s[k]))||s.calendarId!=='primary'&&!digest(s.calendarId)||!text(s.providerId,1024)||!text(s.eventId,1024)||['.','..'].includes(s.eventId)||typeof s.etag!=='string'||!/^"[\x21\x23-\x7e]{1,254}"$/.test(s.etag))throw fail();
 validateGoogleEditHistoricalAssociation(row.association,{stored:true});
 if(!exact(row.effects,['attendeeCount','attendeesUnknown','series','private'])||!Number.isInteger(row.effects.attendeeCount)||row.effects.attendeeCount<0||row.effects.attendeeCount>10000||typeof row.effects.attendeesUnknown!=='boolean'||row.effects.series!==false||typeof row.effects.private!=='boolean')throw fail();
 if(row.association.provenance==='missing'){if(row.original!==null||row.version!==1||row.effects.private!==true||row.effects.attendeesUnknown!==true||row.effects.attendeeCount!==0)throw fail()}
 else{if(typeof validateOriginal!=='function'||!row.original||row.original.kind!==undefined)throw fail();validateOriginal(row.original);const o=row.original;if(o.id!==row.id||o.owner!==row.owner||o.version+1!==row.version||!['prepared','dispatching'].includes(o.state)||o.state==='prepared'&&o.expiresAt>row.createdAt||canonicalGoogleEditChanges(o.source)!==canonicalGoogleEditChanges(s)||googleEditChangesDigest(o.changes)!==row.association.changesDigest||canonicalGoogleEditChanges(o.effects)!==canonicalGoogleEditChanges(row.effects))throw fail()}
 if(Buffer.byteLength(JSON.stringify(row),'utf8')>96000)throw fail();return row;
}
export function googleEditHistoricalOutcome(row){
 if(row?.kind!==googleEditHistoricalKind||row.state!=='reviewed')throw fail();
 return {state:'reviewed',recoveryId:row.id,providerAccepted:false,currentStateObserved:false,manuallyReviewed:true,historicalAssociation:true,reviewedUnknown:true,payload:null,eventId:row.source.eventId,etag:row.source.etag,source:Object.fromEntries(['accountId','identity','generation','calendarId'].map(k=>[k,row.source[k]])),association:structuredClone(row.association)};
}
