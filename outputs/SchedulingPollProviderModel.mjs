import{createHash}from'node:crypto';
export const pollProviderHash=value=>createHash('sha256').update(value).digest('hex');
const uuid=v=>typeof v==='string'&&/^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/.test(v),hex=v=>typeof v==='string'&&/^[a-f0-9]{64}$/.test(v),plain=v=>!!v&&typeof v==='object'&&!Array.isArray(v),same=(a,b)=>JSON.stringify(a)===JSON.stringify(b);
export function validPollProviderFinal(f,p){
 if(!plain(f)||!['google','dav'].includes(f.kind)||!uuid(f.intent)||!p.options.some(o=>o.id===f.optionId)||!Number.isSafeInteger(f.createdAt)||!Number.isSafeInteger(f.expiresAt)||f.expiresAt<=f.createdAt||f.expiresAt-f.createdAt>(f.kind==='google'?300000:120000)||!['allocated','prepared','dispatching','settled'].includes(f.phase)||!plain(f.target)||f.target.kind!==f.kind||!plain(f.payload)||!hex(f.recoveryId)||pollProviderHash(f.confirmation)!==f.recoveryId||f.stageEpoch!==null&&!hex(f.stageEpoch)||f.preview!==null&&!plain(f.preview)||f.result!==null&&!plain(f.result)||JSON.stringify(f).length>100000)return false;
 if(f.kind==='google'){if(!hex(f.confirmation)||!hex(f.resourceId)||!plain(f.target.source)||!['accountId','identity','generation'].every(k=>hex(f.target.source[k]))||!(f.target.source.calendarId==='primary'||hex(f.target.source.calendarId)))return false}
 else if(!uuid(f.confirmation)||f.resourceId!=='urn:uuid:'+f.intent||typeof f.target.accountId!=='string'||!hex(f.target.sourceIdentityDigest)||f.payload.uid!==f.resourceId||f.payload.id!==f.target.accountId||f.payload.sourceIdentityDigest!==f.target.sourceIdentityDigest)return false;
 const option=p.options.find(o=>o.id===f.optionId);return f.kind==='google'?f.payload.start?.dateTime===option.start&&f.payload.end?.dateTime===option.end:f.payload.start===option.start&&f.payload.end===option.end;
}
export function publicPollProviderFinal(f){const{confirmation,...rest}=f;return structuredClone(rest)}
export function samePollProviderTarget(a,b){return same(a,b)}
