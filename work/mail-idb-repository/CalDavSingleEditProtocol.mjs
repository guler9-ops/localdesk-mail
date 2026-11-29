// Private protocol candidate only. No transport, storage, grant or consumer install.
export const EDIT_KIND='caldav-standard-single-edit-v1';
const enc=new TextEncoder();
const fail=()=>{throw new TypeError('Invalid CalDAV single edit protocol value');};
const hex=x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x);
const uuid=x=>typeof x==='string'&&/^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/.test(x);
function exact(x,keys){if(!x||Array.isArray(x)||![Object.prototype,null].includes(Object.getPrototypeOf(x)))fail();const own=Reflect.ownKeys(x);if(own.length!==keys.length||own.some(k=>typeof k!=='string'||!keys.includes(k)||!Object.hasOwn(Object.getOwnPropertyDescriptor(x,k),'value')))fail();}
function text(x,max){if(typeof x!=='string'||!x.length||x.length>max||/[\p{Cc}\p{Cs}]/u.test(x))fail();return x;}
function digest(x){if(!hex(x))fail();return x;}
function href(x){if(typeof x!=='string'||!/^\/(?!\/)[\x21-\x7e]{1,2047}$/.test(x))fail();return x;}
function etag(x){if(typeof x!=='string'||x.length>256||!/^"[!#-~\u0080-\u00ff]*"$/.test(x))fail();return x;}
function id(x){if(!uuid(x))fail();return x;}
function bytes(value){const out=enc.encode(JSON.stringify(value));if(out.byteLength>16384)fail();return out;}
export function proofValue(p){exact(p,['version','kind','href','uid','etag','beforeRawDigest','bodyDigest','formDigest','originActivationId','clientOperationId']);if(p.version!==1||p.kind!==EDIT_KIND)fail();return {version:1,kind:EDIT_KIND,href:href(p.href),uid:text(p.uid,1024),etag:etag(p.etag),beforeRawDigest:digest(p.beforeRawDigest),bodyDigest:digest(p.bodyDigest),formDigest:digest(p.formDigest),originActivationId:text(p.originActivationId,200),clientOperationId:id(p.clientOperationId)};}
export function bindingValue(b){exact(b,['kind','operation','recoveryId','accountId','sourceIdentityDigest','targetDigest']);if(b.kind!=='caldav'||b.operation!=='edit')fail();return {kind:'caldav',operation:'edit',recoveryId:digest(b.recoveryId),accountId:id(b.accountId),sourceIdentityDigest:digest(b.sourceIdentityDigest),targetDigest:digest(b.targetDigest)};}
export function immutableProofBytes(binding,proof){return bytes({domain:'outlook/caldav-single-edit/server-proof/v1',binding:bindingValue(binding),editProof:proofValue(proof)});}
// Input MUST be calculated afresh by the unchanged original davWriteContextDigest(row).
// It is a value binding, not evidence that the original owner/source checks ran.
export function observationBytes(value){exact(value,['legacyContextDigest','serverProofDigest']);return bytes({domain:'outlook/caldav-single-edit/observation/v1',legacyContextDigest:digest(value.legacyContextDigest),serverProofDigest:digest(value.serverProofDigest)});}
// A missing row is only an observation. It says nothing about whether PUT ran.
export function missingObservationBytes(value){exact(value,['binding','serverProofDigest','knownProviderAccepted']);if(typeof value.knownProviderAccepted!=='boolean')fail();return bytes({domain:'outlook/caldav-single-edit/missing-observation/v1',binding:bindingValue(value.binding),serverProofDigest:digest(value.serverProofDigest),knownProviderAccepted:value.knownProviderAccepted,observation:'missing',providerOutcome:'unknown'});}
const fields={title:['name'],location:['name'],notes:['name'],timing:['start','end'],zonedTiming:['zone','start','end'],dateTiming:['start','end']};
// Structural canonicalization only: original engine MUST validate original field,
// UTC/DATE/IANA semantics, limits, trim/removal and unchanged/blocked outcome.
export function proposalBytes(field,proposal){if(typeof field!=='string'||!Object.hasOwn(fields,field))fail();const keys=fields[field];exact(proposal,keys);const value={};for(const k of keys){if(typeof proposal[k]!=='string')fail();value[k]=proposal[k];}return bytes({domain:'outlook/caldav-single-edit/field-body/v1',field,proposal:value});}
export function recoveryRequest(value){exact(value,['binding','editProof','serverProofDigest']);return {binding:bindingValue(value.binding),editProof:proofValue(value.editProof),serverProofDigest:digest(value.serverProofDigest)};}
export function closeRequest(value){exact(value,['binding','editProof','serverProofDigest','observation','observationDigest','knownProviderAccepted','acknowledgeUnconfirmed','acknowledgeNoRetry']);if(!['present','missing'].includes(value.observation)||typeof value.knownProviderAccepted!=='boolean'||value.acknowledgeUnconfirmed!==true||value.acknowledgeNoRetry!==true)fail();return {...recoveryRequest({binding:value.binding,editProof:value.editProof,serverProofDigest:value.serverProofDigest}),observation:value.observation,observationDigest:digest(value.observationDigest),knownProviderAccepted:value.knownProviderAccepted,acknowledgeUnconfirmed:true,acknowledgeNoRetry:true};}
export function confirmRequest(value){exact(value,['confirmation','serverProofDigest']);if(typeof value.confirmation!=='string'||!uuid(value.confirmation))fail();return {confirmation:value.confirmation,serverProofDigest:digest(value.serverProofDigest)};}
export const protocolLimits=Object.freeze({canonicalBytes:16384,aggregateBytes:128000,aggregateEntries:16,serverRows:160,serverBytes:1000000});
export function fieldsRequest(value){exact(value,['accountId','sourceIdentityDigest','href','etag','uid']);return {accountId:id(value.accountId),sourceIdentityDigest:digest(value.sourceIdentityDigest),href:href(value.href),etag:etag(value.etag),uid:text(value.uid,1024)};}
export function prepareRequest(value){exact(value,['accountId','sourceIdentityDigest','href','etag','uid','field','proposal','schemaVersion','clientOperationId','originActivationId','formDigest']);if(value.schemaVersion!==1)fail();const f=fieldsRequest(Object.fromEntries(['accountId','sourceIdentityDigest','href','etag','uid'].map(k=>[k,value[k]])));const canonical=JSON.parse(new TextDecoder().decode(proposalBytes(value.field,value.proposal)));return {...f,field:canonical.field,proposal:canonical.proposal,schemaVersion:1,clientOperationId:id(value.clientOperationId),originActivationId:text(value.originActivationId,200),formDigest:digest(value.formDigest)};}
