import {isAbsolute,dirname,join,normalize} from 'node:path';import {createHash} from 'node:crypto';
const invalid=()=>Object.assign(Error('Die tatsächlich konfigurierte lokale Speicherung muss geprüft werden.'),{code:'migration-configuration'});
const valid=value=>typeof value==='string'&&value.length>0&&value.length<=4096&&!/[\0\r\n]/.test(value)&&isAbsolute(value);
// Proposal only: lexical normalization is explicitly NOT vnode/host admission.
export function configuredSources({submissionPath,folderOverride,transferOverride,injectedFolder=false,injectedTransfer=false}={}){
 if(!valid(submissionPath))throw invalid();for(const value of [folderOverride,transferOverride])if(value!==undefined&&value!==''&&!valid(value))throw invalid();
 const folders=folderOverride||join(dirname(submissionPath),'folder-intents-v1.json'),transfers=transferOverride||join(dirname(submissionPath),'transfer-intents-v1.json');
 const sources=[{role:'folders',configuredPath:folders,path:normalize(folders)},{role:'transfers',configuredPath:transfers,path:normalize(transfers)}];if(sources[0].path===sources[1].path)throw invalid();
 const sameParent=dirname(sources[0].path)===dirname(sources[1].path),injected=injectedFolder||injectedTransfer;
 return Object.freeze({version:1,submissionPath,sources:sources.map(Object.freeze),layout:sameParent?'same-parent':'separate-parents',injected,proposalDigest:createHash('sha256').update(JSON.stringify(sources)).digest('hex'),canActivate:false,reason:injected?'injected-adapters-require-private-pair':sameParent?'native-host-and-first-profile-proof-required':'multi-directory-coordinator-required'});
}
export function startupDisposition({phase='none',contradictoryFlags=false,nativeAuthority=false}={}){
 if(!['none','planned','frozen','staged','active','unknown'].includes(phase))throw invalid();
 if(phase==='none'&&!contradictoryFlags)return {mode:'legacy',folderTransferWrites:true,requiresRecovery:false};
 // This proposal module cannot mint real native authority from its inputs.
 return {mode:'blocked',folderTransferWrites:false,requiresRecovery:phase!=='active'||contradictoryFlags,nativeAdmissionRequested:nativeAuthority===true};
}
