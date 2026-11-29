const fail=message=>Object.assign(new Error(message),{code:'validation'});
const text=(v,max)=>typeof v==='string'&&!!v.trim()&&v.length<=max&&!/[\u0000-\u001f]/.test(v);
export function validateSenderSweepState(input){
 const value=JSON.parse(JSON.stringify(input));
 if(!value||value.version!==1||!Array.isArray(value.policies)||value.policies.length>50||Object.keys(value).some(k=>!['version','policies'].includes(k)))throw fail('Invalid sender cleanup state');
 const ids=new Set();for(const p of value.policies){
  if(!p||Object.keys(p).some(k=>!['id','name','sender','scope','sourceFolder','targetFolder','mode','enabled','lastRunAt','lastCount'].includes(k))||!text(p.id,128)||!/^[a-z0-9_-]+$/i.test(p.id)||ids.has(p.id)||!text(p.name,80)||!text(p.sender,254)||!p.sender.includes('@')||!text(p.sourceFolder,160)||!text(p.targetFolder,160)||p.sourceFolder===p.targetFolder||!['latest','older','all'].includes(p.mode)||typeof p.enabled!=='boolean'||typeof p.scope!=='string'||!(p.scope==='local'||/^connection:[a-z0-9_-]{1,128}$/i.test(p.scope))||Object.hasOwn(p,'lastRunAt')!==Object.hasOwn(p,'lastCount')||Object.hasOwn(p,'lastRunAt')&&(!Number.isSafeInteger(p.lastRunAt)||p.lastRunAt<0||!Number.isSafeInteger(p.lastCount)||p.lastCount<0))throw fail('Invalid sender cleanup policy');
  ids.add(p.id);
 }
 return value;
}
