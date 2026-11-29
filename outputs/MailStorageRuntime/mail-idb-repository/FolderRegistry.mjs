export const builtinFolders=Object.freeze(['Posteingang','Entwürfe','Postausgang','Zurückgestellt','Gesendete Elemente','Gelöschte Elemente','Archiv','Junk-E-Mail']);
const fail=message=>Object.assign(new Error(message),{code:'validation'});
const clone=value=>JSON.parse(JSON.stringify(value));
const canonical=value=>value.normalize('NFKC').toLocaleLowerCase('de-DE');
export function validateRegistry(input){
 const allowed=['version','customFolders','parents','favorites','defaultFolder','lockedFolders','protectedRefs'];
 if(!input||Array.isArray(input)||Object.keys(input).some(k=>!allowed.includes(k))||input.version!==1)throw fail('Invalid folder registry');
 const result=clone(input),{customFolders,parents,favorites,defaultFolder,lockedFolders,protectedRefs}=result;
 if(!Array.isArray(customFolders)||customFolders.length>500||customFolders.some(name=>typeof name!=='string'||!name.trim()||name!==name.trim()||name.length>45||/[\x00-\x1f\x7f]/.test(name)||['__proto__','prototype','constructor'].includes(name)))throw fail('Invalid custom folders');
 const names=[...builtinFolders,...customFolders];if(new Set(names.map(canonical)).size!==names.length)throw fail('Folder names must be unique');
 if(!parents||Array.isArray(parents)||typeof parents!=='object'||Object.entries(parents).some(([child,parent])=>!customFolders.includes(child)||!names.includes(parent)||child===parent))throw fail('Invalid folder hierarchy');
 for(const name of customFolders){let at=name;const seen=new Set();while(Object.hasOwn(parents,at)){if(seen.has(at))throw fail('Folder hierarchy contains a cycle');seen.add(at);at=parents[at];}}
 if(!Array.isArray(favorites)||new Set(favorites).size!==favorites.length||favorites.some(name=>!names.includes(name))||!names.includes(defaultFolder))throw fail('Invalid folder favorites/default');
 if(!Array.isArray(lockedFolders)||new Set(lockedFolders).size!==lockedFolders.length||lockedFolders.some(name=>!names.includes(name)))throw fail('Invalid provider folder exclusions');
 if(!Array.isArray(protectedRefs)||protectedRefs.length>2000||protectedRefs.some(ref=>!ref||Object.keys(ref).some(k=>!['folder','reason'].includes(k))||!names.includes(ref.folder)||typeof ref.reason!=='string'||!ref.reason||ref.reason.length>200))throw fail('Invalid folder dependencies');
 if(new TextEncoder().encode(JSON.stringify(result)).length>256000)throw fail('Folder registry exceeds limit');return result;
}
export function assertMailFolders(value,config){
 const names=[...builtinFolders,...config.customFolders];
 if(!names.includes(value.folder)||value.deletedFrom!=null&&value.deletedFrom!==''&&!names.includes(value.deletedFrom))throw Object.assign(new Error('Message references an unavailable folder'),{code:'conflict'});
}
export function changeRegistry(config,command){
 const next=clone(config),{action,name,replacement,parent}=command||{};
 const mutable=()=>{if(!config.customFolders.includes(name)||config.lockedFolders.includes(name)||config.protectedRefs.some(ref=>ref.folder===name))throw Object.assign(new Error('Folder is built-in, provider-linked or has separately managed dependencies'),{code:'unsupported'});};
 if(action==='create'){
  next.customFolders.push(name);if(parent)next.parents[name]=parent;
 }else if(action==='rename'){
  mutable();next.customFolders=next.customFolders.map(item=>item===name?replacement:item);
  next.parents=Object.fromEntries(Object.entries(next.parents).map(([child,value])=>[child===name?replacement:child,value===name?replacement:value]));next.favorites=next.favorites.map(item=>item===name?replacement:item);if(next.defaultFolder===name)next.defaultFolder=replacement;
 }else if(action==='delete'){
  mutable();next.customFolders=next.customFolders.filter(item=>item!==name);const previousParent=next.parents[name];next.parents=Object.fromEntries(Object.entries(next.parents).flatMap(([child,value])=>child===name?[]:value!==name?[[child,value]]:previousParent?[[child,previousParent]]:[]));next.favorites=next.favorites.filter(item=>item!==name);if(next.defaultFolder===name)next.defaultFolder='Posteingang';
 }else if(action==='favorite'){
  if(typeof command.enabled!=='boolean')throw fail('Invalid favorite operation');next.favorites=next.favorites.filter(item=>item!==name);if(command.enabled)next.favorites.push(name);
 }else if(action==='reparent'){
  mutable();delete next.parents[name];if(parent)next.parents[name]=parent;
 }else throw fail('Unknown registry operation');
 return validateRegistry(next);
}
