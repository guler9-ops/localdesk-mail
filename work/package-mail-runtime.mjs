import {readFile,writeFile,mkdir,rm,chmod} from 'node:fs/promises';
import {resolve,dirname} from 'node:path';
import {fileURLToPath} from 'node:url';
import {createHash} from 'node:crypto';
import {spawnSync} from 'node:child_process';
import vm from 'node:vm';
// Parse/link the browser graph without evaluating its automatic frontend entry.
if(typeof vm.SourceTextModule!=='function'){
 const result=spawnSync(process.execPath,['--experimental-vm-modules',fileURLToPath(import.meta.url),...process.argv.slice(2)],{stdio:'inherit'});if(result.error)throw result.error;process.exit(result.status??1);
}
const destination=resolve(process.argv[2]||'work/launcher-build/Outlook Lokal/Outlook Lokal.app/Contents/Resources/MailStorageRuntime'),source=resolve(process.argv[3]||'work');
const modules=JSON.parse(await readFile(new URL('./MODULES.json',import.meta.url),'utf8'));
const frontend=new Set(['BrowserMailStorageConnection.mjs','MailStorageBrowserBootstrap.mjs','MailStorageFrontEntry.mjs','MailStorageNativeHost.mjs','MailStoragePagePrelude.mjs','NativeBuildTransitionStartup.mjs','NativeBuildTransitionTransport.mjs']);
const valid=name=>typeof name==='string'&&(frontend.has(name)||/^mail-(?:idb-repository|normal-async-drafts)\/[A-Za-z0-9]+\.mjs$/.test(name));
if(!Array.isArray(modules)||modules.length<37||modules.length>128||new Set(modules).size!==modules.length||!modules.every(valid)||![...frontend].every(n=>modules.includes(n)))throw Error('Invalid reviewed runtime inventory');
let previous;try{previous=JSON.parse(await readFile(resolve(destination,'manifest.json'),'utf8'))}catch(error){if(error.code!=='ENOENT')throw error}
if(previous){
 if(previous.version!==1||!Array.isArray(previous.files)||previous.files.some(item=>!valid(item.path)))throw Error('Invalid previous owned runtime manifest');
 for(const item of previous.files)if(!modules.includes(item.path))await rm(resolve(destination,item.path),{force:true});
}
const files=[],graph=new Map(),context=vm.createContext({});
for(const name of modules){
 const bytes=await readFile(resolve(source,name)),target=resolve(destination,name);await mkdir(dirname(target),{recursive:true});await writeFile(target,bytes);await chmod(target,0o600);files.push({path:name,sha256:createHash('sha256').update(bytes).digest('hex')});graph.set(target,new vm.SourceTextModule(bytes.toString('utf8'),{identifier:target,context}));
}
for(const module of graph.values())if(module.status==='unlinked')await module.link((specifier,owner)=>{
 if(!specifier.startsWith('./')&&!specifier.startsWith('../'))throw Error('Browser runtime has an external import');const target=resolve(dirname(owner.identifier),specifier);if(!graph.has(target))throw Error('Browser runtime dependency missing: '+target);return graph.get(target);
});
const front=await readFile(resolve(destination,'MailStorageFrontEntry.mjs'),'utf8');if(!front.includes("import('./MailStorageNativeHost.mjs')")||!graph.has(resolve(destination,'MailStorageNativeHost.mjs')))throw Error('Native frontend dependency missing');
files.sort((a,b)=>a.path<b.path?-1:a.path>b.path?1:0);
await writeFile(resolve(destination,'manifest.json'),JSON.stringify({version:1,automaticActivation:false,nativeRequired:true,frontendEntry:'MailStorageFrontEntry.mjs',files},null,2)+'\n');
await chmod(resolve(destination,'manifest.json'),0o600);
process.stdout.write(JSON.stringify({PASS:true,modules:files.length,graphLinked:true,entryEvaluated:false,automaticMigration:false})+'\n');
