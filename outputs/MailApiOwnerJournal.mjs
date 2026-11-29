import {mkdir,lstat,open,rename,unlink} from 'node:fs/promises';
import {constants} from 'node:fs';
import {isAbsolute,join} from 'node:path';
import {randomUUID} from 'node:crypto';
import {createKernelLeaseOwner} from './KernelLeaseOwner.mjs';
import {validateMailApiOwnerState} from './NativeMailApiOwner.mjs';
const fail=()=>Object.assign(Error('Der private E-Mail-Auftragsverlauf ist nicht verfügbar.'),{code:'mail-api-owner-journal'});
export async function openMailApiOwnerJournal({directory,createOwner=createKernelLeaseOwner}){
 if(typeof directory!=='string'||!isAbsolute(directory)||directory.includes('\0'))throw fail();
 const file=join(directory,'owner-v1.json');let owner,tail=Promise.resolve(),fault=false;
 const initial=()=>({version:1,revision:'initial',nativeRequired:false,epoch:0,claims:[]});
 const owned=s=>(typeof process.getuid!=='function'||s.uid===process.getuid())&&!(s.mode&0o077);
 async function raw(){
  if(fault)throw fail();let stat;try{stat=await lstat(file)}catch(e){if(e.code==='ENOENT')return initial();throw fail()}
  const parent=await lstat(directory);if(!parent.isDirectory()||parent.isSymbolicLink()||!owned(parent)||!stat.isFile()||stat.isSymbolicLink()||!owned(stat)||stat.nlink!==1||stat.size>1_000_000)throw fail();
  const fd=await open(file,constants.O_RDONLY|constants.O_NOFOLLOW);try{const before=await fd.stat({bigint:true}),bytes=await fd.readFile(),after=await fd.stat({bigint:true}),named=await lstat(file,{bigint:true});if(bytes.length>1_000_000||['dev','ino','mode','size','mtimeNs','ctimeNs'].some(k=>before[k]!==after[k]||before[k]!==named[k]))throw fail();return validateMailApiOwnerState(JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(bytes)))}finally{await fd.close()}
 }
 async function acquire(){if(!owner){await mkdir(directory,{recursive:true,mode:0o700});const d=await lstat(directory);if(!d.isDirectory()||d.isSymbolicLink()||!owned(d))throw fail();owner=await createOwner(directory)}return owner}
 const serial=fn=>{const p=tail.then(fn);tail=p.catch(()=>{});return p};
 return Object.freeze({
  read:()=>serial(async()=>{const s=await raw();return owner?owner.run(()=>raw()):s}),
  compareWrite:(revision,next)=>serial(async()=>{validateMailApiOwnerState(next);const serialized=JSON.stringify(next);if(Buffer.byteLength(serialized)>1_000_000)throw fail();const o=await acquire();return o.run(async()=>{if((await raw()).revision!==revision)throw fail();const temp=file+'.'+randomUUID()+'.tmp';let fd,renamed=false;try{fd=await open(temp,constants.O_WRONLY|constants.O_CREAT|constants.O_EXCL|constants.O_NOFOLLOW,0o600);await fd.writeFile(serialized);await fd.sync();await fd.close();fd=null;o.assertCurrent();if((await raw()).revision!==revision)throw fail();await rename(temp,file);renamed=true;const d=await open(directory,constants.O_RDONLY);try{await d.sync()}finally{await d.close()}}catch(e){if(renamed)fault=true;throw e}finally{await fd?.close().catch(()=>{});await unlink(temp).catch(()=>{})}})}),
  retire(){owner?.retire()},async drain(){await tail;if(owner){owner.retire();await owner.drain()}}
 });
}
