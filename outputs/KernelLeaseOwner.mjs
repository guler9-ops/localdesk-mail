import {createRequire} from 'node:module';
import {open,lstat,mkdir} from 'node:fs/promises';
import {constants} from 'node:fs';
import {createHash} from 'node:crypto';
import {AsyncLocalStorage} from 'node:async_hooks';
import {fileURLToPath} from 'node:url';
import {resolve} from 'node:path';
const require=createRequire(import.meta.url),scope=new AsyncLocalStorage();
const pins=Object.freeze({arm64:'983eaa59decbdcc5adc99f7839c3b8ef0e492f4b2039d8f9a5d237e37f55adcd',x64:'ba719bf90d7696080d04b64503108c987898c13c4051599ef4f6b93ff18531ad'});
const fail=()=>Error('Die native Kernelzulassung für diesen Verlauf ist nicht verfügbar. Es wird keine alte Zulassung übernommen.');
let loading;
async function load(){
 if(!pins[process.arch]||process.platform!=='darwin'||Number(process.versions.napi)<8)throw fail();
 const path=fileURLToPath(new URL('./Outlook-KernelLease-'+(process.arch==='x64'?'x86_64':process.arch)+'.node',import.meta.url));
 const file=await open(path,constants.O_RDONLY|constants.O_NOFOLLOW);
 try{const before=await file.stat({bigint:true});if(!before.isFile()||before.nlink!==1n||(before.mode&0o022n)!==0n||before.size>1000000n)throw fail();const bytes=await file.readFile();if(createHash('sha256').update(bytes).digest('hex')!==pins[process.arch])throw fail();const check=async()=>{const after=await file.stat({bigint:true}),named=await lstat(path,{bigint:true});if(['dev','ino','mode','size','mtimeNs','ctimeNs'].some(key=>before[key]!==after[key]||before[key]!==named[key]))throw fail()};await check();const native=require(path);await check();if(['acquire','claim','assertCurrent','releaseClaim','retire','release'].some(key=>typeof native[key]!=='function'))throw fail();return native}finally{await file.close()}
}
export async function createKernelLeaseOwner(directory){
 if(typeof directory!=='string'||!directory.startsWith('/')||Buffer.from(directory).toString('utf8')!==directory||directory.includes('\0'))throw fail();
 directory=resolve(directory);
 await mkdir(directory,{recursive:true,mode:0o700});const native=await(loading??=load()),lease=native.acquire(directory),active=new Set(),controller=new AbortController();let retired=false,released=false;
 const inherited=()=>{const value=scope.getStore();return value?.owner===owner?value:null};
 const owner=Object.freeze({
  get signal(){return controller.signal},get retired(){return retired},
  assertCurrent(){const value=inherited();if(!value||released)throw fail();return native.assertCurrent(lease,value.claim)},
  async run(callback){
   if(typeof callback!=='function')throw fail();const prior=inherited();if(prior){native.assertCurrent(lease,prior.claim);return callback()}
   if(retired||released)throw fail();const claim=native.claim(lease);let finished;const done=new Promise(resolve=>finished=resolve);active.add(done);
   try{return await scope.run({owner,claim},callback)}finally{native.releaseClaim(lease,claim);active.delete(done);finished()}
  },
  retire(){if(retired)return;retired=true;native.retire(lease);controller.abort()},
  async drain(){if(!retired)throw fail();if(inherited())throw Error('Die Besitzfreigabe muss außerhalb eines laufenden Journalauftrags erfolgen.');while(active.size)await Promise.allSettled([...active]);if(!released){native.release(lease);released=true}},
  wrapService(service){return Object.freeze(Object.fromEntries(Object.entries(service).map(([name,method])=>[name,(...args)=>owner.run(()=>{if(['read','prepare','confirm','recover','prepareContinuation','confirmContinuation','prepareCleanup','confirmCleanup'].includes(name))args[2]=args[2]?AbortSignal.any([args[2],controller.signal]):controller.signal;return method(...args)})])))},
 });return owner;
}
