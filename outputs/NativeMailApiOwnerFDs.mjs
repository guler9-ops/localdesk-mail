import {createRequire} from 'node:module';
const require=createRequire(import.meta.url);
// Physical fixed-pipe CLOEXEC protection only; the real admitted parent and private
// early-entry wiring remain separate prerequisites. No ENV or HTTP can arm this.
export function sealNativeMailApiOwnerFDs(){
 if(process.platform!=='darwin'||!['arm64','x64'].includes(process.arch))throw Error('Private Mail API descriptors require the native Mac runtime');
 const addon=require('./native/'+(process.arch==='x64'?'x86_64':'arm64')+'/mail-api-owner-fd-seal.node');
 const before=addon.flags(),after=addon.seal();
 if((after.inputFlags&1)!==1||(after.outputFlags&1)!==1)throw Error('Private Mail API descriptor seal failed');
 return Object.freeze({before:Object.freeze(before),after:Object.freeze(after)});
}
