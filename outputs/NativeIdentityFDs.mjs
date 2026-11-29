import {createRequire} from 'node:module';
const require=createRequire(import.meta.url);
export function sealNativeIdentityFDs(){
 if(process.platform!=='darwin'||!['arm64','x64'].includes(process.arch))throw Error('NIA native runtime unavailable');
 const native=require('./native/'+(process.arch==='x64'?'x86_64':'arm64')+'/nia-fd-seal.node');
 const before=native.flags(),after=native.seal();if((after.inputFlags&1)!==1||(after.outputFlags&1)!==1)throw Error('NIA descriptor seal failed');return {before,after};
}
