import {createRequire} from 'node:module';
const require=createRequire(import.meta.url);
export function sealNativeSigningLaneFDs(){
 if(process.platform!=='darwin'||process.version!=='v22.23.5'||!['arm64','x64'].includes(process.arch))throw Error('Private signing runtime unavailable');
 const arch=process.arch==='x64'?'x86_64':'arm64',native=require('./private-native/'+arch+'/private-signing-lanes.node');
 const before=native.flags(),after=native.seal();
 if(Object.keys(after).join('|')!=='niaInput|niaOutput|storageInput|storageOutput|signingInput|signingOutput'||Object.values(after).some(v=>!(v&1)))throw Error('Private six-lane seal failed');
 return Object.freeze({before:Object.freeze(before),after:Object.freeze(after)});
}
