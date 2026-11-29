import {createRequire} from 'node:module';
const require=createRequire(import.meta.url);
export function sealNativeProtectionLaneFDs(){
 if(process.platform!=='darwin'||process.version!=='v22.23.5'||!['arm64','x64'].includes(process.arch))throw Error('Private protection runtime unavailable');
 const arch=process.arch==='x64'?'x86_64':'arm64',native=require('./protection-native/'+arch+'/private-protection-lanes.node'),before=native.flags(),after=native.seal();
 if(Object.keys(after).join('|')!=='niaInput|niaOutput|storageInput|storageOutput|signingInput|signingOutput|protectionInput|protectionOutput'||Object.values(after).some(flag=>!(flag&1)))throw Error('Private eight-lane seal failed');
 return Object.freeze({before:Object.freeze(before),after:Object.freeze(after)});
}
