import {fstatSync} from 'node:fs';
import {Socket} from 'node:net';
import {openMailApiOwnerJournal} from './MailApiOwnerJournal.mjs';
import {createNativeMailApiOwner} from './NativeMailApiOwner.mjs';
import {serveNativeMailApiControl} from './NativeMailApiControl.mjs';
let armed,ordinary,arming=false;
const fail=()=>Error('Die private App-Auftragsverbindung muss vor dem Serverstart vorbereitet werden.');
// Only the existing admitted early entry calls this with Root's actual compiled
// FD sealer and fixed config. No HTTP route, environment flag or page callback.
export async function prepareNativeMailApiBootstrap({directory,origin,buildId}){
 if(armed||ordinary||arming)throw fail();arming=true;
 const {sealNativeMailApiOwnerFDs}=await import('./NativeMailApiOwnerFDs.mjs');
 sealNativeMailApiOwnerFDs();const a=fstatSync(13,{bigint:true}),b=fstatSync(14,{bigint:true});if(!a.isFIFO()||!b.isFIFO()||a.dev===b.dev&&a.ino===b.ino)throw fail();
 let channel,revoked=false;
 const journal=await openMailApiOwnerJournal({directory}),owner=await createNativeMailApiOwner({journal,expectedOrigin:origin,expectedBuildId:buildId,onRevoked:()=>{revoked=true;channel?.close()}});
 if(revoked)throw fail();
 const input=new Socket({fd:13,readable:true,writable:false,allowHalfOpen:true}),output=new Socket({fd:14,readable:false,writable:true,allowHalfOpen:true});
 channel=serveNativeMailApiControl({input,output,control:owner.control});
 if(revoked||channel.closed){channel.close();throw fail();}
 const retire=()=>{revoked=true;channel.close();return owner.control.retire()},drain=async()=>{await owner.control.drain();await journal.drain()};
 const ended=()=>{retire().catch(()=>{})};process.stdin.once('end',ended);process.stdin.once('close',ended);if(process.stdin.readableEnded||process.stdin.destroyed)ended();
 if(revoked||channel.closed)throw fail();
 armed={directory,origin,owner,retire,drain,assertOpen:()=>{if(revoked||channel.closed)throw fail()}};return Object.freeze({retire,drain,finished:channel.finished});
}
export async function nativeMailApiOwnerFor({directory,origin}){
 if(arming&&!armed)throw fail();
 if(armed){if(armed.directory!==directory||armed.origin!==origin)throw fail();armed.assertOpen();return armed.owner.api}
 if(!ordinary)ordinary=openMailApiOwnerJournal({directory}).then(async journal=>({journal,owner:await createNativeMailApiOwner({journal})}));
 return (await ordinary).owner.api;
}
export function retireNativeMailApi(){return armed?.retire()}
export async function drainNativeMailApi(){if(armed)await armed.drain();else if(ordinary){const {journal}=await ordinary;await journal.drain()}}
