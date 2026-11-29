import {sealNativeIdentityFDs} from './NativeIdentityFDs.mjs';
import {createNativeIdentityAccountChannel} from './NativeIdentityAccountChannel.mjs';

// Process-local early-entry wiring only. Neither an HTTP field nor an ENV flag
// can arm it. The admitted native parent owns the actual private pipe ends;
// this module is not an independent host/package admission proof.
let armed=null;
export function prepareNativeIdentityBootstrap(){
 if(armed)throw Error('Native identity bootstrap already prepared');
 sealNativeIdentityFDs();
 let retired=false,channel=null,authority=null,resolve;
 const finished=new Promise(done=>resolve=done);
 function close(){
  if(retired)return;retired=true;
  channel?.close();authority?.close();
  if(!channel)resolve();
 }
 const sink=value=>{
  if(retired||authority)throw Error('Native identity bootstrap unavailable');
  authority=value;
  try{channel=createNativeIdentityAccountChannel({inputFD:5,outputFD:6,authority})}
  catch(error){close();throw error}
  channel.finished.then(()=>{close();resolve()});
 };
 const inputEnded=()=>close();
 process.stdin.once('end',inputEnded);process.stdin.once('close',inputEnded);
 if(process.stdin.readableEnded||process.stdin.destroyed)close();
 armed=Object.freeze({sink,close,finished,
  assertBound(){if(retired||!channel||channel.closed)throw Error('Native identity channel unavailable')},
  get retired(){return retired},
  toJSON(){throw Error('Native identity bootstrap is not serializable')}
 });
 return armed;
}

// Called only at the real MailManager construction. A cold CLI import leaves
// the existing ordinary Map and account behavior intact.
export function nativeIdentityMailboxOptions(){
 return armed ? {nativeIdentityContextSink:armed.sink}:{};
}
