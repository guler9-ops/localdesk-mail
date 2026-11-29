export function createMailReceiveWriteRuntime({barrier,writer}){
 if(!barrier||typeof barrier.guardArea!=='function')throw new TypeError('A reviewed legacy barrier is required');
 return Object.freeze({capture:()=>writer?.captureWriter(),guard(fence){if(writer)writer.assertWriter(fence);barrier.guardArea('mail-receive');},commit:(fence,operation)=>writer?writer.commit(fence,operation):operation()});
}
