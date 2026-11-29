// Partial legacy mail API/webhook adapter. Never certifies area coverage itself.
// Existing synchronous or already accepted writes cannot be rolled back; the
// barrier waits for the complete operation before any migration source capture.
export function createMailApiWorkflowRunner({barrier}){
 if(!barrier||typeof barrier.run!=='function'||typeof barrier.guardArea!=='function')throw new TypeError('A reviewed writer barrier is required');
 const area='api-webhook-mail';
 return Object.freeze({
  blockReason(){try{barrier.guardArea(area);return ''}catch{return 'E-Mail-Schreibzugriffe sind während der Speicherumstellung gesperrt.'}},
  run(operation){
   if(typeof operation!=='function')return Promise.reject(new TypeError('Mail operation required'));
   return barrier.run(area,()=>{barrier.guardArea(area);return operation()},{abort:()=>{}});
  }
 });
}
