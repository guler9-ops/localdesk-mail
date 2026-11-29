// Storage/runtime admission only. Original API Action/Client/Mailbox grants remain
// mandatory in the original handler; this adapter grants none of those rights.
const fail=(code,message)=>Object.assign(Error(message),{code});
export function createMailActiveApiWorkflow({legacy,provider,getDriver,supportsAction,hasWrites}={}){
 if(!legacy||!provider||typeof getDriver!=='function'||typeof supportsAction!=='function'||typeof hasWrites!=='function')throw new TypeError('Actual API runtime owners required');
 return Object.freeze({
  blockReason(action){if(getDriver()==null)return legacy.blockReason();try{provider.capture('mail.api');if(action&&!supportsAction(action)||!action&&!hasWrites())return'E-Mail-Schreibzugriffe sind für diesen Speicherpfad noch nicht freigegeben.';return''}catch{return'E-Mail-Daten werden gerade gebunden oder der API-Schreibpfad ist angehalten.'}},
  run(operation,{action,signal}={}){if(getDriver()==null)return legacy.run(operation);if(!supportsAction(action))return Promise.reject(fail('unsupported','Diese API-Aktion ist im neuen E-Mail-Speichermodus noch nicht freigegeben.'));return provider.run('mail.api',operation,{signal})}
 });
}
