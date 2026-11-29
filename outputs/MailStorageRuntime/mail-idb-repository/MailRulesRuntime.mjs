export function createMailRulesRuntime({barrier}){
 if(!barrier||typeof barrier.guardArea!=='function')throw new TypeError('A reviewed legacy barrier is required');
 return Object.freeze({guard(){barrier.guardArea('mail-timers');}});
}
