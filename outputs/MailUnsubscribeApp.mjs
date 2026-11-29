import {createMailUnsubscribeJournal} from './MailUnsubscribeJournal.mjs';
import {createMailUnsubscribeOneClick} from './MailUnsubscribeOneClick.mjs';
import {mailUnsubscribeSourceBinding} from './MailUnsubscribeSource.mjs';
import {createMailUnsubscribeRoutes} from './MailUnsubscribeRoutes.mjs';
export function createMailUnsubscribeApp({directory,mailbox,owner,browserAuthorized,respond,verifier,post,clock}={}){
 let loading,service,retired=false;
 const getService=()=>{
  if(retired)throw Object.assign(Error('Die lokale Abmeldeverbindung ist angehalten.'),{status:503});
  return loading??=createMailUnsubscribeJournal(directory).then(journal=>{service=createMailUnsubscribeOneClick({journal,bindSource:mailUnsubscribeSourceBinding(mailbox),administrativeStatus:true,...(verifier?{verifier}:{}),...(post?{post}:{}),...(clock?{clock}:{})});if(retired)service.retire();return service});
 };
 const route=createMailUnsubscribeRoutes({getService,owner,browserAuthorized,respond});
 return Object.freeze({route,retire(){retired=true;service?.retire()},async drain(){if(!retired)throw Error('Die Abmeldeverbindung zuerst anhalten.');if(loading){try{await loading}catch{return}await service.drain()}}});
}
