import {yahooCleanup} from './YahooCleanup.mjs';
import {createHash} from 'node:crypto';
import {yahooProvider} from './YahooProvider.mjs';
import {yahooRoutes} from './YahooRoutes.mjs';
import {yahooSaslRunner} from './YahooSaslRunner.mjs';
import {yahooMailLifecycle} from './YahooMailLifecycle.mjs';

export function createYahooApp({env=process.env,vault,http,platform=process.platform,python,script,browserAuthorized,parseJson,bodyErrorStatus,respond,createMailbox,now=Date.now}={}){
 const nativeEnabled=platform==='darwin'&&env.OUTLOOK_NATIVE_YAHOO_CALLBACK==='1';
 const manager=yahooProvider({clientId:env.OUTLOOK_YAHOO_CLIENT_ID,mailApproved:env.OUTLOOK_YAHOO_MAIL_APPROVED==='1',
  approvedScopes:['openid','email','mail-r',...(env.OUTLOOK_YAHOO_SEND_APPROVED==='1'?['mail-w']:[])]},{vault,now,...(http?{http}:{})});
 const owner=createHash('sha256').update('outlook-local-yahoo-paired-browser-v1').digest('hex');
 const runSasl=yahooSaslRunner({python:python||env.OUTLOOK_PYTHON||'python3',...(script?{script}:{})});
 const mailbox=createMailbox?.(manager),cleanup=manager&&mailbox?yahooCleanup({oauth:manager,mailbox,now}):null,mailLifecycle=manager&&mailbox?yahooMailLifecycle({oauth:manager,mailbox,now}):null;
 return {manager,mailbox,availability:()=>({available:!!manager&&nativeEnabled&&!!mailbox,sendAvailable:!!manager&&nativeEnabled&&!!mailbox&&manager.availability().sendAvailable,persistentAvailable:!!manager&&nativeEnabled&&!!mailbox&&manager.availability().persistentAvailable,sessionAvailable:!!manager&&nativeEnabled&&!!mailbox}),route:yahooRoutes({manager,nativeEnabled,owner,browserAuthorized,parseJson,bodyErrorStatus,respond,runSasl,mailLifecycle,cleanup,requireMailbox:true})};
}
