import {spawn} from 'node:child_process';
import {fileURLToPath} from 'node:url';
// Fixed local selftest: no account input, sockets, Keychain, installation or shell.
const probe=`import sys,json,inspect,ssl,imaplib,poplib,smtplib,base64,hashlib,re,unicodedata
from contextlib import suppress
from datetime import date
from email.message import EmailMessage
from email.headerregistry import Address
from email.parser import BytesHeaderParser
from email.policy import SMTP,default
from email.utils import formatdate,getaddresses,make_msgid,parsedate_to_datetime
try:
 if sys.version_info < (3,9) or 'timeout' not in inspect.signature(imaplib.IMAP4).parameters or 'timeout' not in inspect.signature(imaplib.IMAP4_SSL).parameters:
  print(json.dumps({'status':'unsupported','version':list(sys.version_info[:3])}))
 else:
  context=ssl.create_default_context()
  assert context.check_hostname and context.verify_mode == ssl.CERT_REQUIRED
  with open(sys.argv[1],'rb') as source:
   data=source.read(2000001)
  assert len(data)<=2000000
  compile(data,sys.argv[1],'exec')
  print(json.dumps({'status':'ready','version':list(sys.version_info[:3])}))
except Exception:
 print(json.dumps({'status':'error'}))`;
// A newly relocated bundled runtime can exceed 3.5 seconds on its first start
// (measured on Rosetta). Keep the fixed selftest bounded without misclassifying
// that valid cold start as a missing/broken mail component.
export function createMailRuntimeProbe({spawnProcess=spawn,python=process.env.OUTLOOK_PYTHON||'python3',timeout=15000,now=Date.now}={}){
 let cached=null,pending=null;
 return Object.freeze({
  async check({refresh=false}={}){
   if(pending)return pending;if(!refresh&&cached&&now()-cached.checkedAt<30000)return {...cached};
   pending=new Promise(resolve=>{
    let child,bytes=[],length=0,settled=false,stopping=false,timer,killTimer;
    const finish=status=>{if(settled)return;settled=true;clearTimeout(timer);clearTimeout(killTimer);cached={...status,checkedAt:now()};resolve({...cached})};
    const stop=()=>{if(stopping||settled)return;stopping=true;try{child?.kill()}catch{}killTimer=setTimeout(()=>{try{child?.kill('SIGKILL')}catch{}finish({status:'error'})},200)};
    try{child=spawnProcess(python,['-I','-B','-c',probe,fileURLToPath(new URL('./Outlook-Mail.py',import.meta.url))],{stdio:['ignore','pipe','ignore']})}catch{return finish({status:'missing'})}
    timer=setTimeout(stop,timeout);
    child.on('error',error=>finish({status:error?.code==='ENOENT'?'missing':'error'}));
    child.stdout.on('data',data=>{if(settled)return;const chunk=Buffer.from(data);length+=chunk.length;if(length>1024){bytes=[];stop();return}bytes.push(chunk)});
    child.on('close',code=>{if(settled)return;if(stopping)return finish({status:'error'});if(code!==0)return finish({status:'error'});try{const value=JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(Buffer.concat(bytes)));if(!value||!['ready','unsupported','error'].includes(value.status)||Object.keys(value).some(key=>!['status','version'].includes(key))||value.status!=='error'&&(!Array.isArray(value.version)||value.version.length!==3||value.version.some(part=>!Number.isInteger(part)||part<0||part>999)))throw Error();if(value.status==='ready'&&(value.version[0]<3||value.version[0]===3&&value.version[1]<9))throw Error();finish(value)}catch{finish({status:'error'})}});
   }).finally(()=>{pending=null});return pending;
  }
 });
}
