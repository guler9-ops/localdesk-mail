import {spawn} from 'node:child_process';
import {fileURLToPath} from 'node:url';

export function yahooSaslRunner({python='python3',script=fileURLToPath(new URL('./YahooSasl.py',import.meta.url)),timeout=22_000}={}){
 return (config,{signal}={})=>new Promise((resolve,reject)=>{
  if(signal?.aborted){reject(Object.assign(new Error('Verbindungsprüfung abgebrochen.'),{name:'AbortError'}));return}
  let payload;try{payload=JSON.stringify(config);if(Buffer.byteLength(payload)>20_000)throw Error('size')}catch{reject(new Error('Ungültige Yahoo-Prüfdaten.'));return}
  const child=spawn(python,['-B',script],{stdio:['pipe','pipe','ignore'],shell:false});let bytes=0,output=[],failure,killTimer,closed=false;
  const stop=error=>{if(closed)return;failure||=error;child.kill('SIGTERM');killTimer??=setTimeout(()=>child.kill('SIGKILL'),500)};
  const abort=()=>stop(Object.assign(new Error('Verbindungsprüfung abgebrochen.'),{name:'AbortError'}));
  const timer=setTimeout(()=>stop(new Error('Die Yahoo-Verbindungsprüfung hat zu lange gedauert.')),timeout);
  signal?.addEventListener('abort',abort,{once:true});
  child.stdout.on('data',data=>{bytes+=data.length;if(bytes>32_000)stop(new Error('Ungültige Antwort der Yahoo-Verbindungsprüfung.'));else output.push(data)});
  child.stdin.on('error',()=>stop(new Error('Die Yahoo-Verbindungsprüfung konnte nicht gestartet werden.')));
  child.on('error',()=>{failure||=new Error('Die lokale Python-Laufzeit für die Yahoo-Prüfung ist nicht verfügbar.')});
  child.on('close',code=>{
   closed=true;clearTimeout(timer);clearTimeout(killTimer);signal?.removeEventListener('abort',abort);
   if(failure){reject(failure);return}if(code!==0){reject(new Error('Die Yahoo-Verbindungsprüfung konnte nicht abgeschlossen werden.'));return}
   try{
    const result=JSON.parse(Buffer.concat(output).toString('utf8'));
    if(result?.ok===true&&Object.keys(result).every(key=>['ok','incoming','smtp'].includes(key))&&result.incoming==='verified'&&['verified','not-requested'].includes(result.smtp)){resolve(result);return}
    const messages={certificate:'Das Yahoo-Serverzertifikat konnte nicht sicher geprüft werden.',tls:'Die sichere Verbindung zu Yahoo konnte nicht hergestellt werden.',auth:'Yahoo hat diese Anmeldefreigabe abgelehnt.',connection:'Yahoo konnte gerade nicht erreicht werden.','mechanism-unavailable':'Yahoo bietet auf dieser Verbindung keine unterstützte OAuth-Anmeldung an.',protocol:'Yahoo hat keine eindeutige Anmeldeantwort geliefert.',input:'Die Yahoo-Prüfdaten sind ungültig.'};
    if(result?.ok!==false||!Object.hasOwn(messages,result.code)||!['incoming','smtp','config'].includes(result.stage))throw Error('schema');
    reject(Object.assign(new Error(messages[result.code]),{code:result.code,stage:result.stage}));
   }catch{reject(new Error('Die Yahoo-Verbindungsprüfung hat keine gültige Antwort geliefert.'))}
  });
  child.stdin.end(payload);
 });
}
