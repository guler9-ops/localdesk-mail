#!/usr/bin/env node
import {writeFileSync} from 'node:fs';
import {resolve,join} from 'node:path';
import {pathToFileURL} from 'node:url';
import {privateRead} from './ConnectorHost.mjs';
import {createPublicTransport} from './ConnectorClient.mjs';
import {endpoint,uuid,exact} from './ConnectorProtocol.mjs';
export async function runAdmin(argv,{transportFactory=origin=>createPublicTransport(origin,{administrative:true})}={}){
 const [action,...rest]=argv,options={};if(!['pair','revoke'].includes(action)||rest.length%2)throw Error('usage');
 for(let i=0;i<rest.length;i+=2){const name=rest[i];if(!['--directory','--output','--device'].includes(name)||Object.hasOwn(options,name)||!rest[i+1])throw Error('usage');options[name]=rest[i+1]}
 if(!options['--directory']||action==='pair'&&(!options['--output']||options['--device'])||action==='revoke'&&(!uuid(options['--device'])||options['--output']))throw Error('usage');
 const directory=resolve(options['--directory']),config=JSON.parse(privateRead(join(directory,'host.json'),2048));if(!exact(config,['v','origin'])||config.v!==1)throw Error('config');
 const origin=endpoint(config.origin),admin=privateRead(join(directory,'admin.secret'),128).toString().trim();if(!/^[A-Za-z0-9_-]{43}$/.test(admin))throw Error('admin');
 const transport=transportFactory(origin);
 try{
  const path=action==='pair'?'/admin/v1/pair-code':'/admin/v1/peers/'+options['--device']+'/revoke';
  const response=await transport.post(path,Buffer.from('{"v":1}'),{Authorization:'Bearer '+admin},AbortSignal.timeout(15000));
  if(response.status!==200||response.bytes.length>4096)throw Error('response');
  const result=JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(response.bytes));
  if(action==='pair'){
   if(!exact(result,['v','code','expiresAt'])||result.v!==1||typeof result.code!=='string'||!/^[-a-f0-9]{36}\.[A-Za-z0-9_-]{43}$/.test(result.code)||!Number.isSafeInteger(result.expiresAt))throw Error('result');
   writeFileSync(resolve(options['--output']),result.code+'\n',{mode:0o600,flag:'wx'});
   process.stdout.write('Einmaliger Paarcode in der ausdrücklich gewählten privaten Datei gespeichert. Nur in Outlook einfügen; anschließend Datei entfernen.\n');
  }else{if(!exact(result,['v','revoked'])||result.v!==1||result.revoked!==true)throw Error('result');process.stdout.write('Gerätefreigabe widerrufen. Bereits angenommene Aktionen werden dadurch nicht zurückgerollt.\n')}
 }finally{transport.close()}
}
if(process.argv[1]&&import.meta.url===pathToFileURL(resolve(process.argv[1])).href)runAdmin(process.argv.slice(2)).catch(()=>{process.stderr.write('Verwaltungsauftrag nicht bestätigt. pair --directory PRIVAT --output NEUE_PRIVATE_DATEI oder revoke --directory PRIVAT --device GERAETE_ID. Keine geheimen Werte werden ausgegeben.\n');process.exitCode=1});
