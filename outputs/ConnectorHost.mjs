#!/usr/bin/env node
import https from 'node:https';
import {constants,openSync,closeSync,fstatSync,readFileSync,writeFileSync,mkdirSync,lstatSync} from 'node:fs';
import {resolve,join} from 'node:path';
import {randomBytes} from 'node:crypto';
import {pathToFileURL} from 'node:url';
import {openConnectorStore} from './ConnectorStore.mjs';
import {createConnectorService} from './ConnectorServer.mjs';
import {endpoint,sha} from './ConnectorProtocol.mjs';

// Operator-facing standalone host. No arbitrary forwarded destination exists.
// CLI is deliberately separate from the Outlook application startup path.
export function privateRead(path,max=1048576){
 const fd=openSync(path,constants.O_RDONLY|constants.O_NOFOLLOW);
 try{const info=fstatSync(fd);if(!info.isFile()||info.nlink!==1||(info.mode&0o077)||typeof process.getuid==='function'&&info.uid!==process.getuid()||info.size>max)throw Error('private-file');return readFileSync(fd)}finally{closeSync(fd)}
}
export async function runHost(argv){
 const [command,...rest]=argv,options={};
 if(!['init','serve'].includes(command)||rest.length%2)throw Error('usage');
 for(let i=0;i<rest.length;i+=2){const key=rest[i];if(!['--directory','--origin','--cert','--key','--port'].includes(key)||Object.hasOwn(options,key)||!rest[i+1])throw Error('usage');options[key]=rest[i+1]}
 if(!options['--directory']||!options['--origin'])throw Error('usage');
 const directory=resolve(options['--directory']),origin=endpoint(options['--origin']);
 if(command==='init'){
  if(Object.keys(options).some(key=>!['--directory','--origin'].includes(key)))throw Error('usage');
  mkdirSync(directory,{recursive:true,mode:0o700});const info=lstatSync(directory);if(!info.isDirectory()||info.isSymbolicLink()||(info.mode&0o077))throw Error('private-directory');
  const admin=randomBytes(32).toString('base64url'),secret=join(directory,'admin.secret');
  // Keep host state in a distinct directory whose exact allowed filenames are
  // verified by the SQLite owner; admin credentials never enter that directory.
  writeFileSync(secret,admin+'\n',{mode:0o600,flag:'wx'});
  const store=openConnectorStore(join(directory,'state'),'server');
  try{store.setAdminHash(sha(admin))}finally{store.retire();await store.drain()}
  writeFileSync(join(directory,'host.json'),JSON.stringify({v:1,origin})+'\n',{mode:0o600,flag:'wx'});
  process.stdout.write('Privater Connector angelegt. Den Verwaltungsschlüssel nur aus admin.secret lesen; niemals veröffentlichen.\n');return;
 }
 if(!options['--cert']||!options['--key'])throw Error('usage');
 const host=JSON.parse(privateRead(join(directory,'host.json'),2048));if(host.v!==1||host.origin!==origin||Object.keys(host).sort().join(',')!=='origin,v')throw Error('origin');
 const admin=privateRead(join(directory,'admin.secret'),128).toString().trim();
 const port=options['--port']===undefined?443:Number(options['--port']);if(!Number.isInteger(port)||port<1||port>65535)throw Error('port');
 const store=openConnectorStore(join(directory,'state'),'server');if(!store.isAdmin(admin)){store.retire();await store.drain();throw Error('admin')}
 const service=createConnectorService({store,origin});
 let stopping=false;
 const server=https.createServer({cert:privateRead(resolve(options['--cert'])),key:privateRead(resolve(options['--key'])),minVersion:'TLSv1.2',maxHeaderSize:16384},(req,res)=>{service.handler(req,res).catch(()=>{if(!res.writableEnded){res.writeHead(503);res.end('{"error":"Connector angehalten."}')}})});
 server.headersTimeout=10000;server.requestTimeout=120000;server.keepAliveTimeout=5000;server.maxHeadersCount=32;
 const stop=()=>{if(stopping)return;stopping=true;service.retire();server.close(async()=>{try{await service.drain()}catch{process.exitCode=1}});server.closeIdleConnections();const timer=setTimeout(()=>{process.exitCode=1;server.closeAllConnections()},10000);timer.unref()};
 process.once('SIGTERM',stop);process.once('SIGINT',stop);
 server.once('error',()=>{process.exitCode=1;stop()});
 server.listen(port,'0.0.0.0',()=>{if(!stopping)process.stdout.write('HTTPS-Connector bereit. Keine Verbindung ist ohne ausdrückliche lokale Freigabe nutzbar.\n')});
 return {server,stop};
}
if(process.argv[1]&&import.meta.url===pathToFileURL(resolve(process.argv[1])).href){
 runHost(process.argv.slice(2)).catch(()=>{process.stderr.write('Connector konnte nicht sicher gestartet werden. Nutzung: init --directory PRIVAT --origin https://eigene-domain oder serve zusätzlich --cert ZERTIFIKAT --key PRIVATER_TLS_SCHLUESSEL [--port 443]. Keine geheimen Werte in Fehlermeldungen.\n');process.exitCode=1});
}
