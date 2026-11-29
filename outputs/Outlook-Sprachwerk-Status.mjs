import {open,readdir,stat,access} from 'node:fs/promises';
import {constants} from 'node:fs';
import {execFile} from 'node:child_process';
import {homedir} from 'node:os';
import {join} from 'node:path';
import {fileURLToPath} from 'node:url';

// Mach-O constants checked against the installed Apple SDK mach-o/fat.h,
// loader.h and mach/machine.h. Read bounded headers, never run a candidate.
export function machArchitectures(bytes){
 if(bytes.length<8)return [];
 const cpu=value=>value===0x0100000c?'arm64':value===0x01000007?'x86_64':'';
 const magic=bytes.readUInt32BE(0);
 if(magic===0xcffaedfe)return [cpu(bytes.readUInt32LE(4))].filter(Boolean);
 if(magic===0xfeedfacf)return [cpu(bytes.readUInt32BE(4))].filter(Boolean);
 const little=[0xbebafeca,0xbfbafeca].includes(magic);
 if(!little&&![0xcafebabe,0xcafebabf].includes(magic))return [];
 const read=offset=>little?bytes.readUInt32LE(offset):bytes.readUInt32BE(offset);
 const count=read(4),stride=[0xcafebabf,0xbfbafeca].includes(magic)?32:20;
 if(!count||count>64||bytes.length<8+count*stride)return [];
 return [...new Set(Array.from({length:count},(_,index)=>cpu(read(8+index*stride))).filter(Boolean))];
}
async function prefix(path){
 const handle=await open(path,'r');
 try{const bytes=Buffer.alloc(4096),{bytesRead}=await handle.read(bytes,0,bytes.length,0);return bytes.subarray(0,bytesRead)}finally{await handle.close()}
}
const command=(file,args,{signal}={})=>new Promise(resolve=>execFile(file,args,{timeout:1500,signal},(error,text)=>resolve(error?'':text.trim())));
const labels={
 not_macos:['Die Diktatrückgabe benötigt einen Mac.','Nutzen Sie Sprachwerk auf einem Mac oder den bisherigen Weg über Kopieren und Einfügen.'],
 missing_app:['Keine passende Sprachwerk-App gefunden.','Entpacken Sie das vollständige Sprachwerk-Paket neben Outlook Lokal oder legen Sie die App in „Programme“.'],
 protocol_missing:['Die gefundene Sprachwerk-Version unterstützt die sichere Rückgabe noch nicht.','Verwenden Sie die neue Sprachwerk-Outlook-Version. Der bisherige Weg über Kopieren und Einfügen bleibt möglich.'],
 macos_too_old:['Diese Sprachwerk-Version benötigt eine neuere macOS-Version.','Aktualisieren Sie macOS auf die angezeigte Mindestversion.'],
 macos_unknown:['Die macOS-Version konnte nicht sicher geprüft werden.','Öffnen Sie „Über diesen Mac“ und prüfen Sie die Mindestversion. Versuchen Sie die Verbindungsprüfung erneut.'],
 app_incomplete:['Die Sprachwerk-App ist unvollständig.','Entpacken Sie das vollständige Sprachwerk-Paket erneut. Verschieben Sie nicht nur die ausführbare Datei.'],
 engine_missing:['Die lokale Spracherkennung fehlt oder ist nicht ausführbar.','Entpacken Sie das vollständige Paket mit allen Spracherkennungsdateien erneut.'],
 model_missing:['Das lokale Sprachmodell fehlt oder ist nicht lesbar.','Entpacken Sie das vollständige Paket einschließlich der Modelldatei erneut.'],
 model_invalid:['Die gefundene Sprachmodelldatei hat kein passendes Format.','Verwenden Sie das vollständige mitgelieferte Sprachmodell aus dem Paket.'],
 architecture_unknown:['Die Architektur dieses Macs oder der Sprachwerk-Dateien konnte nicht sicher geprüft werden.','Prüfen Sie den Chip unter „Über diesen Mac“ und verwenden Sie ein passendes vollständiges Paket. Versuchen Sie die Prüfung erneut.'],
 architecture_mismatch:['Diese Sprachwerk-Version passt nicht zur Architektur dieses Macs.','Verwenden Sie eine vollständige Sprachwerk-Version für den Chip Ihres Macs. Die Prüfung nennt die tatsächlich enthaltenen Architekturen.'],
 aborted:['Die Verbindungsprüfung wurde abgebrochen.','Wählen Sie bei Bedarf erneut „Verbindung prüfen“.'],
 ready:['Sprachwerk ist für die lokale Diktatrückgabe vorbereitet.','Wählen Sie „Diktat mit Rückgabe“. Aufnahme und tatsächliche Rückgabe werden erst beim bewussten Test geprüft.']
};
export async function inspectSprachwerk({
 platform=process.platform,architecture=process.arch,macOSVersion,resource=import.meta.url,userApplications=join(homedir(),'Applications'),signal,
 listFolders=async root=>(await readdir(root,{withFileTypes:true}).catch(()=>[])).filter(entry=>entry.isDirectory()).map(entry=>entry.name),
 plist=(path,key)=>command('/usr/libexec/PlistBuddy',['-c','Print :'+key,path+'/Contents/Info.plist'],{signal}),
 readPrefix=prefix,fileStat=stat,executable=path=>access(path,constants.X_OK).then(()=>true,()=>false),
 nativeArm64=()=>command('/usr/sbin/sysctl',['-n','hw.optional.arm64'],{signal})
}={}){
 const result=(code,extra={})=>({status:{v:1,ready:code==='ready',code,message:labels[code][0],nextStep:labels[code][1],...extra}});
 if(signal?.aborted)return result('aborted');
 if(platform!=='darwin')return result('not_macos');
 let hostArchitecture=architecture==='arm64'?'arm64':architecture==='x64'?'x86_64':'unknown';
 if(architecture==='x64'){
  const native=await nativeArm64();hostArchitecture=native==='1'?'arm64':native==='0'?'x86_64':'unknown';
 }
 const systemVersion=macOSVersion??await command('/usr/bin/sw_vers',['-productVersion'],{signal});
 const base={hostArchitecture,...(/^\d+(?:\.\d+){0,2}$/.test(systemVersion)?{macOSVersion:systemVersion}:{})};
 const resources=new URL('.',resource),roots=[fileURLToPath(resources),'/Applications',userApplications];
 if(resources.pathname.endsWith('.app/Contents/Resources/'))roots.push(fileURLToPath(new URL('../../../',resources)));
 const names=['sayittype.app','Sprachwerk.app','Sprachwerk-Outlook-Test.app'],checked=new Set();
 let compatiblePreview;
 let best=result('missing_app',base),priority=0;
 const remember=(value,rank)=>{if(rank>priority){best=value;priority=rank}};
 const inspect=async root=>{
  for(const name of names){
   if(signal?.aborted)return;
   const path=join(root,name);if(checked.has(path))continue;checked.add(path);
   const identifier=await plist(path,'CFBundleIdentifier');
   if(!['local.sprachwerk.prototype','local.sprachwerk.outlook-preview'].includes(identifier))continue;
   const version=String(await plist(path,'CFBundleShortVersionString')).slice(0,50).replace(/[^A-Za-z0-9. _-]/g,'');
   const metadata={...base,appName:name,...(version?{appVersion:version}:{})};
   if(await plist(path,'OutlookDictationProtocol')!=='1'){remember(result('protocol_missing',{...metadata,protocol:null}),1);continue}
   metadata.protocol=1;
   const minimum=await plist(path,'LSMinimumSystemVersion');
   if(!/^\d+(?:\.\d+){0,2}$/.test(minimum)){remember(result('app_incomplete',metadata),2);continue}
   metadata.minimumMacOS=minimum;
   if(!base.macOSVersion){remember(result('macos_unknown',metadata),2);continue}
   const required=minimum.split('.').map(Number),actual=systemVersion.split('.').map(Number);
   const differing=Array.from({length:3},(_,index)=>(actual[index]||0)-(required[index]||0)).find(value=>value!==0)||0;
   if(differing<0){remember(result('macos_too_old',metadata),2);continue}
   const executableName=await plist(path,'CFBundleExecutable');
   if(!/^[A-Za-z0-9 _.-]{1,80}$/.test(executableName)||['.','..'].includes(executableName)||!await executable(join(path,'Contents/MacOS',executableName))){remember(result('app_incomplete',metadata),2);continue}
   const engine=join(path,'Contents/Resources/engine/whisper-cli'),model=join(path,'Contents/Resources/models/ggml-small-q5_1.bin');
   if(!await executable(engine)){remember(result('engine_missing',metadata),3);continue}
   let modelBytes;
   try{const attributes=await fileStat(model);if(!attributes.isFile()||attributes.size<24)throw new Error();modelBytes=await readPrefix(model)}catch{remember(result('model_missing',metadata),4);continue}
   if(!Buffer.from(modelBytes).subarray(0,4).equals(Buffer.from([0x6c,0x6d,0x67,0x67]))){remember(result('model_invalid',metadata),4);continue}
   let appArchitectures,engineArchitectures;
   try{appArchitectures=machArchitectures(await readPrefix(join(path,'Contents/MacOS',executableName)));engineArchitectures=machArchitectures(await readPrefix(engine))}catch{remember(result('architecture_unknown',metadata),5);continue}
   const full={...metadata,appArchitectures,engineArchitectures,runtime:{engine:true,model:true}};
   if(hostArchitecture==='unknown'||!appArchitectures.length||!engineArchitectures.length){remember(result('architecture_unknown',full),5);continue}
   if(!appArchitectures.includes(hostArchitecture)||!engineArchitectures.includes(hostArchitecture)){remember(result('architecture_mismatch',full),6);continue}
   if(signal?.aborted)return;
   const ready={...result('ready',full),path};
   // A checked productive counterpart takes precedence over the optional test
   // bundle even when the preview happens to be adjacent to Outlook.
   if(identifier==='local.sprachwerk.outlook-preview'){compatiblePreview??=ready;continue}
   return ready;
  }
 };
 for(const root of [...new Set(roots)]){
  if(signal?.aborted)return result('aborted',base);
  const direct=await inspect(root);if(direct)return direct;
  const folders=(await listFolders(root)).filter(name=>/^(?:sprachwerk|sayittype)(?:$|[ _-])/i.test(name)&&!/\.app$/i.test(name)).sort((a,b)=>b.localeCompare(a,'de',{numeric:true}));
  for(const folder of folders){const nested=await inspect(join(root,folder));if(nested)return nested}
 }
 return signal?.aborted?result('aborted',base):compatiblePreview||best;
}

export async function launchSprachwerk(url,{launch,signal,...options}={}){
 const found=await inspectSprachwerk({...options,signal});
 if(!found.status.ready||!found.path||signal?.aborted)return false;
 const openApp=launch||((args)=>new Promise(resolve=>execFile('/usr/bin/open',args,{timeout:5000,signal},error=>resolve(!error))));
 const opened=await openApp(['-a',found.path,url]);
 return !signal?.aborted&&opened;
}
