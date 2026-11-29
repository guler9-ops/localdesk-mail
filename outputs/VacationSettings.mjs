import {createHash} from 'node:crypto';import {exact,plain,fail} from './VacationWire.mjs';
export const fields=['enableAutoReply','responseSubject','responseBodyPlainText','responseBodyHtml','restrictToContacts','restrictToDomain','startTime','endTime'];
const booleans=['enableAutoReply','restrictToContacts','restrictToDomain'],limits={responseSubject:[500,2000],responseBodyPlainText:[32000,64000],responseBodyHtml:[64000,128000]};
const settingError=()=>fail('Prüfen Sie Text, Empfängerkreis und Zeitraum der Abwesenheitsantwort.','vacation-settings');
function timestamp(value){
 if(typeof value!=='string'||! /^-?\d{1,19}$/.test(value))throw settingError();
 const n=BigInt(value);if(n<-(2n**63n)||n>2n**63n-1n)throw settingError();return n.toString();
}
export function normalizeSettings(input,{allowUnknown=false,complete=false}={}){
 if(!plain(input))throw settingError();
 const unsupported=Object.keys(input).filter(key=>!fields.includes(key));if(unsupported.length&&!allowUnknown)throw fail('Gmail liefert zusätzliche, noch nicht unterstützte Einstellungen. Es wurde nichts überschrieben.','vacation-unsupported');
 const result={};
 for(const key of booleans){const value=input[key]===undefined?false:input[key];if(typeof value!=='boolean')throw settingError();result[key]=value}
 for(const [key,[length,bytes]]of Object.entries(limits)){const value=input[key]===undefined?'':input[key];if(typeof value!=='string'||value.length>length||Buffer.byteLength(value)>bytes||/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/.test(value)||key==='responseSubject'&&/[\r\n]/.test(value)||Array.from(value).some(char=>char.length===1&&char.charCodeAt(0)>=0xd800&&char.charCodeAt(0)<=0xdfff))throw settingError();result[key]=value}
 for(const key of ['startTime','endTime'])if(Object.hasOwn(input,key))result[key]=timestamp(input[key]);
 if(result.startTime!==undefined&&result.endTime!==undefined&&BigInt(result.startTime)>=BigInt(result.endTime))throw settingError();
 if(complete&&result.enableAutoReply&&!['responseSubject','responseBodyPlainText','responseBodyHtml'].some(key=>result[key].trim()))throw settingError();
 return {settings:Object.fromEntries(fields.filter(key=>Object.hasOwn(result,key)).map(key=>[key,result[key]])),unsupported};
}
export function proposeSettings(before,changes){
 if(!exact(changes,fields)||!Object.keys(changes).length)throw settingError();
 if(Object.hasOwn(changes,'responseBodyPlainText')&&before.responseBodyHtml&&!Object.hasOwn(changes,'responseBodyHtml'))throw fail('Die vorhandene HTML-Antwort hat Vorrang. Bestätigen Sie ausdrücklich, ob sie ersetzt oder entfernt werden soll.','vacation-html');
 const after={...before,...changes};for(const key of ['startTime','endTime'])if(changes[key]===null)delete after[key];return normalizeSettings(after,{complete:true}).settings;
}
export function fingerprint(settings){return createHash('sha256').update(JSON.stringify(normalizeSettings(settings).settings)).digest('hex')}
