/** Same pure kernel in the native Node service and normal browser form. */
export function createSchedulingPollTimeTools(){
 const formats=new Map();
 function formatter(zone){if(typeof zone!=='string'||zone.length>100||!/^[-+A-Za-z0-9_/]+$/.test(zone))throw Error('Ungültige Zeitzone.');if(formats.has(zone))return formats.get(zone);const f=new Intl.DateTimeFormat('en-CA',{timeZone:zone,year:'numeric',month:'2-digit',day:'2-digit',hour:'2-digit',minute:'2-digit',hourCycle:'h23'});if(formats.size>=8)formats.delete(formats.keys().next().value);formats.set(zone,f);return f}
 function validZone(zone){try{formatter(zone);return true}catch{return false}}
 function wall(iso,zone){if(typeof iso!=='string'||iso.length!==24||!Number.isFinite(Date.parse(iso))||new Date(iso).toISOString()!==iso)throw Error('Ungültiger Zeitpunkt.');const parts=Object.fromEntries(formatter(zone).formatToParts(new Date(iso)).map(p=>[p.type,p.value]));return parts.year+'-'+parts.month+'-'+parts.day+'T'+parts.hour+':'+parts.minute}
 function choices(value,zone){
  if(typeof value!=='string'||!/^\d{4}-\d\d-\d\dT\d\d:\d\d$/.test(value)||!validZone(zone))return [];
  const nominal=Date.parse(value+':00.000Z');if(!Number.isFinite(nominal)||new Date(nominal).toISOString().slice(0,16)!==value)return [];
  const offsets=new Set();for(let h=-72;h<=72;h++){const sample=nominal+h*3600000;offsets.add(Date.parse(wall(new Date(sample).toISOString(),zone)+':00.000Z')-sample)}
  return [...offsets].map(offset=>new Date(nominal-offset).toISOString()).filter(iso=>wall(iso,zone)===value).sort();
 }
 return Object.freeze({validZone,wall,choices});
}
const tools=createSchedulingPollTimeTools();
export const pollWall=tools.wall,pollWallChoices=tools.choices,validPollZone=tools.validZone;
