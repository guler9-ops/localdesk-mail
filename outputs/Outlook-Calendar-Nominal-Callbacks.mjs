// Bound-event callbacks only. The original floating page globals are untouched.
export function createNominalRecurrenceCallbacks(){
const shiftedDate=(day,offset)=>{
 apiDate(day);
 if(!Number.isInteger(offset))throw new Error('Ganzzahliger Kalendertagversatz erwartet.');
 const value=new Date(day+'T00:00:00Z');value.setUTCDate(value.getUTCDate()+offset);
 return value.toISOString().slice(0,10);
};
function apiDate(value,required=true){
 if(value==null&&!required)return '';
 if(typeof value!=='string'||!/^\d{4}-\d{2}-\d{2}$/.test(value))throw new Error('Datum im Format JJJJ-MM-TT erwartet.');
 const date=new Date(value+'T00:00:00Z');
 if(!Number.isFinite(date.getTime())||date.toISOString().slice(0,10)!==value)throw new Error('Ungültiges Datum.');
 return value;
}

function validRepeatInterval(value){return Number.isInteger(value)&&value>=1&&value<=2147483647}

function validWorkDays(days){
 return Array.isArray(days)&&days.length>0&&days.length===new Set(days).size&&days.every(day=>Number.isInteger(day)&&day>=0&&day<=6);
}

function validMonthEndSeries(repeat,day){
 return hasMonthPattern(repeat)&&lastDayOfCalendarMonth(day);
}

function monthWeekdayPosition(day,mode){
 if(!/^\d{4}-\d{2}-\d{2}$/.test(day||''))return 0;
 const position=Math.ceil(Number(day.slice(-2))/7);
 if(mode==='ordinal')return position<=4?position:0;
 return mode==='last'&&shiftedDate(day,7).slice(0,7)!==day.slice(0,7)?-1:0;
}

function validMonthWeekdaySeries(repeat,day,mode){
 return hasMonthPattern(repeat)&&Boolean(monthWeekdayPosition(day,mode));
}

function calendarRelativeGroupDay(month,group){
 if(typeof month!=='string'||!/^(?!0000)\d{4}-(0[1-9]|1[0-2])$/.test(month)||!group||typeof group!=='object'||Array.isArray(group)||Object.keys(group).length!==2||!Object.hasOwn(group,'type')||!Object.hasOwn(group,'position')||!['day','weekday','weekend'].includes(group.type)||![1,2,3,4,-1].includes(group.position))return '';
 const [year,number]=month.split('-').map(Number),leap=year%4===0&&(year%100!==0||year%400===0),length=[31,leap?29:28,31,30,31,30,31,31,30,31,30,31][number-1],matches=[];
 for(let day=1;day<=length;day++){
  const value=month+'-'+String(day).padStart(2,'0'),weekday=new Date(value+'T00:00:00Z').getUTCDay();
  if(group.type==='day'||group.type==='weekday'&&weekday>=1&&weekday<=5||group.type==='weekend'&&(weekday===0||weekday===6))matches.push(value);
 }
 return matches[group.position===-1?matches.length-1:group.position-1]||'';
}

function matchesRecurrence(event,day,days){
 const interval=event.repeatInterval||1,limit=event.repeatCount||Infinity;
 if(event.repeat==='daily')return days%interval===0&&days/interval<limit;
 if(event.repeat==='weekly'){
  if(!event.repeatDays?.length)return days%(7*interval)===0&&days/(7*interval)<limit;
  const startDay=(calendarWeekday(event.date)+6)%7,today=(calendarWeekday(day)+6)%7;
  const week=Math.floor((days+startDay)/7);
  if(week%interval||!event.repeatDays.includes(calendarWeekday(day)))return false;
  const offsets=event.repeatDays.map(value=>(value+6)%7);
  const index=week===0?offsets.filter(value=>value>=startDay&&value<today).length:
   offsets.filter(value=>value>=startDay).length+(week/interval-1)*offsets.length+offsets.filter(value=>value<today).length;
  const firstOccurrenceOutsideSelection=offsets.includes(startDay)?0:1;
  return index+firstOccurrenceOutsideSelection<limit;
 }
 if(event.repeat!=='monthly'&&event.repeat!=='yearly')return false;
 const monthNumber=date=>Number(date.slice(0,4))*12+Number(date.slice(5,7))-1;
 const start=monthNumber(event.date),end=monthNumber(day),step=interval*(event.repeat==='yearly'?12:1);
 if((end-start)%step)return false;
 if(event.repeatRelativeGroup)return calendarRelativeGroupDay(day.slice(0,7),event.repeatRelativeGroup)===day&&(end-start)/step<limit;
 if(event.repeatMonthEnd)return lastDayOfCalendarMonth(day)&&(end-start)/step<limit;
 if(event.repeatMonthWeekday){
  const position=monthWeekdayPosition(event.date,event.repeatMonthWeekday);
  return Boolean(position)&&position===monthWeekdayPosition(day,event.repeatMonthWeekday)&&
   calendarWeekday(event.date)===calendarWeekday(day)&&(end-start)/step<limit;
 }
 if(event.date.slice(-2)!==day.slice(-2))return false;
 if(!event.repeatCount)return true;
 const date=Number(event.date.slice(-2));
 if(date<=28)return (end-start)/step<limit;
 let count=0;
 for(let month=start;month<=end;month+=step){
  const year=Math.floor(month/12),index=month%12;
  const leap=year%4===0&&(year%100!==0||year%400===0);
  const monthLength=[31,leap?29:28,31,30,31,30,31,31,30,31,30,31][index];
  if(date<=monthLength&&++count>limit)return false;
 }
 return true;
}

function apiCalendarRecurrence(input,date,endDate){
 if(typeof input.repeat!=='string'||!Object.hasOwn(recurrenceFrequencies,input.repeat))
  throw new Error('Wählen Sie eine gültige Wiederholung.');
 if(endDate>date)throw new Error('Eine Terminserie darf sich pro Vorkommen nicht über mehrere Tage erstrecken.');
 const {repeat,repeatInterval=1,repeatCount,repeatDays=[],repeatMonthEnd=false,repeatMonthWeekday='',repeatRelativeGroup}=input;
 if(!validRepeatInterval(repeatInterval))throw new Error('Geben Sie einen gültigen Abstand für die Wiederholung ein.');
 const repeatUntil=apiDate(input.repeatUntil,false);
 if(repeatUntil&&repeatUntil<date)throw new Error('Das Serienende liegt vor dem ersten Termin.');
 if(repeatCount!==undefined&&(!validRepeatInterval(repeatCount)||repeatUntil))
  throw new Error('Geben Sie eine gültige Terminanzahl oder ein Serienenddatum an.');
 if(!Array.isArray(repeatDays)||(repeatDays.length&&
  (repeat!=='weekly'||!validWorkDays(repeatDays)||!repeatDays.includes(calendarWeekday(date)))))
  throw new Error('Wiederholungswochentage sind bei Wochenserien mit dem Startwochentag zulässig.');
 if(typeof repeatMonthEnd!=='boolean'||repeatMonthEnd&&!validMonthEndSeries(repeat,date))
  throw new Error('Für eine Monatsendserie muss der erste Termin am letzten Tag des Monats liegen.');
 if(repeatMonthWeekday!==''&&(repeatMonthEnd||!validMonthWeekdaySeries(repeat,date,repeatMonthWeekday)))
  throw new Error('Wählen Sie ein zum Startdatum passendes Wochentagsmuster im Monat.');
 if(repeatRelativeGroup!==undefined&&repeatRelativeGroup!==null&&(!hasMonthPattern(repeat)||repeatMonthEnd||repeatMonthWeekday||repeatDays.length||calendarRelativeGroupDay(date.slice(0,7),repeatRelativeGroup)!==date))throw Error('Wählen Sie einen zum Gruppenmuster passenden Starttag. Tag: alle Tage; Wochentag: Montag bis Freitag; Wochenendtag: Samstag oder Sonntag.');
 return {repeat,repeatInterval,repeatCount:repeatCount??0,repeatUntil,repeatDays,
  ...(repeatRelativeGroup?{repeatRelativeGroup:{...repeatRelativeGroup}}:{}),
  ...(repeatMonthEnd?{repeatMonthEnd:true}:{}),...(repeatMonthWeekday?{repeatMonthWeekday}:{})};
}

const calendarWeekday=date=>new Date(date+'T00:00:00Z').getUTCDay();

const hasMonthPattern=repeat=>repeat==='monthly'||repeat==='yearly';

const lastDayOfCalendarMonth=day=>/^\d{4}-\d{2}-\d{2}$/.test(day||'')&&shiftedDate(day,1).endsWith('-01');

const recurrenceFrequencies={daily:'DAILY',weekly:'WEEKLY',monthly:'MONTHLY',yearly:'YEARLY'};
return Object.freeze({matchesRecurrence,validateRecurrence:apiCalendarRecurrence});
}
