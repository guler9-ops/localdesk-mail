// Pure shared factory. Inline representation is generated and checked exactly.
export function createCalendarRelativeGroups(){
function calendarRelativeGroupDay(month,group){
 if(typeof month!=='string'||!/^(?!0000)\d{4}-(0[1-9]|1[0-2])$/.test(month)||!group||typeof group!=='object'||Array.isArray(group)||Object.keys(group).length!==2||!Object.hasOwn(group,'type')||!Object.hasOwn(group,'position')||!['day','weekday','weekend'].includes(group.type)||![1,2,3,4,-1].includes(group.position))return '';
 const [year,number]=month.split('-').map(Number),leap=year%4===0&&(year%100!==0||year%400===0),length=[31,leap?29:28,31,30,31,30,31,31,30,31,30,31][number-1],matches=[];
 for(let day=1;day<=length;day++){
  const value=month+'-'+String(day).padStart(2,'0'),weekday=new Date(value+'T00:00:00Z').getUTCDay();
  if(group.type==='day'||group.type==='weekday'&&weekday>=1&&weekday<=5||group.type==='weekend'&&(weekday===0||weekday===6))matches.push(value);
 }
 return matches[group.position===-1?matches.length-1:group.position-1]||'';
}
 return {day:calendarRelativeGroupDay};
}
export const {day:calendarRelativeGroupDay}=createCalendarRelativeGroups();
