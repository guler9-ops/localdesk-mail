// Build-time admission for this exact frozen serialization only. No stored record can override it.
export const fixedTailAuthority=Object.freeze({dataId:'sha256:36f16281c27654106c39da9186fb6ec62c02a572d4eb57c6a14c24b2c1ad6d6e',tailFreezeSHA256:'7366b702100090d80ac2a2261945a9e57146c760011b73b299ad9a9f5c04a23b',tailResultSHA256:'aff2db54ef377bfa33c41a82fe310c92bff787f9bc54903f8c4185d3edf22f86',stableFromYear:2089,calendarPeriodYears:400,calendarPeriodDays:146097,ruleGrammar:'original-nominal-local-patterns-v1',runtimeInfiniteExpansion:false,applicationCoverageUnchanged:'1900–2100'});
const gcd=(a,b)=>{while(b)[a,b]=[b,a%b];return a},lcm=(a,b)=>a/gcd(a,b)*b;
export function unboundedSerializationAuthority(record,dataId){
 if(dataId!==fixedTailAuthority.dataId)throw Error('Unbounded serialization lacks an approved fixed-data tail certificate');
 if(!['daily','weekly','monthly','yearly'].includes(record.repeat)||record.repeatCount||record.repeatUntil)throw Error('Unbounded original pattern required');
 const interval=BigInt(record.repeatInterval??1);if(interval<1n||interval>2147483647n)throw Error('Unbounded interval outside original schema');
 const units={daily:['days',146097n],weekly:['weeks',20871n],monthly:['months',4800n],yearly:['years',400n]},[unit,gregorian]=units[record.repeat],period=lcm(interval,gregorian);
 return Object.freeze({...fixedTailAuthority,phaseUnit:unit,phaseInterval:interval.toString(),structuralSuperperiod:period.toString(),superperiodGregorianCycles:(period/gregorian).toString(),argument:'Exact original phase modulus and RFC phase coincide. Finite Gregorian selectors repeat every400years. LCM includes the interval phase and400year calendar/tail period. Prefix later-first replacement and finite source exclusions remain explicit; no runtime or UI beyond coverage is admitted.'});
}
