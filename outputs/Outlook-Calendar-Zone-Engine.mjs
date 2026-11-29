import {createBoundCalendarICS} from './Outlook-Calendar-Exchange.mjs';
import {createSourceDayMembership} from './Outlook-Calendar-Source-Day.mjs';
import {createNominalRecurrenceCallbacks} from './Outlook-Calendar-Nominal-Callbacks.mjs';
import {createDayView} from './Outlook-Calendar-Day-View.mjs';
import {createEventTiming} from './Outlook-Calendar-Event-Timing.mjs';
import ICAL from './Outlook-Calendar-module.mjs';
import {createAdapter} from './Outlook-Calendar-adapter.mjs';
import resource from './Outlook-Calendar-Zone-Data.mjs';
let singleton,eventTiming,sourceMembership,nominalCallbacks,dayView;
export const calendarZoneDataInfo=Object.freeze({dataId:resource.dataId,zoneCount:Object.keys(resource.definitions).length,fromUTC:'1900-01-01T00:00:00Z',untilUTC:'2101-01-01T00:00:00Z'});
export function getCalendarZoneEngine(){
 if(!singleton)singleton=createAdapter({ICAL,definitions:new Map(Object.entries(resource.definitions)),dataId:resource.dataId,expectedPrefix:resource.prefix});
 return singleton;
}

export function getCalendarEventTiming(){
 if(!eventTiming)eventTiming=createEventTiming({engine:getCalendarZoneEngine()});
 return eventTiming;
}

export function getCalendarRecurrenceCallbacks(){
 if(!nominalCallbacks)nominalCallbacks=createNominalRecurrenceCallbacks();
 return nominalCallbacks;
}
export function getCalendarSourceDayMembership(){
 if(!sourceMembership)sourceMembership=createSourceDayMembership({engine:getCalendarZoneEngine(),ICAL,...getCalendarRecurrenceCallbacks()});
 return sourceMembership;
}
export function getCalendarDayView(){
 if(!dayView)dayView=createDayView({engine:getCalendarZoneEngine(),timing:getCalendarEventTiming(),membership:getCalendarSourceDayMembership()});
 return dayView;
}

export function createCalendarExchange({legacyLines,legacyFile,foldLines,getCurrentParent=null}){
 return createBoundCalendarICS({ICAL,engine:getCalendarZoneEngine(),timing:getCalendarEventTiming(),membership:getCalendarSourceDayMembership(),callbacks:getCalendarRecurrenceCallbacks(),resource,legacyLines,legacyFile,foldLines,getCurrentParent});
}
