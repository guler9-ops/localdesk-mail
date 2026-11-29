/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/.
 * Portions Copyright (C) Philipp Kewisch */

import Binary from "./Outlook-Calendar-binary.mjs";
import Component from "./Outlook-Calendar-component.mjs";
import ComponentParser from "./Outlook-Calendar-component_parser.mjs";
import design from "./Outlook-Calendar-design.mjs";
import Duration from "./Outlook-Calendar-duration.mjs";
import Event from "./Outlook-Calendar-event.mjs";
import * as helpers from "./Outlook-Calendar-helpers.mjs";
import parse from "./Outlook-Calendar-parse.mjs";
import Period from "./Outlook-Calendar-period.mjs";
import Property from "./Outlook-Calendar-property.mjs";
import Recur from "./Outlook-Calendar-recur.mjs";
import RecurExpansion from "./Outlook-Calendar-recur_expansion.mjs";
import RecurIterator from "./Outlook-Calendar-recur_iterator.mjs";
import stringify from "./Outlook-Calendar-stringify.mjs";
import Time from "./Outlook-Calendar-time.mjs";
import Timezone from "./Outlook-Calendar-timezone.mjs";
import TimezoneService from "./Outlook-Calendar-timezone_service.mjs";
import UtcOffset from "./Outlook-Calendar-utc_offset.mjs";
import VCardTime from "./Outlook-Calendar-vcard_time.mjs";

/**
 * The main ICAL module. Provides access to everything else.
 *
 * @alias ICAL
 * @namespace ICAL
 * @property {ICAL.design} design
 * @property {ICAL.helpers} helpers
 */
export default {
  /**
   * The number of characters before iCalendar line folding should occur
   * @type {Number}
   * @default 75
   */
  foldLength: 75,

  debug: false,

  /**
   * The character(s) to be used for a newline. The default value is provided by
   * rfc5545.
   * @type {String}
   * @default "\r\n"
   */
  newLineChar: '\r\n',

  Binary,
  Component,
  ComponentParser,
  Duration,
  Event,
  Period,
  Property,
  Recur,
  RecurExpansion,
  RecurIterator,
  Time,
  Timezone,
  TimezoneService,
  UtcOffset,
  VCardTime,

  parse,
  stringify,

  design,
  helpers
};
