/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/.
 * Portions Copyright (C) Philipp Kewisch */

import { pad2 } from "./Outlook-Calendar-helpers.mjs";
// needed for typescript type resolution
// eslint-disable-next-line no-unused-vars
import Duration from "./Outlook-Calendar-duration.mjs";
import design from "./Outlook-Calendar-design.mjs";

/**
 * This class represents the "utc-offset" value type, with various calculation and manipulation
 * methods.
 *
 * @memberof ICAL
 */
class UtcOffset {
  /**
   * Creates a new {@link ICAL.UtcOffset} instance from the passed string.
   *
   * @param {String} aString    The string to parse
   * @return {Duration}         The created utc-offset instance
   */
  static fromString(aString) {
    const match = typeof aString === "string" && /^([+-])(\d{2}):(\d{2})(?::(\d{2}))?$/.exec(aString);
    if (!match || match[0] !== aString) throw new RangeError("Invalid UTC offset string");
    const options = {factor: match[1] === "+" ? 1 : -1,
      hours: Number(match[2]), minutes: Number(match[3]), seconds: Number(match[4] || 0)};

    return new UtcOffset(options);
  }

  /**
   * Creates a new {@link ICAL.UtcOffset} instance from the passed seconds
   * value.
   *
   * @param {Number} aSeconds       The number of seconds to convert
   */
  static fromSeconds(aSeconds) {
    let instance = new UtcOffset();
    instance.fromSeconds(aSeconds);
    return instance;
  }

  /**
   * Creates a new ICAL.UtcOffset instance.
   *
   * @param {Object} aData          An object with members of the utc offset
   * @param {Number=} aData.hours   The hours for the utc offset
   * @param {Number=} aData.minutes The minutes in the utc offset
   * @param {Number=} aData.seconds The seconds in the utc offset
   * @param {Number=} aData.factor  The factor for the utc-offset, either -1 or 1
   */
  constructor(aData) {
    this.fromData(aData);
  }

  /**
   * The hours in the utc-offset
   * @type {Number}
   */
  hours = 0;

  /**
   * The minutes in the utc-offset
   * @type {Number}
   */
  minutes = 0;

  /** The seconds in the UTC offset. */
  seconds = 0;

  /**
   * The sign of the utc offset, 1 for positive offset, -1 for negative
   * offsets.
   * @type {Number}
   */
  factor = 1;

  /**
   * The type name, to be used in the jCal object.
   * @constant
   * @type {String}
   * @default "utc-offset"
   */
  icaltype = "utc-offset";

  /**
   * Returns a clone of the utc offset object.
   *
   * @return {UtcOffset}     The cloned object
   */
  clone() {
    return UtcOffset.fromSeconds(this.toSeconds());
  }

  /**
   * Sets up the current instance using members from the passed data object.
   *
   * @param {Object} aData          An object with members of the utc offset
   * @param {Number=} aData.hours   The hours for the utc offset
   * @param {Number=} aData.minutes The minutes in the utc offset
   * @param {Number=} aData.seconds The seconds in the utc offset
   * @param {Number=} aData.factor  The factor for the utc-offset, either -1 or 1
   */
  fromData(aData) {
    if (aData !== undefined && (!aData || typeof aData !== "object" || Array.isArray(aData))) {
      throw new TypeError("UTC offset data must be an object");
    }
    const values = {hours: this.hours, minutes: this.minutes, seconds: this.seconds, factor: this.factor};
    if (aData !== undefined) {
      for (const key of Object.keys(aData)) {
        if (key === "icaltype" && aData[key] === "utc-offset") continue;
        if (!Object.hasOwn(values, key)) throw new TypeError("Unknown UTC offset field");
        values[key] = aData[key];
      }
    }
    UtcOffset._validate(values);
    Object.assign(this, values);
    this._normalize();
  }

  /**
   * Sets up the current instance from the given seconds value. The seconds
   * value must be an integer in the RFC offset range, without negative zero.
   * Offsets retain seconds and are never wrapped.
   *
   * @param {Number} aSeconds         The seconds to convert into an offset
   */
  fromSeconds(aSeconds) {
    let secs = Math.abs(aSeconds);

    if (!Number.isInteger(aSeconds) || Math.abs(aSeconds) > 86399 || Object.is(aSeconds, -0)) {
      throw new RangeError("UTC offset seconds outside RFC range");
    }
    this.factor = aSeconds < 0 ? -1 : 1;
    this.hours = Math.floor(secs / 3600);

    secs -= (this.hours * 3600);
    this.minutes = Math.floor(secs / 60);
    this.seconds = secs - this.minutes * 60;
    return this;
  }

  /**
   * Convert the current offset to a value in seconds
   *
   * @return {Number}                 The offset in seconds
   */
  toSeconds() {
    UtcOffset._validate(this);
    return this.factor * (this.seconds + 60 * this.minutes + 3600 * this.hours);
  }

  /**
   * Compare this utc offset with another one.
   *
   * @param {UtcOffset} other             The other offset to compare with
   * @return {Number}                     -1, 0 or 1 for less/equal/greater
   */
  compare(other) {
    let a = this.toSeconds();
    let b = other.toSeconds();
    return (a > b) - (b > a);
  }

  static _validate(value) {
    for (const [key, max] of [["hours", 23], ["minutes", 59], ["seconds", 59]]) {
      if (!Number.isInteger(value[key]) || value[key] < 0 || value[key] > max || Object.is(value[key], -0)) {
        throw new RangeError("Invalid UTC offset " + key);
      }
    }
    if ((value.factor !== 1 && value.factor !== -1) ||
        (value.factor === -1 && value.hours === 0 && value.minutes === 0 && value.seconds === 0)) {
      throw new RangeError("Invalid UTC offset sign or negative zero");
    }
  }

  _normalize() {
    // RFC 5545 offsets do not wrap at modern civil-zone limits.
    UtcOffset._validate(this);
  }

  /**
   * The iCalendar string representation of this utc-offset.
   * @return {String}
   */
  toICALString() {
    return design.icalendar.value['utc-offset'].toICAL(this.toString());
  }

  /**
   * The string representation of this utc-offset.
   * @return {String}
   */
  toString() {
    this.toSeconds();
    return (this.factor == 1 ? "+" : "-") + pad2(this.hours) + ':' + pad2(this.minutes) +
      (this.seconds ? ':' + pad2(this.seconds) : '');
  }
}
export default UtcOffset;
