"""Explicit CalDAV scheduling discovery. No invitations or event mutations.

An outbox VFREEBUSY request may be forwarded by the calendar provider. This
module never guesses principal paths, follows redirects or retries a POST.
"""
import importlib.util
import http.client
import re
import ssl
import json
import sys
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import urljoin, urlsplit, unquote, quote
from xml.etree import ElementTree as XML
from xml.sax.saxutils import escape

_spec = importlib.util.spec_from_file_location('outlook_dav_core', Path(__file__).with_name('Outlook-DAV.py'))
core = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(core)
D = 'DAV:'
C = 'urn:ietf:params:xml:ns:caldav'
MAX_BYTES = 500_000


class BusyError(Exception):
    pass


def tag(namespace, name):
    return '{' + namespace + '}' + name


def safe_target(base, href):
    if not isinstance(href, str) or not href.strip() or href != href.strip():
        raise BusyError('unsupported')
    target = urljoin(base, href)
    try:
        before, after = core.collection_url(base), core.collection_url(target)
    except core.DavError as error:
        raise BusyError('unsupported') from error
    if (before.hostname.lower(), before.port or 443) != (after.hostname.lower(), after.port or 443):
        raise BusyError('origin')
    return target


def xml(payload, expected):
    if not isinstance(payload, bytes) or len(payload) > MAX_BYTES:
        raise BusyError('limit')
    try:
        text = payload.decode('utf-8-sig')
        if '\x00' in text or re.search(r'<!\s*(?:DOCTYPE|ENTITY)', text, re.I):
            raise BusyError('response')
        root = XML.fromstring(text)
    except (UnicodeError, XML.ParseError) as error:
        raise BusyError('response') from error
    if root.tag != expected:
        raise BusyError('response')
    count = 0
    stack = [(root, 0)]
    while stack:
        node, depth = stack.pop()
        count += 1
        if count > 10_000 or depth > 20:
            raise BusyError('limit')
        stack.extend((child, depth + 1) for child in node)
    return root


def transport(config, target, method, body=None, connect=http.client.HTTPSConnection):
    """One fixed same-origin request, bounded bytes, TLS, no redirects/retry."""
    safe_target(config['url'], target)
    parsed = core.collection_url(target)
    authorization = core.credentials(config)
    connection = connect(parsed.hostname, parsed.port or 443, timeout=8, context=ssl.create_default_context())
    try:
        headers = {'Authorization': authorization, 'Accept-Encoding': 'identity', 'Accept': 'application/xml'}
        if method == 'PROPFIND':
            headers['Depth'] = '0'
        if body is not None:
            headers['Content-Type'] = ('text/calendar' if method == 'POST' else 'application/xml') + '; charset=utf-8'
        connection.request(method, parsed.path or '/', body=body.encode('utf-8') if body is not None else None, headers=headers)
        response = connection.getresponse()
        status = response.status
        if status in (401, 403):
            raise BusyError('auth' if status == 401 else 'privilege')
        if 300 <= status <= 399:
            raise BusyError('redirect')
        if status == 429:
            raise BusyError('rate')
        if (method == 'PROPFIND' and status != 207) or (method == 'OPTIONS' and status not in (200, 204)):
            raise BusyError('unsupported')
        if method == 'POST' and status not in (200, 204):
            raise BusyError('unknown')
        content_encoding = response.getheader('Content-Encoding', 'identity').lower()
        if content_encoding not in ('', 'identity'):
            raise BusyError('response')
        length = response.getheader('Content-Length')
        if length is not None and (not re.fullmatch(r'\d+', length) or int(length) > MAX_BYTES):
            raise BusyError('limit')
        payload = response.read(MAX_BYTES + 1)
        if len(payload) > MAX_BYTES:
            raise BusyError('limit')
        if length is not None and len(payload) != int(length):
            raise BusyError('response')
        return {'status': status, 'dav': response.getheader('DAV', ''),
                'allow': response.getheader('Allow', ''), 'body': payload}
    except ssl.SSLError as error:
        raise BusyError('certificate') from error
    except (OSError, http.client.HTTPException) as error:
        raise BusyError('unknown' if method == 'POST' else 'connection') from error
    finally:
        connection.close()


def properties(config, target, names, request):
    declarations = ''.join('<p%d:%s xmlns:p%d="%s"/>' % (i, name, i, ns)
                           for i, (ns, name) in enumerate(names))
    body = '<?xml version="1.0" encoding="UTF-8"?><d:propfind xmlns:d="DAV:"><d:prop>' + declarations + '</d:prop></d:propfind>'
    root = xml(request(config, target, 'PROPFIND', body)['body'], tag(D, 'multistatus'))
    matched = []
    for row in root:
        if row.tag != tag(D, 'response'):
            continue
        hrefs = row.findall(tag(D, 'href'))
        if len(hrefs) != 1:
            raise BusyError('response')
        if safe_target(target, hrefs[0].text or '').rstrip('/') == target.rstrip('/'):
            matched.append(row)
    if len(matched) != 1:
        raise BusyError('response')
    result = {}
    for block in matched[0].findall(tag(D, 'propstat')):
        statuses = block.findall(tag(D, 'status'))
        props = block.findall(tag(D, 'prop'))
        if len(statuses) != 1 or len(props) != 1:
            raise BusyError('response')
        status = statuses[0].text or ''
        if not re.fullmatch(r'HTTP/\d(?:\.\d)?\s+2\d\d(?:\s+[^\r\n]*)?', status):
            continue
        for prop in props[0]:
            if prop.tag in result:
                raise BusyError('response')
            result[prop.tag] = prop
    return result


def one_href(properties_map, name, base):
    prop = properties_map.get(name)
    hrefs = [] if prop is None else prop.findall(tag(D, 'href'))
    if len(hrefs) != 1:
        raise BusyError('unsupported')
    return safe_target(base, hrefs[0].text or '')


def mail_address(value):
    if not isinstance(value, str) or not value.lower().startswith('mailto:') or len(value) > 1000:
        raise BusyError('address')
    if re.search(r'%(?![0-9a-fA-F]{2})', value):
        raise BusyError('address')
    try:
        address = unquote(value[7:], encoding='utf-8', errors='strict')
    except UnicodeError as error:
        raise BusyError('address') from error
    if not re.fullmatch(r"[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?", address) or len(address) > 254:
        raise BusyError('address')
    local, domain = address.rsplit('@', 1)
    if local.startswith('.') or local.endswith('.') or '..' in local or any(not part or len(part) > 63 or part.startswith('-') or part.endswith('-') for part in domain.split('.')):
        raise BusyError('address')
    return local + '@' + domain.lower()


def discover(config, request=transport):
    if config.get('kind') != 'caldav':
        raise BusyError('settings')
    core.collection_url(config['url'])
    core.credentials(config)
    initial = properties(config, config['url'], [(D, 'current-user-principal')], request)
    principal = one_href(initial, tag(D, 'current-user-principal'), config['url'])
    props = properties(config, principal, [(C, 'schedule-outbox-URL'), (C, 'calendar-user-address-set')], request)
    outbox = one_href(props, tag(C, 'schedule-outbox-URL'), principal)
    own_path = unquote(urlsplit(config['url']).path).rstrip('/')
    out_path = unquote(urlsplit(outbox).path).rstrip('/')
    if out_path == own_path or out_path.startswith(own_path + '/'):
        raise BusyError('unsupported')
    addresses_prop = props.get(tag(C, 'calendar-user-address-set'))
    if addresses_prop is None:
        raise BusyError('unsupported')
    addresses = []
    for href in addresses_prop.findall(tag(D, 'href')):
        if (href.text or '').lower().startswith('mailto:'):
            try:
                address = mail_address(href.text)
            except BusyError:
                continue
            if address not in addresses:
                addresses.append(address)
    if not addresses or len(addresses) > 20:
        raise BusyError('unsupported')
    out_props = properties(config, outbox, [(D, 'resourcetype'), (D, 'current-user-privilege-set')], request)
    resource = out_props.get(tag(D, 'resourcetype'))
    privileges = out_props.get(tag(D, 'current-user-privilege-set'))
    if resource is None or resource.find(tag(D, 'collection')) is None or resource.find(tag(C, 'schedule-outbox')) is None:
        raise BusyError('unsupported')
    effective = set() if privileges is None else {item.tag for block in privileges.findall(tag(D, 'privilege')) for item in block}
    if not effective.intersection({tag(C, 'schedule-send-freebusy'), tag(C, 'schedule-send'), tag(D, 'all')}):
        raise BusyError('privilege')
    options = request(config, outbox, 'OPTIONS')
    if 'calendar-auto-schedule' not in {token.strip() for token in options['dav'].split(',')}:
        raise BusyError('unsupported')
    if options['allow'] and 'POST' not in {token.strip().upper() for token in options['allow'].split(',')}:
        raise BusyError('unsupported')
    return {'principal': principal, 'outbox': outbox, 'organizers': addresses}


def utc(value):
    if not isinstance(value, str) or not re.fullmatch(r'\d{8}T\d{6}Z', value):
        raise BusyError('response')
    try:
        return datetime.strptime(value, '%Y%m%dT%H%M%SZ').replace(tzinfo=timezone.utc)
    except ValueError as error:
        raise BusyError('response') from error


def iso(value):
    return value.isoformat(timespec='seconds').replace('+00:00', 'Z')


def instant(value):
    if not isinstance(value, str) or not re.fullmatch(r'\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ', value):
        raise BusyError('settings')
    try:
        return datetime.strptime(value, '%Y-%m-%dT%H:%M:%SZ').replace(tzinfo=timezone.utc)
    except ValueError as error:
        raise BusyError('settings') from error


def property_parts(line):
    """Split parameter delimiters only outside quoted RFC5545 parameters."""
    quoted = False
    colon = None
    for i, character in enumerate(line):
        if character == '"':
            quoted = not quoted
        elif character == ':' and not quoted:
            colon = i
            break
    if colon is None or quoted:
        raise BusyError('response')
    header, value = line[:colon], line[colon + 1:]
    parts = []
    start, quoted = 0, False
    for i, character in enumerate(header):
        if character == '"':
            quoted = not quoted
        elif character == ';' and not quoted:
            parts.append(header[start:i])
            start = i + 1
    parts.append(header[start:])
    name = parts.pop(0).upper()
    if not re.fullmatch(r'[A-Z0-9-]+', name):
        raise BusyError('response')
    params = {}
    for part in parts:
        if '=' not in part:
            raise BusyError('response')
        key, content = part.split('=', 1)
        key = key.upper()
        if not re.fullmatch(r'[A-Z0-9-]+', key) or key in params or not content:
            raise BusyError('response')
        if content.startswith('"'):
            if not content.endswith('"') or '"' in content[1:-1]:
                raise BusyError('response')
            content = content[1:-1]
        elif '"' in content:
            raise BusyError('response')
        params[key] = content
    return name, params, value


def duration(value):
    match = re.fullmatch(r'P(?:(\d+)W|(?:(\d+)D)?(?:T(?:(\d+)H)?(?:(\d+)M)?(?:(\d+)S)?)?)', value)
    if not match or not any(match.groups()):
        raise BusyError('response')
    amounts = [int(part or 0) for part in match.groups()]
    if any(part > 10_000_000 for part in amounts):
        raise BusyError('limit')
    result = timedelta(weeks=amounts[0], days=amounts[1], hours=amounts[2], minutes=amounts[3], seconds=amounts[4])
    if result <= timedelta(0) or result > timedelta(days=366):
        raise BusyError('response')
    return result


def calendar_reply(text, uid, organizer, recipient, start, end):
    if not isinstance(text, str) or len(text.encode('utf-8')) > MAX_BYTES or re.search(r'[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]', text):
        raise BusyError('response')
    # XML normalizes CRLF to LF, so accept either but never a bare CR.
    lines = text.replace('\r\n', '\n').split('\n')
    unfolded = []
    if len(lines) > 10_000:
        raise BusyError('limit')
    for line in lines:
        if '\r' in line or len(line) > 16_384:
            raise BusyError('response')
        if line.startswith((' ', '\t')):
            if not unfolded:
                raise BusyError('response')
            unfolded[-1] += line[1:]
            if len(unfolded[-1]) > 32_768:
                raise BusyError('limit')
        elif line:
            unfolded.append(line)
    stack, outer, fields, periods = [], {}, {}, []
    period_count = 0
    seen_calendar = seen_freebusy = False
    for line in unfolded:
        name, params, value = property_parts(line)
        if name == 'BEGIN':
            if params or (value == 'VCALENDAR' and (stack or seen_calendar)) or (value == 'VFREEBUSY' and (stack != ['VCALENDAR'] or seen_freebusy)):
                raise BusyError('response')
            if value not in ('VCALENDAR', 'VFREEBUSY'):
                raise BusyError('response')
            if value == 'VCALENDAR':
                seen_calendar = True
            else:
                seen_freebusy = True
            stack.append(value)
            continue
        if name == 'END':
            if params or not stack or stack.pop() != value:
                raise BusyError('response')
            continue
        if not stack:
            raise BusyError('response')
        if stack == ['VCALENDAR']:
            if name in ('METHOD', 'VERSION'):
                if name in outer or params:
                    raise BusyError('response')
                outer[name] = value
            continue
        if stack != ['VCALENDAR', 'VFREEBUSY']:
            raise BusyError('response')
        if name == 'FREEBUSY':
            if any(key not in ('FBTYPE', 'VALUE') for key in params) or params.get('VALUE', 'PERIOD').upper() != 'PERIOD':
                raise BusyError('response')
            kind = params.get('FBTYPE', 'BUSY').upper()
            if kind not in ('FREE', 'BUSY', 'BUSY-TENTATIVE', 'BUSY-UNAVAILABLE'):
                raise BusyError('response')
            for period in value.split(','):
                period_count += 1
                if period.count('/') != 1 or period_count > 2000:
                    raise BusyError('limit')
                first, second = period.split('/')
                left = utc(first)
                right = left + duration(second) if second.startswith('P') else utc(second)
                if right <= left or left < start or right > end:
                    raise BusyError('response')
                if kind != 'FREE':
                    periods.append({'start': iso(left), 'end': iso(right)})
            continue
        if name in ('UID', 'DTSTAMP', 'DTSTART', 'DTEND', 'ORGANIZER', 'ATTENDEE', 'REQUEST-STATUS'):
            if name in fields:
                raise BusyError('response')
            fields[name] = (params, value)
    if stack or not seen_calendar or not seen_freebusy or outer != {'VERSION': '2.0', 'METHOD': 'REPLY'}:
        raise BusyError('response')
    for name in ('UID', 'DTSTAMP', 'DTSTART', 'DTEND', 'ORGANIZER', 'ATTENDEE'):
        if name not in fields:
            raise BusyError('response')
    if fields['UID'] != ({}, uid) or fields['DTSTAMP'][0] or fields['DTSTART'][0] or fields['DTEND'][0]:
        raise BusyError('response')
    utc(fields['DTSTAMP'][1])
    if utc(fields['DTSTART'][1]) != start or utc(fields['DTEND'][1]) != end:
        raise BusyError('coverage')
    for field, expected in [('ORGANIZER', organizer), ('ATTENDEE', recipient)]:
        params, address = fields[field]
        if 'SENT-BY' in params or params.get('CUTYPE', 'INDIVIDUAL').upper() not in ('INDIVIDUAL', 'RESOURCE', 'ROOM') or mail_address(address).casefold() != expected.casefold():
            raise BusyError('response')
    if 'REQUEST-STATUS' in fields and (fields['REQUEST-STATUS'][0] or fields['REQUEST-STATUS'][1].split(';')[0] != '2.0'):
        raise BusyError('unknown')
    return periods


def schedule_reply(payload, uid, organizer, recipients, start, end):
    unknown = lambda address: {'id': address, 'status': 'unknown', 'busy': []}
    result = {address.casefold(): unknown(address) for address in recipients}
    root = xml(payload, tag(C, 'schedule-response'))
    seen = set()
    rows = root.findall(tag(C, 'response'))
    if len(rows) > 100:
        raise BusyError('limit')
    total = 0
    for row in rows:
        receiver = row.findall(tag(C, 'recipient'))
        if len(receiver) != 1 or len(receiver[0]) != 1 or receiver[0][0].tag != tag(D, 'href'):
            continue
        try:
            address = mail_address(receiver[0][0].text).casefold()
        except BusyError:
            continue
        if address not in result:
            continue
        if address in seen:
            result[address] = unknown(result[address]['id'])
            continue
        seen.add(address)
        statuses = row.findall(tag(C, 'request-status'))
        data = row.findall(tag(C, 'calendar-data'))
        if len(statuses) != 1 or (statuses[0].text or '').split(';')[0] != '2.0' or len(data) != 1 or len(data[0]):
            continue
        try:
            periods = calendar_reply(data[0].text, uid, organizer, result[address]['id'], start, end)
        except (BusyError, UnicodeError, OverflowError):
            continue
        total += len(periods)
        if total > 4000:
            raise BusyError('limit')
        result[address] = {'id': result[address]['id'], 'status': 'known', 'busy': periods}
    return list(result.values())


def query(config, input_data, request=transport):
    # All of this input is server-private, derived from a current discovery receipt.
    outbox = safe_target(config['url'], input_data['outbox'])
    organizer = mail_address('mailto:' + input_data['organizer'])
    start, end = instant(input_data['start']), instant(input_data['end'])
    if not start < end or end - start > timedelta(days=31):
        raise BusyError('settings')
    recipients = input_data['attendees']
    if not isinstance(recipients, list) or not 1 <= len(recipients) <= 50:
        raise BusyError('settings')
    recipients = [mail_address('mailto:' + value) for value in recipients]
    if len({address.casefold() for address in recipients}) != len(recipients):
        raise BusyError('settings')
    uid = str(uuid.uuid4()) + '@outlook.local'
    lines = ['BEGIN:VCALENDAR', 'VERSION:2.0', 'PRODID:-//Outlook Local//Verfuegbarkeit//DE', 'METHOD:REQUEST', 'BEGIN:VFREEBUSY', 'UID:' + uid,
             'DTSTAMP:' + datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ'), 'DTSTART:' + start.strftime('%Y%m%dT%H%M%SZ'), 'DTEND:' + end.strftime('%Y%m%dT%H%M%SZ'),
             'ORGANIZER:mailto:' + quote(organizer, safe='@')]
    lines += ['ATTENDEE:mailto:' + quote(value, safe='@') for value in recipients]
    lines += ['END:VFREEBUSY', 'END:VCALENDAR']
    folded = []
    for line in lines:
        while len(line) > 74:
            folded.append(line[:74])
            line = ' ' + line[74:]
        folded.append(line)
    response = request(config, outbox, 'POST', '\r\n'.join(folded) + '\r\n')
    if response['status'] == 204:
        return {'attendees': [{'id': address, 'status': 'unknown', 'busy': []} for address in recipients]}
    return {'attendees': schedule_reply(response['body'], uid, organizer, recipients, start, end)}


if __name__ == '__main__':
    try:
        raw = sys.stdin.buffer.read(20_001)
        if len(raw) > 20_000:
            raise BusyError('limit')
        value = json.loads(raw.decode('utf-8'))
        action = value['action']
        result = discover(value['config']) if action == 'discover' else query(value['config'], value['query']) if action == 'query' else None
        if result is None:
            raise BusyError('settings')
        print(json.dumps({'ok': True, **result}, ensure_ascii=True))
    except Exception as error:
        # Never serialize credential-bearing exceptions or provider data.
        code = str(error) if isinstance(error, BusyError) else 'settings' if isinstance(error, (KeyError, ValueError, TypeError, core.DavError)) else 'connection'
        print(json.dumps({'ok': False, 'code': code}))
