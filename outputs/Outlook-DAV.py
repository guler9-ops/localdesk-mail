"""Read-only transport for manually configured HTTPS DAV collections."""

import base64
import http.client
import json
import re
import ssl
import sys
from contextlib import contextmanager
from datetime import datetime
from urllib.parse import unquote, urljoin, urlsplit
from xml.sax.saxutils import escape
from xml.etree import ElementTree as XML


DAV = 'DAV:'
CALENDAR = 'urn:ietf:params:xml:ns:caldav'
CONTACTS = 'urn:ietf:params:xml:ns:carddav'
COLLECTIONS = {'caldav': (CALENDAR, 'calendar', 'calendar-data'),
               'carddav': (CONTACTS, 'addressbook', 'address-data')}
MAX_RESPONSE = 4_000_000
MAX_RESOURCE = 500_000
MAX_RESOURCES = 500
MAX_MULTIGET = 50


class DavError(Exception):
    pass


class ConfirmOrigin(DavError):
    def __init__(self, url):
        super().__init__('confirmation_required')
        self.url = url


def element(namespace, name):
    return '{' + namespace + '}' + name


def collection_url(value):
    if not isinstance(value, str) or not value.isascii() or len(value) > 2048 or re.search(r'[\x00-\x20\x7f\\]', value):
        raise DavError('settings')
    try:
        url = urlsplit(value)
        port = url.port
    except ValueError as error:
        raise DavError('settings') from error
    if (url.scheme != 'https' or not url.hostname or url.username is not None or url.password is not None
            or port == 0 or url.query or url.fragment):
        raise DavError('settings')
    return url


def credentials(config):
    username, password = config.get('username'), config.get('password')
    if any(not isinstance(value, str) or not value or len(value) > 2048
           or re.search(r'[\x00-\x1f\x7f]', value) for value in (username, password)) or ':' in username:
        raise DavError('settings')
    try:
        return 'Basic ' + base64.b64encode((username+':'+password).encode('utf-8')).decode('ascii')
    except UnicodeError as error:
        raise DavError('settings') from error


def parse_xml(payload, root_name='multistatus'):
    try:
        # Decode first to exclude alternate-encoding DTD/entity declarations.
        text = payload.decode('utf-8-sig')
        if '\x00' in text or '<!DOCTYPE' in text or '<!ENTITY' in text:
            raise DavError('invalid_xml')
        root = XML.fromstring(text)
    except (UnicodeError, XML.ParseError) as error:
        raise DavError('invalid_xml') from error
    if root.tag != element(DAV, root_name):
        raise DavError('invalid_xml')
    return root


def response_xml(response, root_name='multistatus'):
    payload = response.read(MAX_RESPONSE + 1)
    if len(payload) > MAX_RESPONSE:
        raise DavError('limit')
    return parse_xml(payload, root_name)


def has_result_limit(error):
    return error is not None and error.find(element(DAV, 'number-of-matches-within-limits')) is not None


def request(url, authorization, method, depth, body, connect, *, probe=False, discovery_redirect=False,
            sync_report=False, allow_missing=False):
    connection = connect(url.hostname, url.port or 443, timeout=8, context=ssl.create_default_context())
    try:
        headers = {'Accept': 'application/xml', 'Accept-Encoding': 'identity'}
        if authorization:
            headers['Authorization'] = authorization
        if depth is not None:
            headers['Depth'] = str(depth)
        if body is not None:
            headers['Content-Type'] = 'application/xml; charset=utf-8'
        connection.request(method, url.path or '/', body=body.encode('utf-8') if body is not None else None,
                           headers=headers)
        response = connection.getresponse()
        if probe:
            return response.status, response.getheader('Location')
        if allow_missing and response.status in (404, 410):
            return None
        if discovery_redirect and response.status in (301, 302, 303, 307, 308):
            return response.status, response.getheader('Location')
        if 300 <= response.status < 400:
            raise DavError('redirect')
        if response.status == 507:
            raise DavError('limit')
        if sync_report and response.status in (405, 501):
            raise DavError('unsupported')
        if response.status == 403:
            try:
                error = response_xml(response, 'error')
            except DavError as failure:
                if str(failure) != 'invalid_xml':
                    raise
            else:
                if has_result_limit(error):
                    raise DavError('limit')
                if sync_report and error.find(element(DAV, 'valid-sync-token')) is not None:
                    raise DavError('token_invalid')
                if sync_report and error.find(element(DAV, 'supported-report')) is not None:
                    raise DavError('unsupported')
        if response.status in (401, 403):
            raise DavError('auth')
        if response.status != 207:
            raise DavError('response')
        return response_xml(response)
    except ssl.SSLCertVerificationError as error:
        raise DavError('certificate') from error
    except (OSError, http.client.HTTPException) as error:
        raise DavError('connection') from error
    finally:
        connection.close()


def status_code(row):
    match = re.match(r'^HTTP/\d(?:\.\d)? (\d{3})(?: |$)', row.findtext(element(DAV, 'status'), ''))
    return int(match[1]) if match else 0


def successful_properties(row):
    for property_status in row.findall(element(DAV, 'propstat')):
        if not 200 <= status_code(property_status) < 300:
            continue
        properties = property_status.find(element(DAV, 'prop'))
        if properties is not None:
            yield from properties


def response_href(url, row):
    href = row.findtext(element(DAV, 'href'), '')
    try:
        target = collection_url(urljoin(url.geturl(), href))
        if href and target.hostname == url.hostname and (target.port or 443) == (url.port or 443):
            return target.path or '/'
    except (DavError, ValueError):
        pass
    return None


def collection_info(root, url, namespace, collection_type):
    path = unquote(url.path or '/').rstrip('/')
    for row in root.findall(element(DAV, 'response')):
        href = response_href(url, row)
        if href is None or unquote(href).rstrip('/') != path:
            continue
        props = {node.tag: node for node in successful_properties(row)}
        types = props.get(element(DAV, 'resourcetype'))
        if types is not None and types.find(element(namespace, collection_type)) is not None:
            name = props.get(element(DAV, 'displayname'))
            return {'name': (name.text or '')[:300] if name is not None else ''}
    raise DavError('collection_type')


def calendar_window(start, end):
    try:
        if any(not isinstance(value, str) or not re.fullmatch(r'\d{8}T\d{6}Z', value) for value in (start, end)):
            raise ValueError()
        first, last = (datetime.strptime(value, '%Y%m%dT%H%M%SZ') for value in (start, end))
        if last <= first or (last-first).total_seconds() > 366 * 86400:
            raise ValueError()
    except ValueError as error:
        raise DavError('window') from error
    return '<c:time-range start="' + start + '" end="' + end + '"/>'


def query_xml(kind, namespace, data_name, start, end):
    prefix = '<c:' + ('calendar' if kind == 'caldav' else 'addressbook') + '-query'
    props = (' xmlns:d="DAV:" xmlns:c="' + namespace + '"><d:prop><d:getetag/><c:'
             + data_name + '/></d:prop>')
    if kind == 'carddav':
        return prefix + props + '<c:filter/></c:addressbook-query>'
    calendar_filter = ('<c:filter><c:comp-filter name="VCALENDAR"><c:comp-filter name="VEVENT">'
                       + calendar_window(start, end) + '</c:comp-filter></c:comp-filter></c:filter>')
    return prefix + props + calendar_filter + '</c:calendar-query>'


def collection_records(root, url, namespace, data_name):
    records = []
    paths = set()
    directory = (url.path or '/').rstrip('/') + '/'
    incomplete = False
    for row in root.findall(element(DAV, 'response')):
        href = response_href(url, row)
        if href is None:
            continue
        if href.rstrip('/') == directory.rstrip('/'):
            status = status_code(row)
            if status == 507 or has_result_limit(row.find(element(DAV, 'error'))):
                raise DavError('limit')
            incomplete |= status >= 400
            continue
        if not href.startswith(directory) or href in paths:
            continue
        relative_path = unquote(href[len(directory):])
        if '/' in relative_path or '\\' in relative_path or relative_path in ('.', '..'):
            continue
        props = {node.tag: node for node in successful_properties(row)}
        payload = props.get(element(namespace, data_name))
        if payload is None or not payload.text or len(payload):
            incomplete = True
            continue
        if len(payload.text.encode('utf-8')) > MAX_RESOURCE or len(records) >= MAX_RESOURCES:
            raise DavError('limit')
        etag = props.get(element(DAV, 'getetag'))
        paths.add(href)
        records.append({'href': href, 'etag': (etag.text or '')[:256] if etag is not None else '',
                        'data': payload.text})
    if incomplete:
        raise DavError('partial')
    return records


def authority(url):
    return url.hostname, url.port or 443


def discovery_target(url, value):
    if not isinstance(value, str) or not value or len(value) > 2048 or re.search(r'[\x00-\x20\x7f\\]', value):
        raise DavError('redirect')
    try:
        target = collection_url(urljoin(url.geturl(), value))
    except (DavError, ValueError) as error:
        raise DavError('redirect') from error
    if authority(target) != authority(url):
        raise ConfirmOrigin(target.geturl())
    return target


def initial_context(url, kind, authorization, connect):
    if url.path not in ('', '/', '/.well-known/'+kind):
        return url
    target = url._replace(path='/.well-known/'+kind)
    status, location = request(target, None, 'GET', None, None, connect, probe=True)
    if status == 401:
        status, location = request(target, authorization, 'GET', None, None, connect, probe=True)
    if status in (301, 302, 303, 307, 308):
        # Only discovery follows redirects. The first one commonly points at
        # a DAV path that does not implement GET, so switch to PROPFIND there.
        redirected = discovery_target(target, location)
        if redirected.path.rstrip('/') == target.path:
            raise DavError('redirect')
        return redirected
    if status in (200, 204, 404, 405):
        return url._replace(path='/')
    if status in (401, 403):
        raise DavError('auth')
    if 300 <= status < 400:
        raise DavError('redirect')
    raise DavError('response')


def discovery_propfind(url, auth, depth, fields, connect):
    body = ('<d:propfind xmlns:d="DAV:" xmlns:c="' + CALENDAR + '" xmlns:a="' + CONTACTS +
            '"><d:prop>' + ''.join('<'+field+'/>' for field in fields) + '</d:prop></d:propfind>')
    seen = set()
    for _ in range(3):
        if url.geturl() in seen:
            raise DavError('redirect')
        seen.add(url.geturl())
        # Repeat the DAV method after a validated Discovery redirect, including
        # after a 303. An HTML GET response would not contain DAV properties.
        root = request(url, auth, 'PROPFIND', depth, body, connect, discovery_redirect=True)
        if isinstance(root, tuple):
            _, location = root
            url = discovery_target(url, location)
            continue
        return url, root
    raise DavError('redirect')


def properties_for(root, url):
    path = unquote(url.path or '/').rstrip('/')
    for row in root.findall(element(DAV, 'response')):
        href = response_href(url, row)
        if href is not None and unquote(href).rstrip('/') == path:
            return {node.tag: node for node in successful_properties(row)}
    return {}


def display_collection(url, properties):
    name = properties.get(element(DAV, 'displayname'))
    if name is not None and name.text and name.text.strip():
        return name.text.strip()[:300]
    return (unquote(url.path.rstrip('/').rsplit('/', 1)[-1]) or url.hostname)[:300]


def collection_type_matches(properties, namespace, collection_type):
    types = properties.get(element(DAV, 'resourcetype'))
    return types is not None and types.find(element(namespace, collection_type)) is not None


def search_home(url, authorization, namespace, collection_type, connect):
    url, root = discovery_propfind(url, authorization, 1, ('d:resourcetype', 'd:displayname'), connect)
    directory = unquote(url.path or '/').rstrip('/') + '/'
    home = directory.rstrip('/')
    for row in root.findall(element(DAV, 'response')):
        href = response_href(url, row)
        if href is None:
            continue
        decoded = unquote(href).rstrip('/')
        if decoded != home and (not decoded.startswith(directory) or '/' in decoded[len(directory):]):
            continue
        if decoded[len(directory):] in ('.', '..'):
            continue
        status = status_code(row)
        if status == 507 or has_result_limit(row.find(element(DAV, 'error'))):
            raise DavError('limit')
        properties = {node.tag: node for node in successful_properties(row)}
        if status >= 400 or element(DAV, 'resourcetype') not in properties:
            raise DavError('partial')
        if collection_type_matches(properties, namespace, collection_type):
            target = url._replace(path=href)
            yield {'url': target.geturl(), 'name': display_collection(target, properties)}


def discover(url, kind, authorization, namespace, collection_type, connect, direct_context=False):
    context = url if direct_context else initial_context(url, kind, authorization, connect)
    context, root = discovery_propfind(
        context, authorization, 0, ('d:current-user-principal', 'd:resourcetype', 'd:displayname'), connect)
    properties = properties_for(root, context)
    if collection_type_matches(properties, namespace, collection_type):
        return [{'url': context.geturl(), 'name': display_collection(context, properties)}]
    principal = properties.get(element(DAV, 'current-user-principal'))
    if principal is not None and principal.find(element(DAV, 'unauthenticated')) is not None:
        raise DavError('auth')
    if principal is None or not principal.findtext(element(DAV, 'href')):
        raise DavError('collection_type')
    principal_url = discovery_target(context, principal.findtext(element(DAV, 'href')))
    home_name, qualified_home = ('calendar-home-set', 'c:calendar-home-set') if kind == 'caldav' else (
        'addressbook-home-set', 'a:addressbook-home-set')
    principal_url, root = discovery_propfind(principal_url, authorization, 0, (qualified_home,), connect)
    homes = properties_for(root, principal_url).get(element(namespace, home_name))
    if homes is None:
        raise DavError('collection_type')
    home_urls = {}
    for href in homes.findall(element(DAV, 'href')):
        target = discovery_target(principal_url, href.text)
        home_urls.setdefault(unquote(target.path or '/').rstrip('/'), target)
        if len(home_urls) > 4:
            raise DavError('limit')
    collections = {}
    for home in home_urls.values():
        for collection in search_home(home, authorization, namespace, collection_type, connect):
            target = urlsplit(collection['url'])
            key = (authority(target), unquote(target.path).rstrip('/'))
            collections.setdefault(key, collection)
            if len(collections) > 100:
                raise DavError('limit')
    if not collections:
        raise DavError('collection_type')
    return list(collections.values())


def member_responses(root, url):
    collection_path = canonical_path(url.path or '/').rstrip('/')
    seen = set()
    for row in root.findall(element(DAV, 'response')):
        href = response_href(url, row)
        if href is None:
            raise DavError('partial')
        canonical = canonical_path(href).rstrip('/')
        is_collection = canonical == collection_path
        if not is_collection:
            canonical = multiget_member_key(url, href.rstrip('/'))
            if canonical is None:
                raise DavError('partial')
        if canonical in seen:
            raise DavError('partial')
        seen.add(canonical)
        if len(seen) > MAX_RESOURCES + 1:
            raise DavError('limit')
        yield canonical, row, is_collection


def sync_cursor(value):
    return (isinstance(value, str) and 0 < len(value) <= 4096 and
            not re.search(r'[\x00-\x20\x7f]', value))


def object_metadata(row):
    properties = {node.tag: node for node in successful_properties(row)}
    etag = properties.get(element(DAV, 'getetag'))
    value = etag.text if etag is not None and etag.text else ''
    if not valid_etag(value):
        raise DavError('partial')
    return properties, value


def sync_collection(url, authorization, token, connect):
    if token is not None and not sync_cursor(token):
        raise DavError('settings')
    body = ('<d:sync-collection xmlns:d="DAV:"><d:sync-token>' + escape(token or '') +
            '</d:sync-token><d:sync-level>1</d:sync-level><d:limit><d:nresults>' + str(MAX_RESOURCES) +
            '</d:nresults></d:limit><d:prop><d:getetag/><d:resourcetype/></d:prop></d:sync-collection>')
    root = request(url, authorization, 'REPORT', 0, body, connect, sync_report=True)
    token_elements = root.findall(element(DAV, 'sync-token'))
    if len(token_elements) != 1 or len(token_elements[0]) or not sync_cursor(token_elements[0].text):
        raise DavError('partial')
    next_token = token_elements[0].text
    complete = True
    changes = []
    for href, row, is_collection in member_responses(root, url):
        status = status_code(row)
        if is_collection:
            if status == 507:
                complete = False
            elif status and not 200 <= status < 300:
                raise DavError('partial')
            continue
        if status == 404:
            changes.append({'href':href,'kind':'remove'})
            continue
        if status and not 200 <= status < 300:
            raise DavError('partial')
        properties, etag = object_metadata(row)
        types = properties.get(element(DAV, 'resourcetype'))
        if types is None and not etag:
            raise DavError('partial')
        if types is not None and types.find(element(DAV, 'collection')) is not None:
            continue
        changes.append({'href':href,'kind':'upsert','etag':etag})
    if (not complete or changes) and next_token == token:
        raise DavError('partial')
    if len(changes) > MAX_RESOURCES:
        raise DavError('limit')
    return {'token':next_token,'complete':complete,'changes':changes}


def collection_inventory(url, authorization, namespace, collection_type, connect):
    body = ('<d:propfind xmlns:d="DAV:"><d:prop><d:resourcetype/><d:getetag/>'
            '</d:prop></d:propfind>')
    root = request(url, authorization, 'PROPFIND', 1, body, connect)
    verified = False
    resources = []
    for href, row, is_collection in member_responses(root, url):
        status = status_code(row)
        if status == 507 or has_result_limit(row.find(element(DAV, 'error'))):
            raise DavError('limit')
        if status and not 200 <= status < 300:
            raise DavError('partial')
        properties, etag = object_metadata(row)
        types = properties.get(element(DAV, 'resourcetype'))
        if types is None:
            raise DavError('partial')
        if is_collection:
            verified = collection_type_matches(properties, namespace, collection_type)
        elif types.find(element(DAV, 'collection')) is None:
            resources.append({'href':href,'etag':etag})
    if not verified:
        raise DavError('collection_type')
    if len(resources) > MAX_RESOURCES:
        raise DavError('limit')
    return resources


def canonical_path(path):
    def normalize_escape(match):
        octet = int(match[1], 16)
        char = chr(octet)
        return char if re.fullmatch(r'[A-Za-z0-9._~-]', char) else '%'+match[1].upper()
    return re.sub(r'%([0-9a-fA-F]{2})', normalize_escape, path)


def multiget_member_key(url, href):
    if (not isinstance(href, str) or not 0 < len(href) <= 2048 or not href.startswith('/')
            or href.startswith('//') or re.search(r"[^a-zA-Z0-9._~!$&'()*+,;=:@/%-]|%(?![a-fA-F0-9]{2})", href)):
        return None
    directory = canonical_path(url.path or '/').rstrip('/') + '/'
    canonical = canonical_path(href)
    if not canonical.startswith(directory):
        return None
    name = unquote(canonical[len(directory):])
    if not name or name in ('.', '..') or re.search(r'[/\\\x00-\x1f\x7f]', name):
        return None
    return canonical


def valid_etag(value):
    return (isinstance(value, str) and len(value) <= 256 and
            (value == '' or re.fullmatch(r'(?:W/)?"[!#-~\x80-\xff]*"', value) is not None))


def multiget(url, authorization, kind, namespace, data_name, items, connect):
    if not isinstance(items, list) or not 1 <= len(items) <= MAX_MULTIGET:
        raise DavError('settings')
    requested = {}
    for item in items:
        if not isinstance(item, dict):
            raise DavError('settings')
        href, etag = item.get('href'), item.get('etag', '')
        resource = multiget_member_key(url, href)
        if resource is None or resource in requested or not valid_etag(etag):
            raise DavError('settings')
        requested[resource] = (href, etag)
    name = 'calendar-multiget' if kind == 'caldav' else 'addressbook-multiget'
    href_nodes = ''.join('<d:href>'+escape(href)+'</d:href>' for href, _ in requested.values())
    body = ('<c:'+name+' xmlns:d="DAV:" xmlns:c="'+namespace+'"><d:prop><d:getetag/><c:'
            +data_name+'/></d:prop>'+href_nodes+'</c:'+name+'>')
    depth = None if kind == 'caldav' else 0
    root = request(url, authorization, 'REPORT', depth, body, connect)
    records = {}
    expected_root = canonical_path(url.path or '/').rstrip('/')
    for row in root.findall(element(DAV, 'response')):
        href = response_href(url, row)
        status = status_code(row)
        if href is not None and canonical_path(href).rstrip('/') == expected_root:
            if status == 507 or has_result_limit(row.find(element(DAV, 'error'))):
                raise DavError('limit')
            raise DavError('partial')
        resource = multiget_member_key(url, href)
        if resource not in requested or resource in records:
            raise DavError('partial')
        if status in (404, 410, 412):
            raise DavError('changed')
        if status == 507 or has_result_limit(row.find(element(DAV, 'error'))):
            raise DavError('limit')
        if status and not 200 <= status < 300:
            raise DavError('partial')
        properties, etag = object_metadata(row)
        expected_path, expected_etag = requested[resource]
        if not valid_etag(etag):
            raise DavError('partial')
        if expected_etag and expected_etag != etag:
            raise DavError('changed')
        payload = properties.get(element(namespace, data_name))
        if payload is None or not payload.text or len(payload):
            raise DavError('partial')
        if len(payload.text.encode('utf-8')) > MAX_RESOURCE:
            raise DavError('limit')
        records[resource] = {'href':expected_path,'etag':etag,'data':payload.text}
    if records.keys() != requested.keys():
        raise DavError('partial')
    return [records[resource] for resource in requested]


def update_payload(kind, data, expected_uid):
    if not isinstance(data, str) or not data or len(data) > MAX_RESOURCE:
        raise DavError('limit' if isinstance(data, str) and data else 'settings')
    try:
        payload = data.encode('utf-8')
    except UnicodeError as error:
        raise DavError('settings') from error
    if len(payload) > MAX_RESOURCE:
        raise DavError('limit')
    if re.search(r'[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]', data):
        raise DavError('settings')
    normalized = re.sub(r'\r\n?', '\n', data)
    unfolded = re.sub(r'\n[ \t]', '', normalized)
    lines = unfolded.rstrip('\n').split('\n')
    container = 'VCALENDAR' if kind == 'caldav' else 'VCARD'
    if len(lines) < 3 or lines[0].upper() != 'BEGIN:'+container or lines[-1].upper() != 'END:'+container:
        raise DavError('settings')
    stack, uids, versions = [], [], []
    current_uid = None
    full_name = False
    for index, line in enumerate(lines):
        prop = re.fullmatch(r'(?:[A-Za-z0-9-]+\.)?([A-Za-z0-9-]+)(?:;(?:"[^"]*"|[^:"])*)?:(.*)', line)
        if prop is None:
            raise DavError('settings')
        name, value = prop[1].upper(), prop[2]
        component = value.upper()
        if name == 'BEGIN':
            if not re.fullmatch(r'[A-Z0-9-]+', component) or (not stack and index != 0) or (stack and kind == 'carddav'):
                raise DavError('settings')
            if kind == 'caldav' and len(stack) == 1 and component not in ('VTIMEZONE', 'VEVENT'):
                raise DavError('settings')
            if len(stack) >= 8:
                raise DavError('settings')
            stack.append(component)
            if stack == ['VCALENDAR', 'VEVENT']:
                current_uid = None
            continue
        if name == 'END':
            if not stack or stack[-1] != component or (len(stack) == 1 and index != len(lines)-1):
                raise DavError('settings')
            if stack == ['VCALENDAR', 'VEVENT']:
                if current_uid is None:
                    raise DavError('settings')
                uids.append(current_uid)
            stack.pop()
            continue
        if len(stack) == 1 and name == 'VERSION':
            versions.append(value)
        if kind == 'caldav' and len(stack) == 1 and name == 'METHOD':
            raise DavError('settings')
        if kind == 'carddav' and len(stack) == 1 and name == 'FN' and value.strip():
            full_name = True
        if name == 'UID':
            if not value.strip() or len(value) > 1024:
                raise DavError('settings')
            if kind == 'carddav':
                uids.append(value)
            elif stack == ['VCALENDAR', 'VEVENT']:
                if current_uid is not None:
                    raise DavError('settings')
                current_uid = value
    allowed_versions = ['2.0'] if kind == 'caldav' else ['3.0', '4.0']
    if (stack or len(versions) != 1 or versions[0] not in allowed_versions or not uids or len(set(uids)) != 1 or
            (kind == 'carddav' and (len(uids) != 1 or not full_name)) or
            (expected_uid is not None and expected_uid != uids[0])):
        raise DavError('settings')
    return payload


@contextmanager
def mutation_response(url, method, member, body, headers, connect):
    connection = connect(url.hostname, url.port or 443, timeout=8, context=ssl.create_default_context())
    started = False
    try:
        connection.connect()
        started = True
        connection.request(method, member, body=body, headers=headers)
        yield connection.getresponse()
    except ssl.SSLCertVerificationError as error:
        raise DavError('certificate') from error
    except (OSError, http.client.HTTPException) as error:
        raise DavError('uncertain' if started else 'connection') from error
    finally:
        connection.close()


def put_resource(url, authorization, kind, member, payload, condition, connect, *, creating=False):
    content_type = 'text/calendar' if kind == 'caldav' else 'text/vcard'
    headers = {'Authorization': authorization,'Content-Type': content_type+'; charset=utf-8',**condition}
    with mutation_response(url, 'PUT', member, payload, headers, connect) as response:
        if response.status in ((201,) if creating else (200, 204)):
            updated = response.getheader('ETag')
            return updated if valid_etag(updated) and updated.startswith('"') else None
        if creating and response.status == 412:
            raise DavError('collision')
        if creating and response.status in (403, 409):
            try:
                body = response.read(16_385)
                error = parse_xml(body, 'error') if len(body) <= 16_384 else None
            except (DavError, OSError, http.client.HTTPException):
                error = None
            namespace = COLLECTIONS[kind][0]
            if error is not None and error.find(element(namespace, 'no-uid-conflict')) is not None:
                raise DavError('collision')
        if creating and response.status in (404, 410):
            raise DavError('collection_type')
        if response.status in (404, 410, 412):
            raise DavError('changed')
        if response.status in (401, 403):
            raise DavError('auth')
        if response.status == 423:
            raise DavError('locked')
        if response.status in (413, 507):
            raise DavError('limit')
        if 300 <= response.status < 400:
            raise DavError('redirect')
        if 200 <= response.status < 300 or response.status == 408 or response.status >= 500:
            raise DavError('uncertain')
        raise DavError('response')


def update_resource(url, authorization, kind, input, connect):
    href, etag = input.get('href'), input.get('etag')
    member = multiget_member_key(url, href)
    if (input.get('confirmed') is not True or member is None or not valid_etag(etag) or not etag.startswith('"')):
        raise DavError('settings')
    payload = update_payload(kind, input.get('data'), input.get('uid'))
    return put_resource(url, authorization, kind, member, payload, {'If-Match': etag}, connect)


def create_resource(url, authorization, kind, input, connect):
    uid = input.get('uid')
    if (input.get('confirmed') is not True or not isinstance(uid, str) or
            not re.fullmatch(r'urn:uuid:[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}', uid) or
            'href' in input or 'etag' in input):
        raise DavError('settings')
    payload = update_payload(kind, input.get('data'), uid)
    extension = '.ics' if kind == 'caldav' else '.vcf'
    path = (url.path or '/').rstrip('/') + '/outlook-local-' + uid.removeprefix('urn:uuid:') + extension
    member = multiget_member_key(url, path)
    if member is None:
        raise DavError('settings')
    etag = put_resource(url, authorization, kind, member, payload, {'If-None-Match': '*'}, connect, creating=True)
    return {'href':member,'etag':etag}


def verify_delete_member(url, member, authorization, etag, connect):
    target = url._replace(path=member)
    body = '<d:propfind xmlns:d="DAV:"><d:prop><d:resourcetype/><d:getetag/></d:prop></d:propfind>'
    root = request(target, authorization, 'PROPFIND', 0, body, connect, allow_missing=True)
    if root is None:
        return False
    rows = root.findall(element(DAV, 'response'))
    if len(rows) != 1 or multiget_member_key(url, response_href(target, rows[0])) != member:
        raise DavError('partial')
    row = rows[0]
    status = status_code(row)
    if status in (404, 410):
        return False
    if status == 412:
        raise DavError('changed')
    if status in (401, 403):
        raise DavError('auth')
    if status and not 200 <= status < 300:
        raise DavError('partial')
    properties, current_etag = object_metadata(row)
    resource_type = properties.get(element(DAV, 'resourcetype'))
    if resource_type is None:
        raise DavError('partial')
    # Standard leaf objects have an empty resourcetype. Any other type
    # must stay out of the single-object DELETE path.
    if len(resource_type) or (resource_type.text or '').strip():
        raise DavError('collection_type')
    if current_etag != etag:
        raise DavError('changed')
    return True


def delete_resource(url, authorization, input, connect):
    member = multiget_member_key(url, input.get('href'))
    etag = input.get('etag')
    if input.get('confirmed') is not True or member is None or not valid_etag(etag) or not etag.startswith('"'):
        raise DavError('settings')
    if not verify_delete_member(url, member, authorization, etag, connect):
        return False
    headers = {'Authorization':authorization,'If-Match':etag}
    with mutation_response(url, 'DELETE', member, None, headers, connect) as response:
        if response.status in (200, 204):
            return True
        if response.status in (404, 410):
            return False
        if response.status == 412:
            raise DavError('changed')
        if response.status in (401, 403):
            raise DavError('auth')
        if response.status == 423:
            raise DavError('locked')
        if 300 <= response.status < 400:
            raise DavError('redirect')
        if 200 <= response.status < 300 or response.status == 408 or response.status >= 500:
            raise DavError('uncertain')
        raise DavError('response')


def private_edit_access(url, authorization, input, connect):
    # This profile never infers ownership from CLASS, the configured username,
    # a successful read, or a caller-supplied permission flag.
    href, etag = input.get('href'), input.get('etag')
    member = multiget_member_key(url, href)
    if not member or not isinstance(etag, str) or not etag or etag.startswith('W/') or not valid_etag(etag):
        raise DavError('settings')
    target = url._replace(path=member)
    fields = ('current-user-principal', 'owner', 'current-user-privilege-set', 'getetag')
    body = '<d:propfind xmlns:d="DAV:"><d:prop>' + ''.join('<d:'+name+'/>' for name in fields) + '</d:prop></d:propfind>'
    def probe(location, resource):
        root = request(location, authorization, 'PROPFIND', 0, body, connect)
        rows = root.findall(element(DAV, 'response'))
        if len(rows) != 1:
            raise DavError('private_access')
        row = rows[0]
        hrefs = row.findall(element(DAV, 'href'))
        statuses = row.findall(element(DAV, 'status'))
        groups = row.findall(element(DAV, 'propstat'))
        if (len(hrefs) != 1 or len(hrefs[0]) or not hrefs[0].text or statuses or not groups
                or response_href(location, row) != (location.path or '/')):
            raise DavError('private_access')
        properties = []
        for group in groups:
            props = group.findall(element(DAV, 'prop'))
            codes = group.findall(element(DAV, 'status'))
            if (len(props) != 1 or len(codes) != 1 or len(codes[0])
                    or not re.fullmatch(r'HTTP/\d(?:\.\d)? [2-5]\d\d(?: [^\r\n]*)?', codes[0].text or '')):
                raise DavError('private_access')
            if 200 <= status_code(group) < 300:
                properties.extend(props[0])
        if any(sum(node.tag == element(DAV, name) for node in properties) != 1 for name in fields[:-1]):
            raise DavError('private_access')
        props = {node.tag: node for node in properties}
        def principal(name):
            node = props[element(DAV, name)]
            if len(node) != 1 or node[0].tag != element(DAV, 'href') or len(node[0]):
                raise DavError('private_access')
            value = node[0].text
            if not isinstance(value, str) or not value or len(value) > 2048 or re.search(r'[\x00-\x20\x7f\\]', value):
                raise DavError('private_access')
            other = collection_url(urljoin(location.geturl(), value))
            if authority(other) != authority(url):
                raise DavError('private_access')
            return other.geturl()
        current, owner = principal('current-user-principal'), principal('owner')
        if current != owner:
            raise DavError('private_access')
        privileges = props[element(DAV, 'current-user-privilege-set')]
        names = set()
        for node in privileges:
            if node.tag != element(DAV, 'privilege') or len(node) != 1 or len(node[0]):
                raise DavError('private_access')
            names.add(node[0].tag)
        required = {element(DAV, 'read')}
        if resource:
            required.add(element(DAV, 'write-content'))
        if not required <= names:
            raise DavError('private_access')
        if resource:
            tags = [node for node in properties if node.tag == element(DAV, 'getetag')]
            if len(tags) != 1 or len(tags[0]) or tags[0].text != etag:
                raise DavError('changed')
        return current
    collection_principal = probe(url, False)
    if probe(target, True) != collection_principal:
        raise DavError('private_access')
    return {'href': href, 'etag': etag, 'ownWritable': True}


def perform(input, connect=http.client.HTTPSConnection):
    try:
        config = input['config']
        kind = config.get('kind')
        if kind not in COLLECTIONS:
            raise DavError('settings')
        namespace, collection_type, data_name = COLLECTIONS[kind]
        url = collection_url(config.get('url'))
        authorization = credentials(config)
        action = input.get('action')
        if action == 'discover':
            return {'ok': True, 'collections': discover(url, kind, authorization, namespace, collection_type, connect, input.get('directContext') is True)}
        if action == 'sync-list':
            return {'ok': True, **sync_collection(url, authorization, input.get('token'), connect)}
        if action == 'inventory':
            return {'ok': True, 'complete': True,
                    'resources': collection_inventory(url, authorization, namespace, collection_type, connect)}
        if action == 'multiget':
            return {'ok': True, 'records': multiget(url, authorization, kind, namespace, data_name, input.get('items'), connect)}
        if action == 'private-edit-access':
            if kind != 'caldav':
                raise DavError('settings')
            return {'ok': True, **private_edit_access(url, authorization, input, connect)}
        if action == 'update':
            return {'ok': True, 'etag': update_resource(url, authorization, kind, input, connect)}
        if action == 'create':
            return {'ok': True, **create_resource(url, authorization, kind, input, connect)}
        if action == 'delete':
            removed = delete_resource(url, authorization, input, connect)
            return {'ok':True,'removed':removed,'alreadyRemoved':not removed}
        if action == 'verify':
            body = '<d:propfind xmlns:d="DAV:"><d:prop><d:resourcetype/><d:displayname/></d:prop></d:propfind>'
            root = request(url, authorization, 'PROPFIND', 0, body, connect)
            return {'ok': True, **collection_info(root, url, namespace, collection_type)}
        if action == 'read':
            body = query_xml(kind, namespace, data_name, input.get('start'), input.get('end'))
            root = request(url, authorization, 'REPORT', 1, body, connect)
            return {'ok': True, 'records': collection_records(root, url, namespace, data_name)}
        raise DavError('settings')
    except ConfirmOrigin as error:
        return {'ok': False, 'kind': str(error), 'url': error.url}
    except DavError as error:
        return {'ok': False, 'kind': str(error)}


if __name__ == '__main__':
    try:
        print(json.dumps(perform(json.load(sys.stdin))))
    except (KeyError, TypeError, ValueError):
        print(json.dumps({'ok': False, 'kind': 'settings'}))
