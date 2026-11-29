"""Bounded, read-only RFC 5804 STARTTLS/SASL/script inventory transport.
No script-write commands exist in this module. Dependency injection is for tests.
"""
import base64
import hashlib
import ipaddress
import json
import queue
import re
import socket
import ssl
import threading
import time
import unicodedata
from collections import namedtuple

MAX_SCRIPT = 1_000_000
MAX_TOTAL = 8_000_000
MAX_SCRIPTS = 100
MAX_LINE = 16_384
MAX_TOKENS = 128
Token = namedtuple('Token', 'kind value')


class SieveError(Exception):
    def __init__(self, code, message='ManageSieve konnte nicht sicher geprüft werden.'):
        super().__init__(message)
        self.code = code


class Deadline:
    def __init__(self, seconds=15, clock=time.monotonic):
        self.clock = clock
        self.end = clock() + seconds

    def remaining(self):
        value = self.end - self.clock()
        if value <= 0:
            raise SieveError('timeout', 'Die Prüfung hat zu lange gedauert.')
        return value


def _public(address):
    ip = ipaddress.ip_address(address.split('%')[0])
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    if isinstance(ip, ipaddress.IPv6Address) and (ip.sixtofour is not None or ip.teredo is not None or
            ip in ipaddress.ip_network('64:ff9b::/96') or ip in ipaddress.ip_network('64:ff9b:1::/48')):
        return False
    return ip.is_global and not (ip.is_multicast or ip.is_unspecified)


def connect_verified_target(host, port, deadline):
    # getaddrinfo has no reliable native deadline. A daemon resolver cannot hold
    # the caller past its total budget; no subsequent connection uses late data.
    output = queue.Queue(1)
    def resolve():
        try:
            output.put((socket.getaddrinfo(host, port, type=socket.SOCK_STREAM), None))
        except Exception as error:
            output.put((None, error))
    threading.Thread(target=resolve, daemon=True).start()
    try:
        answers, error = output.get(timeout=deadline.remaining())
    except queue.Empty:
        raise SieveError('timeout')
    deadline.remaining()
    if error or not answers or len(answers) > 32:
        raise SieveError('dns')
    if any(not _public(answer[4][0]) for answer in answers):
        raise SieveError('target', 'Der Server muss über eine öffentliche Adresse erreichbar sein.')
    for family, kind, protocol, unused, address in answers:
        stream = socket.socket(family, kind, protocol)
        try:
            stream.settimeout(deadline.remaining())
            stream.connect(address)  # pinned resolver result; never resolve again
            return stream
        except SieveError:
            stream.close()
            raise
        except OSError:
            stream.close()
    raise SieveError('connect')


def upgrade_verified_tls(stream, host, deadline):
    context = ssl.create_default_context()
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    stream.settimeout(deadline.remaining())
    result = None
    try:
        result = context.wrap_socket(stream, server_hostname=host)
        deadline.remaining()
        if not result.getpeercert():
            result.close()
            raise SieveError('tls')
        return result
    except SieveError:
        if result is not None:
            result.close()
        raise
    except (socket.timeout, TimeoutError):
        if result is not None:
            result.close()
        raise SieveError('timeout')
    except (ssl.SSLError, OSError):
        if result is not None:
            result.close()
        raise SieveError('tls', 'Das TLS-Zertifikat des Servers konnte nicht bestätigt werden.')


class Reader:
    def __init__(self, stream, deadline):
        self.stream, self.deadline, self.total = stream, deadline, 0

    def read(self, count):
        if count > MAX_SCRIPT:
            raise SieveError('limit')
        chunks = []
        while count:
            self.stream.settimeout(self.deadline.remaining())
            data = self.stream.recv(min(count, 65536))
            self.deadline.remaining()
            if not data:
                raise SieveError('truncated')
            if len(data) > count:
                raise SieveError('protocol')
            self.total += len(data)
            if self.total > MAX_TOTAL:
                raise SieveError('limit')
            chunks.append(data)
            count -= len(data)
        return b''.join(chunks)

    def message(self):
        self.line_bytes = 0
        self.tokens = 0
        first = self.read(1)
        values, end = self._sequence(first, 0)
        if end != b'\r' or self.read(1) != b'\n':
            raise SieveError('protocol')
        return values

    def _byte(self):
        self.line_bytes += 1
        if self.line_bytes > MAX_LINE:
            raise SieveError('limit')
        return self.read(1)

    def _sequence(self, first, depth):
        if depth > 8:
            raise SieveError('limit')
        values, ch = [], first
        while ch not in (b'\r', b')'):
            if ch == b' ' or ch == b'\n':
                raise SieveError('protocol')
            self.tokens += 1
            if self.tokens > MAX_TOKENS:
                raise SieveError('limit')
            if ch == b'(':
                children, closing = self._sequence(self._byte(), depth + 1)
                if closing != b')':
                    raise SieveError('protocol')
                value = Token('group', children)
                ch = self._byte()
            elif ch == b'"':
                data = bytearray()
                quoted_start = self.line_bytes
                while True:
                    ch = self._byte()
                    if ch == b'"':
                        break
                    if ch == b'\\':
                        ch = self._byte()
                        if ch not in (b'"', b'\\'):
                            raise SieveError('protocol')
                    if ch in (b'\r', b'\n', b'\x00'):
                        raise SieveError('protocol')
                    data.extend(ch)
                    if self.line_bytes - quoted_start > 1024:
                        raise SieveError('limit')
                value, ch = Token('string', bytes(data)), self._byte()
            elif ch == b'{':
                number = bytearray()
                ch = self._byte()
                while ch.isdigit():
                    number.extend(ch)
                    if len(number) > 10:
                        raise SieveError('limit')
                    ch = self._byte()
                if not number or len(number) > 1 and number[0] == 48 or ch != b'}' or self._byte() != b'\r' or self._byte() != b'\n':
                    raise SieveError('protocol')
                length = int(number)
                if length > MAX_SCRIPT:
                    raise SieveError('limit')
                value, ch = Token('string', self.read(length)), self._byte()
            else:
                data = bytearray()
                while ch not in (b' ', b'\r', b')'):
                    if not (33 <= ch[0] <= 126) or ch in (b'(', b'{', b'"', b'\\'):
                        raise SieveError('protocol')
                    data.extend(ch)
                    ch = self._byte()
                if not data:
                    raise SieveError('protocol')
                value = Token('atom', bytes(data))
            values.append(value)
            if ch == b' ':
                ch = self._byte()
                if ch in (b'\r', b')', b' '):
                    raise SieveError('protocol')
            elif ch not in (b'\r', b')'):
                raise SieveError('protocol')
        return values, ch


def _status(message):
    if not message or message[0].kind != 'atom':
        return None
    status = message[0].value.upper()
    if status not in (b'OK', b'NO', b'BYE'):
        raise SieveError('protocol')
    rest = message[1:]
    if rest and rest[0].kind == 'group':
        if not rest[0].value or rest[0].value[0].kind != 'atom':
            raise SieveError('protocol')
        rest = rest[1:]
    if len(rest) > 1 or rest and rest[0].kind != 'string':
        raise SieveError('protocol')
    if status == b'NO':
        raise SieveError('rejected', 'Der Server hat die Prüfung oder Anmeldung abgelehnt.')
    if status == b'BYE':
        raise SieveError('bye', 'Der Server hat die Verbindung beendet.')
    return True


def _response(reader, maximum=MAX_SCRIPTS):
    rows = []
    while True:
        message = reader.message()
        if _status(message):
            return rows
        rows.append(message)
        if len(rows) > maximum:
            raise SieveError('limit')


def _capabilities(reader):
    result = {}
    for row in _response(reader, 100):
        if len(row) not in (1, 2) or any(item.kind != 'string' for item in row):
            raise SieveError('protocol')
        try:
            key = row[0].value.decode('ascii').upper()
            value = row[1].value.decode('utf-8') if len(row) == 2 else None
        except UnicodeError:
            raise SieveError('protocol')
        if not re.fullmatch(r'[A-Z0-9][A-Z0-9._/-]{0,63}', key) or key in result or value is not None and len(value) > 4096:
            raise SieveError('protocol')
        result[key] = value
    return result


def _names(reader):
    result, seen, active = [], set(), 0
    for row in _response(reader):
        if len(row) not in (1, 2) or row[0].kind != 'string' or len(row) == 2 and (row[1].kind != 'atom' or row[1].value.upper() != b'ACTIVE'):
            raise SieveError('protocol')
        try:
            name = row[0].value.decode('utf-8')
        except UnicodeError:
            raise SieveError('protocol')
        if (not name or len(row[0].value) > 1024 or name in seen or
                unicodedata.normalize('NFC', name) != name or
                any(ord(ch) < 32 or 127 <= ord(ch) <= 159 or ord(ch) in (0x2028, 0x2029) or
                    0xfdd0 <= ord(ch) <= 0xfdef or ord(ch) & 0xffff in (0xfffe, 0xffff) for ch in name)):
            raise SieveError('protocol')
        seen.add(name)
        enabled = len(row) == 2
        active += int(enabled)
        if active > 1:
            raise SieveError('protocol')
        result.append((name, enabled))
    return result


def _saslprep(value):
    # RFC 4013 Unicode 3.2 SASLprep, used only for authcid/password, never scripts.
    import stringprep
    import unicodedata
    table = unicodedata.ucd_3_2_0
    mapped = ''.join(' ' if stringprep.in_table_c12(ch) else ch for ch in value if not stringprep.in_table_b1(ch))
    result = table.normalize('NFKC', mapped)
    prohibited = (stringprep.in_table_a1, stringprep.in_table_c12, stringprep.in_table_c21, stringprep.in_table_c22, stringprep.in_table_c3, stringprep.in_table_c4, stringprep.in_table_c5, stringprep.in_table_c6, stringprep.in_table_c7, stringprep.in_table_c8, stringprep.in_table_c9)
    if any(check(ch) for ch in result for check in prohibited):
        raise SieveError('credentials')
    if any(stringprep.in_table_d1(ch) for ch in result) and (any(stringprep.in_table_d2(ch) for ch in result) or not stringprep.in_table_d1(result[0]) or not stringprep.in_table_d1(result[-1])):
        raise SieveError('credentials')
    return result


def inspect(config, connector=connect_verified_target, upgrade=upgrade_verified_tls, clock=time.monotonic):
    allowed = {'host', 'port', 'username', 'password'}
    if not isinstance(config, dict) or set(config) - allowed:
        raise SieveError('settings')
    host, port = config.get('host'), config.get('port', 4190)
    if not isinstance(host, str) or len(host) > 253 or not re.fullmatch(r'[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?', host) or any(not label or len(label) > 63 or label.startswith('-') or label.endswith('-') for label in host.split('.')) or type(port) is not int or not 1 <= port <= 65535:
        raise SieveError('settings')
    username, password = config.get('username'), config.get('password')
    if any(not isinstance(value, str) or not value or len(value.encode('utf-8', errors='replace')) > 4096 for value in (username, password)):
        raise SieveError('credentials')
    username, password = _saslprep(username), _saslprep(password)
    if not username or not password or '\x00' in username + password:
        raise SieveError('credentials')
    deadline, stream = Deadline(15, clock), None
    try:
        stream = connector(host, port, deadline)
        reader = Reader(stream, deadline)
        before = _capabilities(reader)
        if 'STARTTLS' not in before:
            raise SieveError('tls-required', 'Dieser Server bietet kein STARTTLS an. Es wurden keine Anmeldedaten gesendet.')
        def send(data):
            stream.settimeout(deadline.remaining())
            stream.sendall(data)
            deadline.remaining()
        send(b'STARTTLS\r\n')
        if _response(reader, 0):
            raise SieveError('protocol')
        stream = upgrade(stream, host, deadline)
        reader.stream = stream
        capabilities = _capabilities(reader)  # discard pre-TLS advertisements
        if 'STARTTLS' in capabilities:
            raise SieveError('protocol')
        mechanisms = (capabilities.get('SASL') or '').upper().split()
        if 'PLAIN' not in mechanisms:
            raise SieveError('sasl', 'Der Server bietet kein unterstütztes Anmeldeverfahren über TLS an.')
        credentials = base64.b64encode(b'\0' + username.encode('utf-8') + b'\0' + password.encode('utf-8'))
        # Client literals are non-synchronizing; no credential size/quoting ambiguity.
        send(b'AUTHENTICATE "PLAIN" {' + str(len(credentials)).encode('ascii') + b'+}\r\n' + credentials + b'\r\n')
        if _response(reader, 0):
            raise SieveError('protocol')  # PLAIN initial response needs no challenge
        send(b'CAPABILITY\r\n')
        capabilities = _capabilities(reader)  # authenticated current capability set
        send(b'LISTSCRIPTS\r\n')
        names = _names(reader)
        scripts = []
        for name, active in names:
            encoded = name.encode('utf-8')
            send(b'GETSCRIPT {' + str(len(encoded)).encode('ascii') + b'+}\r\n' + encoded + b'\r\n')
            response = _response(reader, 1)
            if len(response) != 1 or len(response[0]) != 1 or response[0][0].kind != 'string':
                raise SieveError('protocol')
            data = response[0][0].value
            scripts.append({'name': name, 'active': active, 'bytesBase64': base64.b64encode(data).decode('ascii'), 'sha256': hashlib.sha256(data).hexdigest(), 'byteLength': len(data)})
        send(b'LISTSCRIPTS\r\n')
        if sorted(_names(reader)) != sorted(names):
            raise SieveError('changed', 'Die aktiven Filter wurden während der Prüfung geändert. Wiederholen Sie die Prüfung.')
        summary = sorted([{'name': row['name'], 'active': row['active'], 'sha256': row['sha256']} for row in scripts], key=lambda row: row['name'])
        fingerprint = hashlib.sha256(json.dumps(summary, ensure_ascii=False, separators=(',', ':')).encode('utf-8')).hexdigest()
        active = next(({'name': row['name'], 'sha256': row['sha256']} for row in scripts if row['active']), None)
        deadline.remaining()
        return {'ok': True, 'server': {'host': host.lower(), 'port': port}, 'tlsVerified': True, 'authentication': 'PLAIN', 'capabilities': capabilities, 'scripts': scripts, 'active': active, 'inventoryFingerprint': fingerprint, 'atomicSnapshot': False}
    except SieveError:
        raise
    except (socket.timeout, TimeoutError):
        raise SieveError('timeout')
    except (OSError, ValueError, UnicodeError):
        raise SieveError('transport')
    finally:
        if stream is not None:
            stream.close()


def main():
    import sys
    try:
        raw = sys.stdin.buffer.read(20_001)
        if len(raw) > 20_000 or raw.startswith(b'\xef\xbb\xbf'):
            raise SieveError('settings')
        value = json.loads(raw.decode('utf-8'))
        if not isinstance(value, dict) or set(value) != {'action', 'config'} or value['action'] != 'inventory':
            raise SieveError('settings')
        result = inspect(value['config'])
    except SieveError as error:
        result = {'ok': False, 'error': error.code, 'message': str(error)}
    except (ValueError, UnicodeError):
        result = {'ok': False, 'error': 'settings', 'message': 'Prüfen Sie die ManageSieve-Serverdaten.'}
    print(json.dumps(result, ensure_ascii=True, separators=(',', ':')))


if __name__ == '__main__':
    main()
