import json
import imaplib
import poplib
import smtplib
import ssl
import sys
import base64
import hashlib
import re
import unicodedata
from contextlib import suppress
from datetime import date
from html.parser import HTMLParser
from email.message import EmailMessage
from email.headerregistry import Address
from email.parser import BytesHeaderParser, HeaderParser
from email.policy import SMTP, SMTPUTF8, default
from email.utils import formatdate, getaddresses, make_msgid, parsedate_to_datetime

class MailStartTlsRejected(OSError):
    pass

def mail_ssl_context(config):
    mode = config.get('transportType')
    if mode is None:
        if 'bridgeCertificatePem' in config or 'bridgeCertificateSha256' in config:
            raise ValueError('Bridge trust requires an explicit Bridge profile')
        return ssl.create_default_context()
    if mode != 'proton-bridge' or config.get('incomingProtocol', 'imap') != 'imap':
        raise ValueError('Invalid Bridge profile')
    if any(config.get(kind+'Host') not in ('127.0.0.1', '::1') or config.get(kind+'Security') not in ('tls', 'starttls') or type(config.get(kind+'Port')) is not int or not 1 <= config[kind+'Port'] <= 65535 for kind in ('imap', 'smtp')):
        raise ValueError('Bridge requires explicit local TLS endpoints')
    pem = config.get('bridgeCertificatePem')
    if not isinstance(pem, str) or len(pem.encode('utf-8')) > 16384 or not re.fullmatch(r'\s*-----BEGIN CERTIFICATE-----[\r\n]+[A-Za-z0-9+/=\r\n]+-----END CERTIFICATE-----\s*', pem):
        raise ValueError('One public Bridge certificate required')
    der = ssl.PEM_cert_to_DER_cert(pem)
    expected = config.get('bridgeCertificateSha256')
    if not isinstance(expected, str) or not re.fullmatch(r'[a-f0-9]{64}', expected) or hashlib.sha256(der).hexdigest() != expected:
        raise ValueError('Bridge certificate fingerprint mismatch')
    # Explicit cadata means no system/default trust-store loading. Hostname,
    # dates, purpose and certificate verification remain OpenSSL-enforced.
    return ssl.create_default_context(cadata=pem)

def bridge_verified_peer(client, config, kind):
    if config.get('transportType') != 'proton-bridge':
        return
    sock = getattr(client, 'sock', None)
    if (not isinstance(sock, ssl.SSLSocket) or sock.context.verify_mode != ssl.CERT_REQUIRED or
            not sock.context.check_hostname or sock.server_hostname != config[kind+'Host'] or
            hashlib.sha256(sock.getpeercert(binary_form=True)).hexdigest() != config['bridgeCertificateSha256']):
        raise ssl.SSLCertVerificationError('Bridge TLS identity does not match the explicitly selected certificate')

def smtp_open(config, context):
    if config['smtpSecurity'] == 'tls':
        client = smtplib.SMTP_SSL(config['smtpHost'], config['smtpPort'], timeout=7, context=context)
        try:
            bridge_verified_peer(client, config, 'smtp')
            return client
        except Exception:
            with suppress(OSError):
                client.close()
            raise
    client = smtplib.SMTP(config['smtpHost'], config['smtpPort'], timeout=7)
    try:
        try:
            client.starttls(context=context)
        except smtplib.SMTPHeloError:
            raise
        except (smtplib.SMTPNotSupportedError, smtplib.SMTPResponseException) as error:
            raise MailStartTlsRejected() from error
        bridge_verified_peer(client, config, 'smtp')
        return client
    except Exception:
        with suppress(OSError):
            client.close()
        raise

def imap_open(config, context):
    if config['imapSecurity'] == 'tls':
        client = imaplib.IMAP4_SSL(config['imapHost'], config['imapPort'], ssl_context=context, timeout=7)
        try:
            bridge_verified_peer(client, config, 'imap')
            return client
        except Exception:
            with suppress(OSError):
                client.shutdown()
            raise
    client = imaplib.IMAP4(config['imapHost'], config['imapPort'], timeout=7)
    try:
        if 'STARTTLS' not in client.capabilities:
            raise MailStartTlsRejected()
        try:
            client.starttls(ssl_context=context)
        except imaplib.IMAP4.abort:
            raise
        except imaplib.IMAP4.error as error:
            raise MailStartTlsRejected() from error
        bridge_verified_peer(client, config, 'imap')
        return client
    except Exception:
        with suppress(OSError):
            client.shutdown()
        raise

def yahoo_bearer_response(client, config, kind):
    host, port = ('imap.mail.yahoo.com', 993) if kind == 'imap' else ('smtp.mail.yahoo.com', 465)
    sock = getattr(client, 'sock', None)
    if (config.get('oauthProvider') != 'yahoo' or config.get(kind + 'Host') != host or
            config.get(kind + 'Port') != port or config.get(kind + 'Security') != 'tls' or
            config.get(kind + 'User') != config.get('email') or
            not isinstance(sock, ssl.SSLSocket) or sock.context.verify_mode != ssl.CERT_REQUIRED or
            not sock.context.check_hostname):
        raise ValueError('Yahoo OAuth requires its fixed certificate-verified TLS endpoint')
    user, token = config[kind + 'User'], config.get('oauthToken')
    if (not isinstance(user, str) or not user.isascii() or any(ord(c) < 33 or ord(c) > 126 for c in user) or
            not isinstance(token, str) or not 1 <= len(token) <= 8192 or
            any(ord(c) < 33 or ord(c) > 126 for c in token)):
        raise ValueError('Invalid Yahoo OAuth credential')
    name = user.replace('=', '=3D').replace(',', '=2C')
    return 'n,a=' + name + ',\x01host=' + host + '\x01port=' + str(port) + '\x01auth=Bearer ' + token + '\x01\x01'

def yahoo_imap_login(client, config):
    response = yahoo_bearer_response(client, config, 'imap').encode('ascii')
    status, rows = client.capability()
    if status != 'OK' or b'AUTH=OAUTHBEARER' not in b' '.join(row for row in rows if isinstance(row, bytes)).upper().split():
        raise imaplib.IMAP4.error('Yahoo does not advertise OAUTHBEARER')
    calls = 0
    def auth(challenge):
        nonlocal calls
        calls += 1
        if calls > 2 or calls > 1 and not challenge:
            raise imaplib.IMAP4.error('Invalid Yahoo OAuth challenge')
        return b'\x01' if challenge else response
    client.authenticate('OAUTHBEARER', auth)

def yahoo_smtp_login(client, config):
    response = yahoo_bearer_response(client, config, 'smtp')
    client.ehlo_or_helo_if_needed()
    if 'OAUTHBEARER' not in str(client.esmtp_features.get('auth', '')).upper().split():
        raise smtplib.SMTPAuthenticationError(535, b'Yahoo does not advertise OAUTHBEARER')
    calls = 0
    def auth(challenge=None):
        nonlocal calls
        calls += 1
        if calls > 2 or calls > 1 and not challenge:
            raise smtplib.SMTPAuthenticationError(535, b'Invalid Yahoo OAuth challenge')
        return '\x01' if challenge else response
    client.auth('OAUTHBEARER', auth, initial_response_ok=False)

def xoauth(user, token):
    return 'user='+user+'\x01auth=Bearer '+token+'\x01\x01'

def imap_authenticate(client, config):
    if config.get('oauthMechanism') == 'OAUTHBEARER':
        return yahoo_imap_login(client, config)
    if config.get('oauthProvider') == 'yahoo':
        raise imaplib.IMAP4.error('Yahoo must use OAUTHBEARER without password fallback')
    if config.get('oauthToken'):
        client.authenticate('XOAUTH2',lambda challenge: b'' if challenge else xoauth(config['imapUser'],config['oauthToken']).encode('ascii'))
        return
    user, password = config['imapUser'], config['password']
    capabilities = getattr(client, 'capabilities', ())
    if user.isascii() and password.isascii() and 'LOGINDISABLED' not in capabilities:
        # Older imaplib versions only quote the password in LOGIN.
        client.login(mailbox_command(user), password)
        return
    if 'AUTH=PLAIN' not in capabilities or not isinstance(client.sock, ssl.SSLSocket):
        raise imaplib.IMAP4.error('IMAP server does not offer usable password authentication')
    response = ('\x00'+user+'\x00'+password).encode('utf-8')

    def plain(challenge):
        nonlocal response
        outgoing, response = response, None
        return None if challenge else outgoing

    client.authenticate('PLAIN', plain)

class MailImapUtf8Unavailable(imaplib.IMAP4.error):
    pass

def receive_utf8_requested(config):
    mode = config.get('receiveRepresentationMode', 'legacy-v1')
    if mode not in ('legacy-v1', 'utf8-v1'):
        raise ValueError('Invalid receive representation mode')
    return mode == 'utf8-v1'

def imap_login(client, config, utf8_required=False):
    requested = receive_utf8_requested(config)
    imap_authenticate(client, config)
    # Authentication can change the advertised capabilities (including ONLY).
    status, rows = client.capability()
    if status != 'OK' or not isinstance(rows, (list, tuple)) or not rows or any(not isinstance(row, bytes) for row in rows):
        raise MailImapUtf8Unavailable('Fresh UTF8 capability required')
    try:
        caps = {value.decode('ascii') for row in rows for value in row.upper().split()}
    except UnicodeDecodeError as error:
        raise MailImapUtf8Unavailable('Invalid fresh capability') from error
    # imaplib.enable checks this cache; use only the fresh authenticated reply.
    client.capabilities = tuple(sorted(caps))
    # APPEND uses its own fresh session and actual message headers. It must
    # neither change nor inherit the incoming representation preference.
    required = utf8_required or requested
    if not required:
        if not config['email'].isascii() or 'UTF8=ONLY' in caps:
            raise MailImapUtf8Unavailable('Explicit international-message upgrade required')
        return
    supported = bool(caps.intersection({'UTF8=ACCEPT', 'UTF8=ONLY'})) and 'ENABLE' in caps
    if not supported:
        raise MailImapUtf8Unavailable('UTF8=ACCEPT required')
    # Ignore stale ENABLED evidence from any previous command.
    client.untagged_responses.pop('ENABLED', None)
    status, _ = client.enable('UTF8=ACCEPT')
    enabled = client.untagged_responses.pop('ENABLED', [])
    if status != 'OK' or not client.utf8_enabled or not any(isinstance(row, bytes) and b'UTF8=ACCEPT' in row.upper().split() for row in enabled):
        raise MailImapUtf8Unavailable('UTF8 session state is not confirmed')

def wire_mailbox(client, mailbox):
    # Public keys retain modified-UTF7; only negotiated commands receive UTF8.
    return mailbox_command(display_mailbox(mailbox) if getattr(client, 'utf8_enabled', False) else mailbox)

def smtp_login(client, config):
    if config.get('oauthMechanism') == 'OAUTHBEARER':
        return yahoo_smtp_login(client, config)
    if config.get('oauthProvider') == 'yahoo':
        raise smtplib.SMTPAuthenticationError(535, b'Yahoo must use OAUTHBEARER without password fallback')
    if config.get('oauthToken'):
        client.ehlo_or_helo_if_needed()
        client.auth('XOAUTH2',lambda challenge=None: '' if challenge else xoauth(config['smtpUser'],config['oauthToken']))
    else:
        user, password = config['smtpUser'], config.get('smtpPassword') or config['password']
        if user.isascii() and password.isascii():
            client.login(user, password)
        else:
            smtp_login_utf8(client, user, password)

def smtp_login_utf8(client, user, password):
    # smtplib.login encodes authentication responses as ASCII.
    if not isinstance(client.sock, ssl.SSLSocket):
        raise smtplib.SMTPException('SMTP authentication requires TLS')
    client.ehlo_or_helo_if_needed()
    if 'PLAIN' not in client.esmtp_features.get('auth', '').upper().split():
        raise smtplib.SMTPAuthenticationError(504, b'UTF-8 PLAIN authentication unavailable')
    code, reply = client.docmd('AUTH', 'PLAIN')
    if code == 334 and not reply:
        response = base64.b64encode(('\x00'+user+'\x00'+password).encode('utf-8')).decode('ascii')
        code, reply = client.docmd(response)
    if code == 334:
        client.docmd('*')
        raise smtplib.SMTPAuthenticationError(code, b'Unexpected PLAIN challenge')
    if code not in (235, 503):
        raise smtplib.SMTPAuthenticationError(code, reply)

def mailbox_command(mailbox):
    return '"'+mailbox.replace('\\','\\\\').replace('"','\\"')+'"'

class ImapMailboxUnavailable(imaplib.IMAP4.error):
    pass

def open_inbox(client, config, mailbox='INBOX', readonly=True, utf8_required=False):
    imap_login(client, config, utf8_required=utf8_required)
    try:
        status, _ = client.select(wire_mailbox(client, mailbox), readonly=readonly)
    except imaplib.IMAP4.abort:
        raise
    except imaplib.IMAP4.error as error:
        raise ImapMailboxUnavailable() from error
    if status != 'OK':
        raise ImapMailboxUnavailable()

def verify_imap(config, context):
    with imap_open(config, context) as client:
        open_inbox(client, config)

class PopResponseTooLarge(poplib.error_proto):
    pass

POP_PREVIEW_LIMIT = 16_384
IMAP_PREVIEW_LIMIT = 65_536
POP_DOWNLOAD_LIMIT = 20_000_000

class BoundedPopResponse:
    # A server can understate a message's size in LIST. Limit the actual response as well.
    response_limit = 8_000_000
    retain_pop_header = False

    def _getlongresp(self):
        response = self._getresp()
        lines, size = [], 0
        in_header = True
        while True:
            try:
                line, octets = self._getline()
            except poplib.error_proto as error:
                if error.args != ('line too long',):
                    raise
                raise PopResponseTooLarge() from error
            if line == b'.':
                return response, lines, size
            if line.startswith(b'..'):
                line = line[1:]
                octets -= 1
            size += max(octets, len(line)+2)
            if size > self.response_limit:
                raise PopResponseTooLarge()
            if not self.retain_pop_header or (in_header and size <= POP_PREVIEW_LIMIT):
                lines.append(line)
            if not line:
                in_header = False

class PopClient(BoundedPopResponse, poplib.POP3):
    pass

class PopTlsClient(BoundedPopResponse, poplib.POP3_SSL):
    pass

def pop_open(config, context, timeout=7):
    arguments = (config['pop3Host'], config['pop3Port'])
    if config['pop3Security'] == 'tls':
        return PopTlsClient(*arguments, context=context, timeout=timeout)
    if config['pop3Security'] != 'starttls':
        raise poplib.error_proto()
    client = PopClient(*arguments, timeout=timeout)
    try:
        try:
            client.stls(context=context)
        except poplib.error_proto as error:
            unsupported = error.args == ('-ERR STLS not supported by server',)
            no_capability = error.args == ('-ERR CAPA not supported by server',) and (
                error.__context__ is None or pop_negative_reply(error.__context__)
            )
            if unsupported or no_capability or pop_negative_reply(error):
                raise MailStartTlsRejected() from error
            raise
        return client
    except Exception:
        with suppress(OSError):
            client.close()
        raise

class PopUidlUnavailable(poplib.error_proto):
    pass

def pop_entries(client):
    try:
        _, lines, _ = client.uidl()
    except poplib.error_proto as error:
        if pop_negative_reply(error):
            raise PopUidlUnavailable() from error
        raise
    entries = []
    for line in lines:
        match = re.fullmatch(rb'([1-9]\d{0,9}) +([!-~]{1,70})', line)
        if not match:
            raise PopUidlUnavailable()
        entries.append((int(match[1]), 'pop3:'+hashlib.sha256(match[2]).hexdigest()))
    if len({number for number, _ in entries}) != len(entries):
        raise PopUidlUnavailable()
    # Identical copies can legally share a UIDL. Use the newest copy for each UIDL.
    newest = {}
    for number, uid in sorted(entries, reverse=True):
        newest.setdefault(uid, number)
    return list(newest.items())

def pop_negative_reply(error):
    return bool(error.args and isinstance(error.args[0], bytes) and error.args[0].startswith(b'-ERR'))

def pop_sizes(client):
    _, lines, _ = client.list()
    sizes = {}
    for line in lines:
        match = re.fullmatch(rb'([1-9]\d{0,9}) +(\d{1,20})', line)
        if match:
            sizes[int(match[1])] = int(match[2])
    return sizes

def pop_body(client, number, limit, *, top=False, retain_header=False):
    previous_limit = client.response_limit
    client.response_limit = limit
    client.retain_pop_header = retain_header
    try:
        _, lines, _ = client.top(number, 0) if top else client.retr(number)
    finally:
        client.response_limit = previous_limit
        client.retain_pop_header = False
    if top or retain_header:
        if b'' not in lines:
            return None
        lines = lines[:lines.index(b'')+1]
    return b'\r\n'.join(lines) + b'\r\n'

def pop_preview(client, number, size):
    try:
        return pop_body(client, number, POP_PREVIEW_LIMIT, top=True)
    except poplib.error_proto as error:
        if not pop_negative_reply(error):
            raise
        if size > POP_DOWNLOAD_LIMIT:
            return None
    return pop_body(client, number, POP_DOWNLOAD_LIMIT, retain_header=True)

def pop_receive(client, entries, request, reopen=None):
    before = request.get('before')
    if before and before != 'start':
        cursor = next((i for i, (uid, _) in enumerate(entries) if uid == before), None)
        if cursor is None:
            return {'ok':False,'stage':'pop3','kind':'stale'}
        entries = entries[cursor+1:]
    elif before is None:
        entries = entries[:100]
    known = set(request.get('known', ()))
    candidates = [uid for uid, _ in entries if uid not in known]
    messages, skipped, total = [], 0, 0
    last_processed = None
    numbers = dict(entries)
    sizes = pop_sizes(client) if candidates else {}
    session_damaged = False
    for uid in candidates[:30]:
        if session_damaged:
            if reopen is None:
                break
            try:
                client = reopen()
                numbers = dict(pop_entries(client))
                sizes = pop_sizes(client)
            except (OSError, poplib.error_proto):
                break
            reopen = None
            session_damaged = False
        number = numbers.get(uid)
        size = sizes.get(number, 0)
        large = size > 1_000_000
        if total + (POP_PREVIEW_LIMIT if large else size) > 2_000_000:
            break
        try:
            body = None
            if large:
                body = pop_preview(client, number, size)
            elif size:
                body = pop_body(client, number, 1_000_000)
        except PopResponseTooLarge:
            # The remaining multiline response cannot be read as a command reply.
            skipped += 1
            last_processed = uid
            session_damaged = True
            continue
        except poplib.error_proto as error:
            if not pop_negative_reply(error):
                raise
            body = None
        if body is None:
            skipped += 1
            last_processed = uid
            continue
        if total + len(body) > 2_000_000:
            break
        last_processed = uid
        total += len(body)
        messages.append({'uid':uid,'unread':True,'flagged':False,'eml':base64.b64encode(body).decode('ascii'),
                         **({'remoteSize':size} if large else {})})
    result = {'ok':True,'messages':messages,'skipped':skipped,'flags':[]}
    if before is not None:
        result['olderCursor'] = last_processed if last_processed and last_processed != candidates[-1] else None
    return result

class MailPopUtf8Unavailable(poplib.error_proto):
    pass

def pop_login(client, config):
    user, password = config['pop3User'], config['password']
    required_utf8 = receive_utf8_requested(config)
    if not required_utf8 and not config['email'].isascii():
        raise MailPopUtf8Unavailable(b'-ERR Explicit international-message upgrade required')
    capabilities = {}
    if required_utf8:
        if not isinstance(client.sock, ssl.SSLSocket):
            raise MailPopUtf8Unavailable(b'-ERR UTF8 mode requires TLS')
        try:
            capabilities = client.capa()
        except poplib.error_proto as error:
            raise MailPopUtf8Unavailable(b'-ERR Fresh UTF8 capability required') from error
        if 'UTF8' not in capabilities:
            raise MailPopUtf8Unavailable(b'-ERR UTF8 message mode unavailable')
        try:
            confirmation = client.utf8()
        except poplib.error_proto as error:
            raise MailPopUtf8Unavailable(b'-ERR UTF8 mode not confirmed') from error
        if not isinstance(confirmation, bytes) or not confirmation.startswith(b'+OK'):
            raise MailPopUtf8Unavailable(b'-ERR UTF8 mode not confirmed')
    if not user.isascii() or not password.isascii():
        if not isinstance(client.sock, ssl.SSLSocket):
            raise poplib.error_proto(b'-ERR UTF-8 authentication requires TLS')
        capabilities = client.capa()
        if 'USER' not in capabilities.get('UTF8', ()):
            raise poplib.error_proto(b'-ERR UTF-8 authentication unavailable')
        # RFC 6856 allows UTF-8 USER/PASS without changing message representation.
        client.encoding = 'utf-8'
    client.user(user)
    client.pass_(password)

def pop_operation(config, context, action, request):
    stage = 'pop3'
    def authenticate(client):
        pop_login(client, config)

    try:
        client = pop_open(config, context)
        try:
            try:
                authenticate(client)
            except MailPopUtf8Unavailable:
                return {'ok':False,'stage':stage,'kind':'pop_utf8'}
            except poplib.error_proto as error:
                kind = 'auth' if pop_negative_reply(error) else 'connection'
                return {'ok':False,'stage':stage,'kind':kind}
            entries = pop_entries(client)
            if action == 'receive':
                def reopen():
                    nonlocal client
                    with suppress(OSError):
                        client.close()
                    client = None
                    client = pop_open(config, context, timeout=3)
                    authenticate(client)
                    return client

                # Older pages already expose a cursor. Recover once in-place
                # for initial/automatic retrieval, which carries no cursor.
                return pop_receive(client, entries, request, reopen if request.get('before') is None else None)
            if action == 'download':
                number = dict(entries).get(request.get('uid'))
                size = pop_sizes(client).get(number, 0) if number is not None else 0
                if not size:
                    return {'ok':False,'stage':stage,'kind':'download_missing'}
                if size > POP_DOWNLOAD_LIMIT:
                    return {'ok':False,'stage':stage,'kind':'download_size'}
                try:
                    body = pop_body(client, number, POP_DOWNLOAD_LIMIT)
                except PopResponseTooLarge:
                    return {'ok':False,'stage':stage,'kind':'download_size'}
                except poplib.error_proto as error:
                    if not pop_negative_reply(error):
                        raise
                    return {'ok':False,'stage':stage,'kind':'download_failed'}
                return {'ok':True,'eml':base64.b64encode(body).decode('ascii')}
            return {'ok':True}
        finally:
            if client is not None:
                with suppress(OSError):
                    client.close()
    except ssl.SSLCertVerificationError:
        return {'ok':False,'stage':stage,'kind':'certificate'}
    except MailStartTlsRejected:
        return {'ok':False,'stage':stage,'kind':'starttls'}
    except MailPopUtf8Unavailable:
        return {'ok':False,'stage':stage,'kind':'pop_utf8'}
    except PopUidlUnavailable:
        return {'ok':False,'stage':stage,'kind':'pop3_uidl'}
    except ssl.SSLError:
        return {'ok':False,'stage':stage,'kind':'tls' if action in ('verify','verify-pop3','verify-imap') else 'connection'}
    except (OSError, poplib.error_proto):
        return {'ok':False,'stage':stage,'kind':'connection'}

def display_mailbox(value):
    def decode(match):
        code = match.group(1)
        if not code:
            return '&'
        data = code.replace(',', '/')
        try:
            return base64.b64decode(data + '=' * (-len(data) % 4), validate=True).decode('utf-16-be')
        except (ValueError, UnicodeError):
            return match.group(0)
    return re.sub(r'&([A-Za-z0-9+,]*)-', decode, value)

def encode_mailbox(value):
    def encode(match):
        data = base64.b64encode(match.group().encode('utf-16-be')).decode('ascii')
        return '&'+data.rstrip('=').replace('/', ',')+'-'
    return re.sub(r'[^ -~]+', encode, value.replace('&', '&-'))

def create_mailbox(client, name):
    mailbox = encode_mailbox(name)
    if len(mailbox) > 250:
        return {'ok':False,'stage':'imap','kind':'folder_name'}
    status, _ = client.create(wire_mailbox(client, mailbox))
    return {'ok':True} if status == 'OK' else {'ok':False,'stage':'imap','kind':'folder_create'}

def imap_folder_list(client):
    try:
        status, capabilities = client.capability()
    except imaplib.IMAP4.abort:
        raise
    except imaplib.IMAP4.error:
        return client.list('""', '"*"')
    advertised = status == 'OK' and any(
        b'SPECIAL-USE' in row.upper().split() for row in capabilities or () if isinstance(row, bytes)
    )
    if advertised:
        try:
            # Pass protocol keywords as separate tokens. New imaplib versions
            # quote the pattern parameter of list() when it contains spaces.
            status, data = client._simple_command('LIST', '""', '"*"', 'RETURN', '(SPECIAL-USE)')
            if status == 'OK':
                return client._untagged_response(status, data, 'LIST')
        except imaplib.IMAP4.abort:
            raise
        except imaplib.IMAP4.error:
            pass
        client.untagged_responses.pop('LIST', None)
    return client.list('""', '"*"')

def listed_mailbox(field, literal):
    # imaplib returns a tuple for a literal anywhere in the LIST response,
    # including in extension data after a regular mailbox name.
    if re.fullmatch(rb'\{\d+\}', field):
        return literal
    token = re.match(rb'^("(?:\\[\\"]|[^"\\])*"|[^\s"(){}]+)', field)
    if not token:
        return None
    trailing = field[token.end():]
    if trailing.strip() and not re.match(rb'^\s+\(', trailing):
        return None
    value = token[1]
    return re.sub(rb'\\([\\"])', rb'\1', value[1:-1]) if value.startswith(b'"') else value

def mailbox_rows(client):
    status, rows = imap_folder_list(client)
    if status != 'OK':
        raise imaplib.IMAP4.error('LIST')
    for row in rows or ():
        if isinstance(row,tuple):
            if len(row) != 2:
                continue
            header, literal = row
        elif isinstance(row,bytes):
            header, literal = row, None
        else:
            continue
        if not isinstance(header, bytes):
            continue
        parts = re.match(rb'^\(([^)]*)\)\s+("(?:\\.|[^"])*"|NIL)\s+(.+)$',header,re.I)
        if not parts:
            continue
        mailbox = listed_mailbox(parts[3], literal)
        if isinstance(mailbox, bytes) and getattr(client, 'utf8_enabled', False):
            try:
                mailbox = encode_mailbox(mailbox.decode('utf-8')).encode('ascii')
            except UnicodeError:
                raise imaplib.IMAP4.error('Invalid UTF8 mailbox name')
        if not isinstance(mailbox, bytes) or not re.fullmatch(rb'[ -~]{1,250}',mailbox):
            continue
        separator = parts[2]
        raw_delimiter = re.sub(rb'\\([\\"])',rb'\1',separator[1:-1]) if separator.upper() != b'NIL' else b''
        if not re.fullmatch(rb'[ -~]?', raw_delimiter):
            continue
        delimiter = raw_delimiter.decode('ascii')
        yield mailbox.decode('ascii'), delimiter, set(parts[1].lower().split())

def folder_key(value):
    return base64.urlsafe_b64encode(value.encode('ascii')).decode('ascii').rstrip('=')

class MailFolderListLimit(ValueError):
    pass

def collect_mailbox_folders(rows):
    folders = []
    wire_bytes = 2
    for value, _, special in rows:
        if special & {rb'\noselect',rb'\nonexistent'}:
            continue
        folders.append({'key':folder_key(value),'name':display_mailbox(value),'inbox':value.upper()=='INBOX','trash':rb'\trash' in special,'archive':rb'\archive' in special,'sent':rb'\sent' in special})
        wire_bytes += len(json.dumps(folders[-1],ensure_ascii=True,separators=(',',':')).encode('ascii')) + (1 if len(folders)>1 else 0)
        if len(folders)>10000 or wire_bytes>2097152:
            raise MailFolderListLimit('Die vollständige Ordnerliste überschreitet 10000 Ordner oder 2 MiB. Es wurde keine Teilliste übernommen.')
    return folders

def bounded_mailbox_rows(rows):
    result = []
    wire_bytes = 2
    for row in rows:
        result.append(row)
        wire_bytes += len(row[0].encode('ascii')) + len(row[1]) + sum(len(flag) for flag in row[2]) + 32
        if len(result)>10000 or wire_bytes>2097152:
            raise MailFolderListLimit('Die vollständige Ordnerstruktur überschreitet die Grenze.')
    return result

def list_mailboxes(client, complete=False):
    return collect_mailbox_folders(bounded_mailbox_rows(mailbox_rows(client)))

def rename_mailbox(client, mailbox, name):
    try:
        rows = bounded_mailbox_rows(mailbox_rows(client))
        collect_mailbox_folders(rows)
    except MailFolderListLimit:
        return {"ok":False,"stage":"imap","kind":"folder_list_limit"}
    source = next((row for row in rows if row[0] == mailbox), None)
    if source is None or mailbox.upper() == 'INBOX':
        return {'ok':False,'stage':'imap','kind':'folder_rename'}
    delimiter = source[1]
    leaf = encode_mailbox(name)
    if delimiter and delimiter in leaf:
        return {'ok':False,'stage':'imap','kind':'folder_separator'}
    destination = mailbox.rsplit(delimiter, 1)[0]+delimiter+leaf if delimiter and delimiter in mailbox else leaf
    paths = [(value,destination+value[len(mailbox):]) for value, _, _ in rows
             if value == mailbox or (delimiter and value.startswith(mailbox+delimiter))]
    if any(len(target)>250 for _, target in paths):
        return {'ok':False,'stage':'imap','kind':'folder_name'}
    if destination != mailbox:
        status, _ = client.rename(wire_mailbox(client, mailbox), wire_mailbox(client, destination))
        if status != 'OK':
            return {'ok':False,'stage':'imap','kind':'folder_rename'}
    return {'ok':True,'renamed':[{'previous':folder_key(old),'key':folder_key(new),'name':display_mailbox(new)}
                                for old, new in paths]}

def delete_mailbox(client, mailbox):
    try:
        rows = bounded_mailbox_rows(mailbox_rows(client))
        collect_mailbox_folders(rows)
    except MailFolderListLimit:
        return {"ok":False,"stage":"imap","kind":"folder_list_limit"}
    source = next((row for row in rows if row[0] == mailbox), None)
    protected = {rb'\noselect',rb'\nonexistent',rb'\all',rb'\archive',rb'\drafts',
                 rb'\flagged',rb'\important',rb'\junk',rb'\sent',rb'\trash',rb'\inbox'}
    if source is None or mailbox.upper() == 'INBOX' or source[2] & protected:
        return {'ok':False,'stage':'imap','kind':'folder_protected'}
    delimiter = source[1]
    if rb'\haschildren' in source[2] or (delimiter and any(
        name.startswith(mailbox+delimiter) for name, _, _ in rows
    )):
        return {'ok':False,'stage':'imap','kind':'folder_children'}
    quoted = wire_mailbox(client, mailbox)
    status, data = client.status(quoted, '(MESSAGES)')
    counts = [re.search(rb'\(MESSAGES (\d+)\)$', row, re.I) for row in (data or []) if isinstance(row,bytes)]
    if status != 'OK' or len(counts) != 1 or counts[0] is None:
        return {'ok':False,'stage':'imap','kind':'folder_delete'}
    if int(counts[0][1]) != 0:
        return {'ok':False,'stage':'imap','kind':'folder_not_empty'}
    status, _ = client.delete(quoted)
    return {'ok':True} if status == 'OK' else {'ok':False,'stage':'imap','kind':'folder_delete'}

def update_message_flag(client, expected, uids, flag, enabled):
    _, values = client.response('UIDVALIDITY')
    actual = (values or [None])[0]
    if actual != expected.encode('ascii'):
        return {'ok':False,'stage':'imap','kind':'stale'}
    requested = set(uids)
    status, rows = client.uid('SEARCH',None,'UID',','.join(uids))
    if status != 'OK':
        raise imaplib.IMAP4.error('SEARCH')
    available = [uid.decode('ascii') for uid in (rows[0] or b'').split() if uid.isdigit() and uid.decode('ascii') in requested]
    if available:
        status, _ = client.uid('STORE',','.join(available),'+FLAGS.SILENT' if enabled else '-FLAGS.SILENT','('+flag+')')
        if status != 'OK':
            raise imaplib.IMAP4.error('STORE')
    return {'ok':True,'updated':len(available),'missing':len(requested)-len(available)}

HEADER_FIELDS_SECTION = rb'BODY\[HEADER\.FIELDS\s+\([^)]+\)\]'
IMAP_FETCH_UID = re.compile(rb'(?<=[ (])UID\s+([1-9]\d{0,9})(?=[ )])', re.I)
IMAP_FETCH_SIZE = re.compile(rb'(?<=[ (])RFC822\.SIZE (\d+)(?=[ )])', re.I)

def imap_fetch_literals(rows, section):
    rows = rows or []
    matches, repeated = {}, set()
    descriptor = re.compile(rb'[ (]'+section+rb'(?:<0>)?\s+\{(\d{1,10})\}$', re.I)
    for index, row in enumerate(rows):
        if not isinstance(row, tuple) or len(row) != 2:
            continue
        prefix, literal = row
        if (not isinstance(prefix, bytes) or not isinstance(literal, bytes)
                or not re.match(rb'^\d+\s+\(', prefix)):
            continue
        attribute = descriptor.search(prefix)
        if not attribute or len(literal) != int(attribute[1]):
            continue
        metadata = prefix
        if index + 1 < len(rows):
            trailer = rows[index+1]
            if isinstance(trailer, bytes) and re.fullmatch(rb'(?:\)|[ \t][^\r\n]*\))', trailer):
                metadata += trailer
        uids = IMAP_FETCH_UID.findall(metadata)
        if len(uids) != 1:
            continue
        uid = uids[0].decode('ascii')
        if uid in matches:
            repeated.add(uid)
        matches[uid] = (metadata, literal)
    return {uid: value for uid, value in matches.items() if uid not in repeated}

def move_message(client, expected, uid, destination, copy_only=False):
    _, values = client.response('UIDVALIDITY')
    if (values or [None])[0] != expected.encode('ascii'):
        return {'ok':False,'stage':'imap','kind':'stale'}
    direct = False
    if not copy_only:
        status, capabilities = client.capability()
        if status != 'OK':
            return {'ok':False,'stage':'imap','kind':'connection'}
        supported = set(b' '.join(capabilities).upper().split())
        direct = b'MOVE' in supported
        if not direct and b'UIDPLUS' not in supported:
            return {'ok':False,'stage':'imap','kind':'move_unsupported'}
    status, rows = client.uid('SEARCH',None,'UID',uid)
    if status != 'OK' or uid.encode('ascii') not in (rows[0] or b'').split():
        return {'ok':False,'stage':'imap','kind':'stale'}
    message_id = None
    status, header_rows = client.uid('FETCH',uid,'(UID BODY.PEEK[HEADER.FIELDS (MESSAGE-ID)]<0.4096>)')
    if status=='OK':
        matching = imap_fetch_literals(header_rows, rb'BODY\[HEADER\.FIELDS\s+\(MESSAGE-ID\)\]').get(uid)
        header = matching[1] if matching and len(matching[1]) < 4096 else b''
        match = re.search(rb'^Message-ID:\s*(<[^<>\s]{1,500}>)',header,re.IGNORECASE|re.MULTILINE)
        if match:
            message_id = match[1].decode('ascii',errors='ignore')
    unconfirmed = {'ok':False,'stage':'imap','kind':'copy_unknown' if copy_only else 'move_unknown'}
    try:
        client.response('COPYUID')
        status, _ = client.uid('MOVE' if direct else 'COPY', uid, wire_mailbox(client, destination))
        if status != 'OK':
            return unconfirmed
        _, mapping = client.response('COPYUID')
        if not direct and not copy_only:
            # UID EXPUNGE limits removal to this message, even if others are already marked deleted.
            status, _ = client.uid('STORE', uid, '+FLAGS.SILENT', r'(\Deleted)')
            if status != 'OK':
                return unconfirmed
            status, _ = client.uid('EXPUNGE', uid)
            if status != 'OK':
                return unconfirmed
    except (OSError, imaplib.IMAP4.error):
        return unconfirmed
    raw = (mapping or [None])[0]
    if isinstance(raw,bytes):
        match = re.fullmatch(rb'(\d+) (\d+) (\d+)',raw)
        if match and match[2].decode('ascii')==uid:
            return {'ok':True,'uid':match[1].decode('ascii')+':'+match[3].decode('ascii'),'messageId':message_id}
    return {'ok':True,'uid':None,'messageId':message_id}

def mailbox_uidvalidity(client):
    _, values = client.response('UIDVALIDITY')
    validity = (values or [None])[0]
    if not isinstance(validity, bytes) or not validity.isdigit():
        raise imaplib.IMAP4.error('UIDVALIDITY')
    return validity.decode('ascii')

def imap_search_day(value):
    day = date.fromisoformat(value)
    months = ('Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec')
    return f'{day.day:02d}-{months[day.month - 1]}-{day.year:04d}'


def search_address_key(address):
    local, separator, domain = address.rpartition('@')
    if not separator:
        return address.casefold()
    domain = domain.translate(str.maketrans('。．｡', '...')).lower()
    labels = []
    for label in domain.split('.'):
        if label.startswith('xn--'):
            try:
                label = label[4:].encode('ascii').decode('punycode')
            except UnicodeError:
                pass
        labels.append(label)
    return local.casefold() + '@' + unicodedata.normalize('NFC', '.'.join(labels).lower())


def search_mailbox(client, field, term, before=None, since=None, until=None, read_state=None, flag_state=None, min_size_bytes=None, include_recipients=False, subject_contains='', importance=None, recipient_address='', sender_address='', extra_terms=(), correspondent=''):
    validity = mailbox_uidvalidity(client)
    if before and before.split(':')[0]!=validity:
        return {'ok':False,'stage':'imap','kind':'stale'}
    recipient_fields = ('To', 'Cc', 'Bcc')
    correspondent_fields = ('From',) + recipient_fields
    primary_fields = {'recipient': recipient_fields, 'sender': ('From',), 'correspondent': correspondent_fields}.get(field)
    exact_filters = []
    if primary_fields:
        exact_filters.append((primary_fields, search_address_key(term)))
    if sender_address:
        exact_filters.append((('From',), search_address_key(sender_address)))
    if recipient_address:
        exact_filters.append((recipient_fields, search_address_key(recipient_address)))
    if correspondent:
        exact_filters.append((correspondent_fields, search_address_key(correspondent)))
    criteria = ['UNDELETED']
    if since:
        criteria.extend(('SENTSINCE', imap_search_day(since)))
    if until:
        final_day = imap_search_day(until)
        criteria.extend(('OR', 'SENTBEFORE', final_day, 'SENTON', final_day))
    if read_state:
        criteria.append({'read': 'SEEN', 'unread': 'UNSEEN'}[read_state])
    if flag_state:
        criteria.append({'flagged': 'FLAGGED', 'unflagged': 'UNFLAGGED'}[flag_state])
    if min_size_bytes is not None:
        criteria.extend(('LARGER', str(min_size_bytes - 1)))
    def candidate_address(value):
        local, _, domain = value.rpartition('@')
        international = any(label.lower().startswith('xn--') for label in domain.split('.'))
        return mailbox_command(local + '@' if international else value)

    def recipient_criteria(address):
        return ('OR', 'TO', address, 'OR', 'CC', address, 'BCC', address)

    def correspondent_criteria(address):
        return ('OR', 'FROM', address, *recipient_criteria(address))

    if sender_address:
        criteria.extend(('FROM', candidate_address(sender_address)))
    if recipient_address:
        criteria.extend(recipient_criteria(candidate_address(recipient_address)))
    if correspondent:
        criteria.extend(correspondent_criteria(candidate_address(correspondent)))

    def utf8_search(key, value):
        client.literal = value.encode('utf-8')
        try:
            return client.uid('SEARCH', *((*criteria, key) if getattr(client, 'utf8_enabled', False) else ('CHARSET', 'UTF-8', *criteria, key)))
        except imaplib.IMAP4.abort:
            raise
        except imaplib.IMAP4.error:
            return 'NO', []

    def search_uids(rows):
        return {value.decode('ascii') for row in rows for value in (row or b'').split() if value.isdigit()}

    search_keys = {'all':'TEXT','from':'FROM','sender':'FROM','to':'TO','cc':'CC','bcc':'BCC','subject':'SUBJECT','body':'BODY'}
    extra_utf8 = []
    for entry in extra_terms:
        extra_field, value = entry['field'], entry['term']
        keys = ('TO', 'CC', 'BCC') if extra_field == 'recipients' else (search_keys[extra_field],)
        if value.isascii():
            quoted = mailbox_command(value)
            criteria.extend(recipient_criteria(quoted) if extra_field == 'recipients' else (keys[0], quoted))
        else:
            extra_utf8.append((keys, value))

    subject_uids = None
    if subject_contains:
        if subject_contains.isascii():
            criteria.extend(('SUBJECT', mailbox_command(subject_contains)))
        else:
            status, rows = utf8_search('SUBJECT', subject_contains)
            if status != 'OK':
                return {'ok':False,'kind':'search_unsupported'}
            subject_uids = search_uids(rows)
    if not term and subject_uids is not None:
        status = 'OK'
    elif not term:
        status, rows = client.uid('SEARCH', None, *criteria)
    elif field == 'correspondent':
        address = candidate_address(term)
        status, rows = client.uid('SEARCH', None, *criteria, *correspondent_criteria(address))
    elif field == 'recipient' or (field == 'recipients' and term.isascii()):
        address = candidate_address(term) if field == 'recipient' else mailbox_command(term)
        status, rows = client.uid('SEARCH', None, *criteria, *recipient_criteria(address))
    elif field == 'sender':
        status, rows = client.uid('SEARCH', None, *criteria, 'FROM', candidate_address(term))
    elif term.isascii():
        status, rows = client.uid('SEARCH', None, *criteria, search_keys[field], mailbox_command(term))
    else:
        keys = ('TO', 'CC', 'BCC') if field == 'recipients' else (search_keys[field],)
        rows = []
        for key in keys:
            status, results = utf8_search(key, term)
            if status != 'OK':
                return {'ok':False,'kind':'search_unsupported'}
            rows.extend(results)
    if status != 'OK':
        return {'ok':False,'kind':'search_unsupported'}
    matched_uids = search_uids(rows)
    if subject_uids is not None:
        matched_uids.intersection_update(subject_uids)
    for keys, value in extra_utf8:
        if not matched_uids:
            break
        extra_uids = set()
        for key in keys:
            status, rows = utf8_search(key, value)
            if status != 'OK':
                return {'ok':False,'kind':'search_unsupported'}
            extra_uids.update(search_uids(rows))
        matched_uids.intersection_update(extra_uids)
    uids = sorted(matched_uids,key=int,reverse=True)
    window = [uid for uid in uids if int(uid)<int(before.split(':')[1])] if before else uids
    selected = window[:30]
    matches = {}
    if selected:
        fields = 'FROM SUBJECT DATE IMPORTANCE X-PRIORITY'
        if field in ('recipient', 'correspondent') or recipient_address or correspondent or include_recipients:
            fields += ' TO CC BCC'
        status, headers = client.uid('FETCH', ','.join(selected), '(UID RFC822.SIZE FLAGS BODY.PEEK[HEADER.FIELDS ('+fields+')]<0.16384>)')
        if status != 'OK':
            raise imaplib.IMAP4.error('FETCH')
        for uid, (metadata, header) in imap_fetch_literals(headers, HEADER_FIELDS_SECTION).items():
            if uid not in selected or len(header) > 16_384:
                continue
            values = imap_flags(metadata)
            if values is not None and rb'\deleted' in values:
                continue
            parsed = BytesHeaderParser(policy=default).parsebytes(header)
            level = str(parsed.get('Importance', '')).strip().lower()
            if not level:
                priority = str(parsed.get('X-Priority', '')).strip()
                if re.match(r'^[12]\b', priority):
                    level = 'high'
                elif re.match(r'^[45]\b', priority):
                    level = 'low'
            if level not in ('high', 'low'):
                level = 'normal'
            if importance and level != importance:
                continue
            if any(not any(search_address_key(address) == expected for _, address in getaddresses(
                    [str(value) for name in fields for value in parsed.get_all(name, [])]))
                   for fields, expected in exact_filters):
                continue
            match = {'subject':str(parsed.get('Subject',''))[:998],'from':str(parsed.get('From',''))[:320]}
            if 'Date' in parsed:
                try:
                    match['sentDate'] = parsedate_to_datetime(str(parsed['Date'])).date().isoformat()
                except (ValueError, TypeError, OverflowError):
                    pass
            if level != 'normal':
                match['importance'] = level
            if include_recipients:
                match.update({field: str(parsed.get(field, ''))[:320] for field in ('to','cc','bcc') if field in parsed})
            size = IMAP_FETCH_SIZE.search(metadata)
            if size:
                match['size'] = int(size[1])
            if values is not None:
                match['unread'] = rb'\seen' not in values
                match['flagged'] = rb'\flagged' in values
            matches[uid] = match
    next_cursor = validity+':'+selected[-1] if len(window)>len(selected) else None
    return {'ok':True,'count':len(uids),'matches':[{'uid':validity+':'+uid,**matches[uid]} for uid in selected if uid in matches],
            'nextCursor':next_cursor}

def imap_flags(metadata):
    flags = re.search(rb'(?<=[ (])FLAGS \(([^)]*)\)', metadata, re.IGNORECASE)
    return set(flags[1].lower().split()) if flags else None

def read_inbox(client, known, sync_read=False, before=None, sync_flag=False, only=None, metadata_only=False):
    validity = mailbox_uidvalidity(client)
    if only and only.split(':')[0]!=validity:
        return {'ok':False,'stage':'imap','kind':'stale'}
    criteria = ('UNDELETED','UID',only.split(':')[1]) if only else ('UNDELETED',)
    status, data = client.uid('SEARCH', None, *criteria)
    if status != 'OK':
        raise imaplib.IMAP4.error('SEARCH')
    uids = [value.decode('ascii') for value in (data[0] or b'').split() if value.isdigit()]
    if only:
        uids = [uid for uid in uids if validity+':'+uid==only]
    uids.sort(key=int, reverse=True)
    older = before is not None
    previous_validity, _, previous_uid = (before or '').partition(':')
    if older and previous_validity == validity and previous_uid.isdigit():
        uids = [uid for uid in uids if int(uid) < int(previous_uid)]
    window = uids if older else uids[:100]
    candidates = [uid for uid in window if validity+':'+uid not in known][:30]
    selected = uids[:100] if (sync_read or sync_flag) and not older else candidates
    if sync_flag and not older:
        selected = list(dict.fromkeys([*selected, *(uid for uid in uids if validity+':'+uid in known)]))
    if not selected:
        return {'ok':True,'messages':[],'skipped':0,'flags':[],**({'olderCursor':None} if older else {})}
    status, metadata = client.uid('FETCH', ','.join(selected), '(UID RFC822.SIZE FLAGS)')
    if status != 'OK':
        raise imaplib.IMAP4.error('FETCH')
    sizes = {}
    requested = set(selected)
    for row in metadata:
        if not isinstance(row, bytes):
            continue
        uid = IMAP_FETCH_UID.search(row)
        size = IMAP_FETCH_SIZE.search(row)
        if uid and size:
            key = uid[1].decode('ascii')
            if key in requested:
                sizes[key] = (int(size[1]), imap_flags(row))
    fetched, skipped, total = [], 0, 0
    last_processed = None
    for uid in candidates:
        size, values = sizes.get(uid,(0,None))
        if values is not None and rb'\deleted' in values:
            last_processed = uid
            continue
        if not size:
            skipped += 1
            last_processed = uid
            continue
        if metadata_only:
            fetched.append({'uid':validity+':'+uid,'unread':rb'\seen' not in (values or set()),
                            'flagged':rb'\flagged' in (values or set()),'size':size})
            last_processed = uid
            continue
        large = size > 1_000_000
        if total + (IMAP_PREVIEW_LIMIT if large else size) > 2_000_000:
            if older:
                break
            continue
        body = fetch_mail_header(client,uid) if large else fetch_mail_body(client,uid,size)
        if body is None:
            skipped += 1
            last_processed = uid
            continue
        total += len(body)
        last_processed = uid
        fetched.append({'uid':validity+':'+uid,'unread':rb'\seen' not in (values or set()),
                        'flagged':rb'\flagged' in (values or set()),'eml':base64.b64encode(body).decode('ascii'),
                        **({'remoteSize':size} if large else {})})
    result = {'ok':True,'messages':fetched,'skipped':skipped}
    if older:
        has_more = last_processed is not None and any(
            int(uid) < int(last_processed) and validity+':'+uid not in known for uid in uids
        )
        result['olderCursor'] = validity+':'+last_processed if has_more else None
    if (sync_read or sync_flag) and not older:
        recent = set(uids[:100])
        result['flags'] = [{'uid':validity+':'+uid,
                            **({'unread':rb'\seen' not in values} if sync_read and uid in recent else {}),
                            **({'flagged':rb'\flagged' in values} if sync_flag else {})}
                           for uid,(_,values) in sizes.items()
                           if values is not None and rb'\deleted' not in values and (sync_flag or uid in recent)]
    return result

def fetch_mail_header(client, uid):
    fields = 'FROM TO CC REPLY-TO SUBJECT DATE MESSAGE-ID IN-REPLY-TO REFERENCES IMPORTANCE X-PRIORITY SENSITIVITY'
    status, rows = client.uid('FETCH',uid,f'(UID BODY.PEEK[HEADER.FIELDS ({fields})]<0.{IMAP_PREVIEW_LIMIT}>)')
    if status != 'OK':
        return None
    matching = imap_fetch_literals(rows, HEADER_FIELDS_SECTION).get(uid)
    body = matching[1] if matching else b''
    return body if len(body) <= IMAP_PREVIEW_LIMIT and body.endswith(b'\r\n\r\n') else None

def fetch_mail_body(client, uid, size):
    status, rows = client.uid('FETCH',uid,'(UID BODY.PEEK[]<0.'+str(size+1)+'>)')
    matching = imap_fetch_literals(rows, rb'BODY\[\]').get(uid) if status == 'OK' else None
    return matching[1] if matching and len(matching[1]) == size else None

def download_mail(client, qualified_uid):
    validity, uid = qualified_uid.split(':')
    if mailbox_uidvalidity(client)!=validity:
        return {'ok':False,'kind':'stale'}
    status, metadata = client.uid('FETCH',uid,'(UID RFC822.SIZE FLAGS)')
    if status != 'OK':
        return {'ok':False,'kind':'download_failed'}
    for row in metadata or []:
        if not isinstance(row,bytes):
            continue
        found = IMAP_FETCH_UID.search(row)
        size = IMAP_FETCH_SIZE.search(row)
        if not found or found[1].decode('ascii')!=uid or not size:
            continue
        values = imap_flags(row)
        if values is not None and rb'\deleted' in values:
            return {'ok':False,'kind':'download_missing'}
        size = int(size[1])
        if size>20_000_000:
            return {'ok':False,'kind':'download_size'}
        body = fetch_mail_body(client,uid,size)
        if body is None:
            return {'ok':False,'kind':'download_failed'}
        return {'ok':True,'eml':base64.b64encode(body).decode('ascii')}
    return {'ok':False,'kind':'download_missing'}

class InlineImageParser(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.images = []
    def handle_starttag(self, tag, attrs):
        if tag == 'img':
            self.images.append(attrs)
    def handle_startendtag(self, tag, attrs):
        self.handle_starttag(tag, attrs)

def validate_inline_images(html, files):
    parser = InlineImageParser()
    parser.feed(html or '')
    inline = [file for file in files if 'cid' in file or 'disposition' in file]
    if not inline:
        for attrs in parser.images:
            for key, value in attrs:
                if key == 'src' and re.sub(r'[\x00-\x20]', '', value or '').lower().startswith('cid:'):
                    raise ValueError('Missing inline image bytes')
        return []
    if not html or len(files) > 30:
        raise ValueError('Invalid inline images')
    ids = set()
    total = 0
    for file in files:
        data = base64.b64decode(file['content'], validate=True)
        total += len(data)
        if base64.b64encode(data).decode('ascii') != file['content'] or total > 2_000_000:
            raise ValueError('Invalid inline image encoding or size')
        if 'cid' not in file and 'disposition' not in file:
            continue
        cid = file.get('cid')
        if file.get('disposition') != 'inline' or not isinstance(cid, str) or not re.fullmatch(r'ol-inline-[a-f0-9]{32}@outlook-local\.invalid', cid) or cid in ids:
            raise ValueError('Invalid inline content ID')
        ids.add(cid)
        png = file['type'] == 'image/png' and data.startswith(b'\x89PNG\r\n\x1a\n')
        jpeg = file['type'] == 'image/jpeg' and data.startswith(b'\xff\xd8\xff') and data.endswith(b'\xff\xd9')
        if not png and not jpeg:
            raise ValueError('Inline image must be PNG or JPEG')
    seen = set()
    for values in parser.images:
        attrs = dict(values)
        if len(attrs) != len(values) or any(key not in ('src', 'alt', 'width', 'height') or not isinstance(value, str) or re.search(r'[\x00-\x1f\x7f]', value) for key, value in values):
            raise ValueError('Invalid inline image HTML')
        src = attrs.get('src', '')
        cid = src[4:] if src.startswith('cid:') else ''
        if cid not in ids or cid in seen:
            raise ValueError('Missing or duplicate inline image reference')
        seen.add(cid)
        if len(attrs.get('alt', '')) > 500:
            raise ValueError('Invalid inline alternative text')
        for key in ('width', 'height'):
            if key in attrs and (not re.fullmatch(r'[1-9]\d{0,3}', attrs[key]) or int(attrs[key]) > 4096):
                raise ValueError('Invalid inline image size')
    if seen != ids:
        raise ValueError('Unreferenced inline image')
    return inline

class MailSmtpUtf8Unavailable(smtplib.SMTPException):
    pass

def message_requires_smtp_utf8(config, payload=None):
    payload = payload or {}
    addresses = [config['email'], payload.get('replyTo', '')]
    for key in ('to', 'cc', 'bcc'):
        addresses.extend(payload.get(key, []))
    return any(isinstance(value, str) and not value.isascii() for value in addresses)

def smtp_utf8_options(client, required):
    if not required:
        return ()
    client.ehlo_or_helo_if_needed()
    if not client.has_extn('smtputf8') or not client.has_extn('8bitmime'):
        raise MailSmtpUtf8Unavailable('SMTPUTF8 and 8BITMIME required')
    return ('SMTPUTF8', 'BODY=8BITMIME')

def serialize_message(message, config, payload):
    return message.as_bytes(policy=SMTPUTF8 if message_requires_smtp_utf8(config, payload) else SMTP)

def build_message(config, payload, message_id=None, sent_date=None):
    inline_files = validate_inline_images(payload.get('html', ''), payload.get('files', []))
    message = EmailMessage()
    sender_name = payload.get('senderName')
    message['From'] = Address(display_name=sender_name,addr_spec=config['email']) if sender_name else config['email']
    if payload.get('requestReadReceipt') is True:
        message['Disposition-Notification-To'] = config['email']
    if payload.get('replyTo'):
        message['Reply-To'] = payload['replyTo']
    if payload.get('to'):
        message['To'] = ', '.join(payload['to'])
    if payload.get('cc'):
        message['Cc'] = ', '.join(payload['cc'])
    message['Subject'] = payload['subject']
    if payload.get('importance') in ('high','low'):
        message['Importance'] = payload['importance']
    sensitivity = {'personal':'Personal','private':'Private','confidential':'Company-Confidential'}.get(payload.get('sensitivity'))
    if sensitivity:
        message['Sensitivity'] = sensitivity
    message['Date'] = sent_date or formatdate(localtime=True)
    message['Message-ID'] = message_id or make_msgid(domain=config['email'].split('@')[-1])
    if payload.get('inReplyTo'):
        message['In-Reply-To'] = payload['inReplyTo']
    if payload.get('references'):
        message['References'] = ' '.join(payload['references'])
    message.set_content(payload['body'])
    if payload.get('html'):
        message.add_alternative(payload['html'], subtype='html')
        html_part = message.get_payload()[-1]
        for file in inline_files:
            main, sub = file['type'].split('/', 1)
            html_part.add_related(base64.b64decode(file['content'], validate=True), maintype=main, subtype=sub, cid='<'+file['cid']+'>', disposition='inline', filename=file['name'])
    for file in payload.get('files', []):
        if file in inline_files:
            continue
        main, sub = file['type'].split('/', 1)
        content = base64.b64decode(file['content'], validate=True)
        parameters = {}
        if file['type'] == 'text/calendar':
            preamble = content.upper().split(b'BEGIN:VEVENT', 1)[0].splitlines()
            if preamble[:1] == [b'BEGIN:VCALENDAR']:
                for method in ('REQUEST', 'REPLY', 'CANCEL'):
                    if ('METHOD:' + method).encode('ascii') in preamble:
                        parameters = {'method': method, 'charset': 'UTF-8'}
                        break
        message.add_attachment(content, maintype=main, subtype=sub, filename=file['name'], params=parameters)
    return message

def archive_sent(client, config, request):
    # This is a private transport handoff, never a renderer-supplied raw send.
    # Validate before any IMAP command; never reconstruct a sent MIME entity.
    try:
        encoded = request['sentWireBase64']
        if not isinstance(encoded, str) or len(encoded) > 8_000_000:
            return {'ok':False}
        wire = base64.b64decode(encoded, validate=True)
        if not wire or len(wire) > 6_000_000 or hashlib.sha256(wire).hexdigest() != request['sentWireSha256']:
            return {'ok':False}
        header = wire.split(b'\r\n\r\n', 1)[0]
        headers = (HeaderParser(policy=SMTPUTF8).parsestr(header.decode('utf-8')+'\r\n\r\n') if any(byte>127 for byte in header) else BytesHeaderParser(policy=default).parsebytes(header+b'\r\n\r\n'))
        if (headers.defects or headers.get_all('Bcc') or headers.get_all('Resent-Bcc') or
                headers.get_all('Message-ID') != [request['messageId']] or
                headers.get_all('Date') != [request['sentDate']] or
                len(headers.get_all('From', [])) != 1 or len(headers['From'].addresses) != 1 or
                headers['From'].addresses[0].addr_spec != config['email']):
            return {'ok':False}
    except (KeyError, ValueError, TypeError, AttributeError):
        return {'ok':False}
    mailbox = request['mailbox']
    open_inbox(client, config, mailbox, utf8_required=any(byte>127 for byte in header))
    status, rows = client.uid('SEARCH', None, 'HEADER', 'Message-ID', mailbox_command(request['messageId']))
    if status != 'OK':
        return {'ok':False}
    if any(isinstance(row,bytes) and row.strip() for row in rows or []):
        return {'ok':True}
    status, _ = client.append(wire_mailbox(client, mailbox), r'(\Seen)', None, wire)
    return {'ok':status=='OK'}

def perform(request):
    config, action = request['config'], request['action']
    if 'receiveOnly' in config and type(config['receiveOnly']) is not bool:
        return {'ok':False,'stage':'smtp','kind':'scope'}
    if config.get('receiveOnly') is True and action in ('send','send-sealed','prepare-smime','archive-sent','verify','verify-smtp'):
        return {'ok':False,'stage':'smtp','kind':'scope'}
    if action == 'prepare-smime' and message_requires_smtp_utf8(config, request.get('message')):
        return {'ok':False,'stage':'smtp','kind':'eai_protected_unsupported'}
    if action == 'prepare-smime':
        message = build_message(config, request['message'])
        wire = message.as_bytes(policy=SMTP)
        if len(wire) > 8_000_000:
            return {'ok': False, 'kind': 'size'}
        return {'ok': True, 'eml': base64.b64encode(wire).decode('ascii'), 'id': str(message['Message-ID']), 'sentDate': str(message['Date'])}
    if config.get('oauthProvider') == 'yahoo':
        if type(config.get('yahooReadOnly')) is not bool:
            return {'ok':False,'stage':'imap','kind':'auth'}
        if config['yahooReadOnly'] and action not in ('verify-imap','receive','search','search-open','download','folders'):
            return {'ok':False,'stage':'smtp' if action in ('send','verify','verify-smtp') else 'imap','kind':'auth'}
    context = mail_ssl_context(config)
    imap_actions = ('receive','search','search-open','download','folders','folder-create','folder-rename','folder-delete','seen','flagged','move','copy','archive-sent')
    pop = config.get('incomingProtocol') == 'pop3'
    if pop and action in ('verify','verify-pop3','verify-imap','receive','download'):
        result = pop_operation(config, context, action, request)
        if action != 'verify' or not result['ok']:
            return result
    elif pop and action in imap_actions:
        return {'ok':False,'stage':'pop3','kind':'unsupported'}
    if action in imap_actions:
        try:
            with imap_open(config,context) as client:
                if action == 'archive-sent':
                    return archive_sent(client,config,request)
                if action in ('folders','folder-create','folder-rename','folder-delete'):
                    imap_login(client, config)
                    if action == 'folder-create':
                        return create_mailbox(client, request['name'])
                    if action == 'folder-rename':
                        return rename_mailbox(client, request['mailbox'], request['name'])
                    if action == 'folder-delete':
                        return delete_mailbox(client, request['mailbox'])
                    complete = request.get('completeFolders') is True
                    try:
                        folders = list_mailboxes(client,complete)
                    except MailFolderListLimit:
                        return {'ok':False,'stage':'imap','kind':'folder_list_limit'}
                    return {'ok':True,'folders':folders,**({'foldersComplete':True} if complete else {})}
                open_inbox(client, config, request.get('mailbox','INBOX'), readonly=action not in ('seen','flagged','move','copy'))
                if action == 'search':
                    return search_mailbox(client,request['field'],request['term'],request.get('before'),request.get('since'),request.get('until'),request.get('readState'),request.get('flagState'),request.get('minSizeBytes'),include_recipients=request.get('includeRecipients') is True,subject_contains=request.get('subjectContains',''),importance=request.get('importance'),recipient_address=request.get('recipientAddress',''),sender_address=request.get('senderAddress',''),extra_terms=request.get('extraTerms',()),correspondent=request.get('correspondent',''))
                if action == 'search-open':
                    return read_inbox(client,set(),only=request['uid'],metadata_only=request.get('metadataOnly',False))
                if action == 'download':
                    return download_mail(client,request['uid'])
                if action in ('move','copy'):
                    return move_message(client,request['validity'],request['uid'],request['destination'],copy_only=action=='copy')
                if action == 'seen':
                    return update_message_flag(client,request['validity'],request['uids'],r'\Seen',not request['unread'])
                if action == 'flagged':
                    return update_message_flag(client,request['validity'],request['uids'],r'\Flagged',request['flagged'])
                return read_inbox(client, set(request['known']),request.get('syncRead',False),request.get('before'),request.get('syncFlag',False))
        except MailImapUtf8Unavailable:
            return {'ok':False,'stage':'imap','kind':'imap_utf8'}
        except (OSError, imaplib.IMAP4.error):
            return {'ok':False,'stage':'imap','kind':'connection'}
    if not pop and action in ('verify','verify-imap'):
        try:
            verify_imap(config, context)
        except ssl.SSLCertVerificationError:
            return {'ok':False,'stage':'imap','kind':'certificate'}
        except MailStartTlsRejected:
            return {'ok':False,'stage':'imap','kind':'starttls'}
        except MailImapUtf8Unavailable:
            return {'ok':False,'stage':'imap','kind':'imap_utf8'}
        except ImapMailboxUnavailable:
            return {'ok':False,'stage':'imap','kind':'mailbox'}
        except ssl.SSLError:
            return {'ok':False,'stage':'imap','kind':'tls'}
        except (OSError, imaplib.IMAP4.abort):
            return {'ok':False,'stage':'imap','kind':'connection'}
        except imaplib.IMAP4.error:
            return {'ok':False,'stage':'imap','kind':'auth'}
        if action == 'verify-imap':
            return {'ok':True}
    try:
        client = smtp_open(config, context)
        try:
            smtp_login(client, config)
            if action in ('verify','verify-smtp'):
                smtp_utf8_options(client, message_requires_smtp_utf8(config))
                return {'ok':True}
            sealed = request.get('sealed') if action == 'send-sealed' else None
            if action == 'send-sealed':
                from SealedTransport import SealedTransportMessage
                if not isinstance(sealed, dict) or set(sealed) != {'wireBase64','wireSha256','sender','recipients','messageId','sentDate','requestDeliveryReceipt'} or sealed['sender'] != config['email'] or type(sealed['requestDeliveryReceipt']) is not bool:
                    raise ValueError('Invalid private sealed transport')
                wire = base64.b64decode(sealed['wireBase64'], validate=True)
                transport = SealedTransportMessage(wire, expected_sha256=sealed['wireSha256'], sender=config['email'], recipients=sealed['recipients'])
                payload = {'requestDeliveryReceipt': sealed['requestDeliveryReceipt']}
                recipients = list(dict.fromkeys(sealed['recipients']))
                message = None
            else:
                payload = request['message']
                message = build_message(config,payload)
                recipients = list(dict.fromkeys(payload['to'] + payload.get('cc',[]) + payload.get('bcc',[])))
            utf8_options = smtp_utf8_options(client, message_requires_smtp_utf8(config, payload))
            options = {'mail_options': utf8_options} if utf8_options else {}
            delivery = {}
            if payload.get('requestDeliveryReceipt') is True:
                client.ehlo_or_helo_if_needed()
                supported = client.has_extn('dsn')
                if supported:
                    options = {'mail_options': (*utf8_options, 'RET=HDRS'), 'rcpt_options': ('NOTIFY=SUCCESS,FAILURE,DELAY',)}
                delivery['deliveryReceipt'] = 'requested' if supported else 'unsupported'
            if action != 'send-sealed':
                wire = serialize_message(message, config, payload)
            refused = client.sendmail(config['email'], recipients, wire, **options)
            sent_wire = ({'sentWireBase64':base64.b64encode(wire).decode('ascii'),
                          'sentWireSha256':hashlib.sha256(wire).hexdigest()}
                         if request.get('captureSentWire') is True else {})
            return {'ok':True,'id':sealed['messageId'] if action == 'send-sealed' else str(message['Message-ID']),'sentDate':sealed['sentDate'] if action == 'send-sealed' else str(message['Date']),
                    'refused':[address for address in recipients if address in refused], **delivery, **sent_wire}
        finally:
            # A failure on shutdown must not change a successful DATA result.
            client.close()
    except smtplib.SMTPRecipientsRefused:
        return {'ok':False,'stage':'smtp','kind':'recipient'}
    except smtplib.SMTPAuthenticationError:
        return {'ok':False,'stage':'smtp','kind':'auth'}
    except ssl.SSLCertVerificationError:
        return {'ok':False,'stage':'smtp','kind':'certificate'}
    except MailStartTlsRejected:
        return {'ok':False,'stage':'smtp','kind':'starttls'}
    except ssl.SSLError:
        return {'ok':False,'stage':'smtp','kind':'tls' if action in ('verify','verify-smtp') else 'connection'}
    except MailSmtpUtf8Unavailable:
        return {'ok':False,'stage':'smtp','kind':'smtputf8'}
    except (OSError,smtplib.SMTPException):
        return {'ok':False,'stage':'smtp','kind':'connection'}

if __name__ == '__main__':
    try:
        print(json.dumps(perform(json.load(sys.stdin))))
    except Exception:
        print(json.dumps({'ok':False,'kind':'internal'}))
