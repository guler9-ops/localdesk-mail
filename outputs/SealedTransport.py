"""Internal exact-byte transport primitive; no identity/send authorization is granted here."""
import hashlib
import re
from email.parser import BytesHeaderParser
from email.policy import default

class SealedTransportMessage:
    __slots__ = ('__wire', '__sender', '__recipients', '__sha256')

    def __init__(self, wire, *, expected_sha256, sender, recipients):
        if not isinstance(wire, (bytes, bytearray)) or not 0 < len(wire) <= 20_000_000:
            raise ValueError('Invalid sealed message size')
        value = bytes(wire)
        if not re.fullmatch(r'[0-9a-f]{64}', str(expected_sha256)) or hashlib.sha256(value).hexdigest() != expected_sha256:
            raise ValueError('Sealed bytes do not match the prepared digest')
        if not value.endswith(b'\r\n') or b'\r\n\r\n' not in value:
            raise ValueError('Canonical SMTP message required')
        header = value.split(b'\r\n\r\n', 1)[0]
        if len(header) > 256_000 or re.search(b'[\r\n]', header.replace(b'\r\n', b'')):
            raise ValueError('Invalid sealed headers')
        parsed = BytesHeaderParser(policy=default).parsebytes(header+b'\r\n\r\n')
        if parsed.defects or parsed.get_all('Bcc') or parsed.get_all('Resent-Bcc'):
            raise ValueError('Hidden recipients must remain outside sealed message headers')
        address = re.compile(r"[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+")
        def valid(item):
            return isinstance(item, str) and len(item) <= 254 and address.fullmatch(item)
        if not valid(sender) or not isinstance(recipients, (list, tuple)) or not 1 <= len(recipients) <= 150 or not all(valid(item) for item in recipients):
            raise ValueError('Invalid prepared SMTP envelope')
        source = parsed.get_all('From', [])
        if len(source) != 1 or source[0].defects or len(source[0].addresses) != 1 or source[0].addresses[0].addr_spec.lower() != sender.lower():
            raise ValueError('Prepared sender mismatch')
        self.__wire = value
        self.__sender = sender
        self.__recipients = tuple(dict.fromkeys(recipients))
        self.__sha256 = expected_sha256

    @property
    def sha256(self):
        return self.__sha256

    def __repr__(self):
        return '<SealedTransportMessage>'

    def send_smtp(self, client):
        # send_message would parse/serialize MIME again. sendmail(bytes) preserves
        # the sealed message; SMTP's mandatory dot-stuffing is transport framing.
        return client.sendmail(self.__sender, self.__recipients, self.__wire)

    def append_sent_copy(self, client, mailbox):
        # Caller must separately authorize/bind this exact selected server folder.
        return client.append(mailbox, r'(\Seen)', None, self.__wire)
