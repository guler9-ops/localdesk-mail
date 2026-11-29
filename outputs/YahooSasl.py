"""Yahoo-only, read-only TLS/SASL verification. No send or mailbox mutation."""
import imaplib
import smtplib
import ssl
import re


class YahooVerificationError(Exception):
    def __init__(self, code, stage, message):
        super().__init__(message)
        self.code, self.stage = code, stage


def _payload(address, token, host, port):
    # RFC 5801 saslname escaping, not URL escaping. Token is opaque ASCII.
    name = address.replace("=", "=3D").replace(",", "=2C")
    return ("n,a=" + name + ",\x01host=" + host + "\x01port=" + str(port) +
            "\x01auth=Bearer " + token + "\x01\x01")


def verify(config, imap_factory=imaplib.IMAP4_SSL, smtp_factory=smtplib.SMTP_SSL):
    if not isinstance(config, dict) or set(config) - {"email", "accessToken", "sendAuthorized"}:
        raise YahooVerificationError("input", "config", "Ungültige Yahoo-Zugriffsfreigabe.")
    address, token = config.get("email"), config.get("accessToken")
    if (not isinstance(address, str) or len(address) > 254 or
            not re.fullmatch(r"[^\s@<>\x00-\x1f\x7f]+@[^\s@<>.]+(?:\.[^\s@<>.]+)+", address) or
            not address.isascii() or not isinstance(token, str) or
            not re.fullmatch(r"[!-~]{1,8192}", token) or
            type(config.get("sendAuthorized")) is not bool):
        raise YahooVerificationError("input", "config", "Ungültige Yahoo-Zugriffsfreigabe.")
    context = ssl.create_default_context()
    stage, incoming, outgoing = "incoming", None, None
    try:
        incoming = imap_factory("imap.mail.yahoo.com", 993, ssl_context=context, timeout=8)
        result, values = incoming.capability()
        capabilities = b" ".join(value for value in values if isinstance(value, bytes)).upper().split()
        if result != "OK" or b"AUTH=OAUTHBEARER" not in capabilities:
            raise YahooVerificationError("mechanism-unavailable", stage,
                                         "Yahoo bietet auf dieser Verbindung keine OAuth-Anmeldung an.")
        calls = [0]

        def imap_auth(challenge):
            calls[0] += 1
            if calls[0] > 2:
                raise YahooVerificationError("protocol", stage, "Die Yahoo-Anmeldeantwort ist ungültig.")
            if challenge:
                return b"\x01"  # Complete RFC7628 failure exchange; never resend bearer.
            if calls[0] != 1:
                raise YahooVerificationError("protocol", stage, "Die Yahoo-Anmeldung wurde nicht bestätigt.")
            return _payload(address, token, "imap.mail.yahoo.com", 993).encode("ascii")

        result, _ = incoming.authenticate("OAUTHBEARER", imap_auth)
        if result != "OK":
            raise YahooVerificationError("auth", stage, "Yahoo hat die Freigabe für den Empfang abgelehnt.")
        incoming.logout()
        incoming = None
        if config["sendAuthorized"]:
            stage = "smtp"
            outgoing = smtp_factory("smtp.mail.yahoo.com", 465, context=context, timeout=8)
            code, _ = outgoing.ehlo()
            methods = str(outgoing.esmtp_features.get("auth", "")).upper().split()
            if code != 250 or "OAUTHBEARER" not in methods:
                raise YahooVerificationError("mechanism-unavailable", stage,
                                             "Yahoo bietet für den Versand keine OAuth-Anmeldung an.")
            calls[0] = 0

            def smtp_auth(challenge=None):
                calls[0] += 1
                if calls[0] > 2:
                    raise YahooVerificationError("protocol", stage, "Die Yahoo-Anmeldeantwort ist ungültig.")
                if challenge:
                    return "\x01"
                if calls[0] != 1:
                    raise YahooVerificationError("protocol", stage, "Die Yahoo-Anmeldung wurde nicht bestätigt.")
                return _payload(address, token, "smtp.mail.yahoo.com", 465)

            code, _ = outgoing.auth("OAUTHBEARER", smtp_auth, initial_response_ok=False)
            if code != 235:
                raise YahooVerificationError("auth", stage, "Yahoo hat die Freigabe für den Versand abgelehnt.")
            outgoing.quit()
            outgoing = None
        return {"ok": True, "incoming": "verified", "smtp": "verified" if config["sendAuthorized"] else "not-requested"}
    except YahooVerificationError:
        raise
    except (ssl.SSLCertVerificationError, ssl.CertificateError):
        raise YahooVerificationError("certificate", stage, "Das Yahoo-Serverzertifikat konnte nicht sicher geprüft werden.") from None
    except ssl.SSLError:
        raise YahooVerificationError("tls", stage, "Die sichere Verbindung zu Yahoo konnte nicht hergestellt werden.") from None
    except (imaplib.IMAP4.error, smtplib.SMTPAuthenticationError):
        raise YahooVerificationError("auth", stage, "Yahoo hat diese Anmeldefreigabe abgelehnt.") from None
    except (OSError, smtplib.SMTPException):
        raise YahooVerificationError("connection", stage, "Yahoo konnte gerade nicht erreicht werden.") from None
    finally:
        # Close only, no retry/logout commands on incomplete protocol exchanges.
        if incoming is not None:
            try:
                incoming.shutdown()
            except Exception:
                pass
        if outgoing is not None:
            try:
                outgoing.close()
            except Exception:
                pass


if __name__ == "__main__":
    import json
    import sys
    try:
        raw = sys.stdin.buffer.read(20_001)
        if len(raw) > 20_000:
            raise ValueError("input too large")
        result = verify(json.loads(raw.decode("utf-8")))
    except YahooVerificationError as error:
        result = {"ok": False, "code": error.code, "stage": error.stage, "error": str(error)}
    except Exception:
        result = {"ok": False, "code": "input", "stage": "config", "error": "Die Yahoo-Verbindungsprüfung konnte nicht sicher gestartet werden."}
    sys.stdout.write(json.dumps(result, ensure_ascii=True))
