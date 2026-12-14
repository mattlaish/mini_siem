"""Optional TLS email transport. Uses the existing alert delivery worker."""
from email.headerregistry import Address
from email.errors import HeaderParseError
from email.message import EmailMessage
import json
import os
import re
import smtplib
import socket
import ssl
import threading
import time

import outbound


def settings():
    host = os.environ.get("MINISIEM_ALERT_SMTP_HOST", "").strip().lower()
    if not re.fullmatch(r"[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?", host):
        return {}
    try:
        sender, recipient = [
            _mailbox(os.environ.get("MINISIEM_ALERT_SMTP_" + field, ""))
            for field in ("FROM", "TO")
        ]
    except ValueError:
        return {}
    user = os.environ.get("MINISIEM_ALERT_SMTP_USER", "")
    secret = os.environ.get("MINISIEM_ALERT_SMTP_PASSWORD", "")
    if bool(user) != bool(secret) or any(len(s) > 1024 or not s.isascii() or any(ord(c) < 32 for c in s)
                                        for s in (user, secret)):
        return {}
    return {"url": "https://" + host + ":465", "sender": sender, "recipient": recipient,
            "user": user, "password": secret}


def _mailbox(value):
    if not 1 <= len(value) <= 254 or not value.isascii() or any(ord(c) <= 32 for c in value):
        raise ValueError("Invalid mail address")
    try:
        mailbox = Address(addr_spec=value)
    except (ValueError, HeaderParseError, IndexError) as exc:
        raise ValueError("Invalid mail address") from exc
    if not mailbox.username or not mailbox.domain:
        raise ValueError("Invalid mail address")
    return mailbox.addr_spec


def _message(settings, body, identity):
    if not re.fullmatch(r"[0-9a-f]{32}", identity):
        raise ValueError("Invalid delivery identity")
    data = json.loads(body)
    mail = EmailMessage()
    mail["From"] = settings["sender"]
    mail["To"] = settings["recipient"]
    mail["Subject"] = "[mini-SIEM] Alert " + str(int(data["alert_id"]))
    mail["Message-ID"] = "<" + identity + "@" + settings["sender"].rsplit("@", 1)[1] + ">"
    mail.set_content("\n".join((f"Alert: {data['alert_id']}", f"Rule: {data['rule']}",
                               f"Severity: {data['severity']}", f"Created: {data['created_at']}",
                               f"Evidence references: {data['evidence_count']}")))
    return mail


def send(settings, body, identity):
    """Return explicit SMTP acceptance/rejection. Disconnects stay ambiguous."""
    mail = _message(settings, body, identity)
    (_, host, port), addresses = outbound.resolve_destination(settings["url"])
    context = ssl.create_default_context()

    class PinnedSMTP(smtplib.SMTP_SSL):
        def _get_socket(self, remote_host, remote_port, timeout):
            last_error = None
            deadline = time.monotonic() + timeout
            for address in addresses[:4]:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    break
                try:
                    raw = socket.create_connection((address, remote_port), remaining)
                    try:
                        return self.context.wrap_socket(raw, server_hostname=remote_host)
                    except BaseException:
                        raw.close()
                        raise
                except OSError as exc:
                    last_error = exc
            raise OSError("Mail relay connection failed") from last_error

    relay = guard = None
    try:
        relay = PinnedSMTP(host, port, timeout=8, context=context)
        wire = relay.sock

        def shutdown():
            try:
                wire.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass

        guard = threading.Timer(20, shutdown)
        guard.daemon = True
        guard.start()
        if settings["user"]:
            relay.login(settings["user"], settings["password"])
        refused = relay.send_message(mail, from_addr=settings["sender"], to_addrs=[settings["recipient"]])
        if refused:
            code, _ = refused.get(settings["recipient"], (550, b""))
            if 400 <= code < 600:
                return code, ""
            raise OSError("Mail relay returned an invalid recipient result")
        return 250, "mail:" + identity
    except smtplib.SMTPRecipientsRefused as exc:
        code, _ = exc.recipients.get(settings["recipient"], (550, b""))
        if 400 <= code < 600:
            return code, ""
        raise OSError("Mail relay returned an invalid recipient result") from None
    except smtplib.SMTPResponseException as exc:
        if 400 <= exc.smtp_code < 600:
            return exc.smtp_code, ""
        raise OSError("Mail relay returned an invalid delivery result") from None
    finally:
        if guard:
            guard.cancel()
        if relay:
            relay.close()
