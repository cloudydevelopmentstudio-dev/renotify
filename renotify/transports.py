"""Delivery channels.

A transport takes one rendered message and either delivers it, raises TemporaryError (try again
later: timeouts, 5xx, rate limits) or raises PermanentError (never retry: bad address, 4xx). A
PermanentError with suppress=True also puts the address on the suppression list, the way a hard
email bounce should.
"""

import base64
import hashlib
import hmac
import ipaddress
import json
import smtplib
import socket
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from email.message import EmailMessage
from email.utils import make_msgid
from typing import Protocol


class TemporaryError(Exception):
    pass


class PermanentError(Exception):
    def __init__(self, message: str, suppress: bool = False):
        super().__init__(message)
        self.suppress = suppress


@dataclass
class Message:
    id: str
    channel: str
    address: str
    subject: str
    text: str
    html: str
    category: str
    headers: dict[str, str] = field(default_factory=dict)


class Transport(Protocol):
    def send(self, message: Message) -> str:
        """Deliver and return the provider's message id."""
        ...


class EmailTransport:
    """SMTP with STARTTLS. Adds RFC 8058 one-click unsubscribe headers when the message has them."""

    def __init__(self, host: str, port: int, username: str, password: str, sender: str, timeout: float = 15, starttls: bool = True):
        self.host, self.port, self.username, self.password, self.sender, self.timeout = host, port, username, password, sender, timeout
        self.starttls = starttls  # only turn off for a local development mail catcher

    def send(self, message: Message) -> str:
        mail = EmailMessage()
        mail["From"], mail["To"], mail["Subject"] = self.sender, message.address, message.subject
        mail["Message-ID"] = make_msgid(idstring=message.id)
        for k, v in message.headers.items():
            mail[k] = v
        mail.set_content(message.text)
        if message.html:
            mail.add_alternative(message.html, subtype="html")
        try:
            with smtplib.SMTP(self.host, self.port, timeout=self.timeout) as smtp:
                if self.starttls:
                    smtp.starttls()
                if self.username:
                    smtp.login(self.username, self.password)
                smtp.send_message(mail)
        except smtplib.SMTPRecipientsRefused as e:
            raise PermanentError(f"recipient refused: {e.recipients}", suppress=True) from e
        except smtplib.SMTPResponseException as e:
            if 500 <= e.smtp_code < 600:
                raise PermanentError(f"smtp {e.smtp_code}", suppress=e.smtp_code in (550, 551, 553)) from e
            raise TemporaryError(f"smtp {e.smtp_code}") from e
        except (OSError, smtplib.SMTPException) as e:
            raise TemporaryError(str(e)) from e
        return mail["Message-ID"]


def check_public_url(url: str, allow_private: bool = False) -> None:
    """Refuse webhook targets inside our own network (SSRF): loopback, private, link-local, metadata."""
    try:
        parts = urllib.parse.urlsplit(url)
        host, port = parts.hostname, parts.port
    except ValueError as e:  # "http://[" and bad ports raise here; found by fuzzing
        raise PermanentError(f"invalid webhook url: {e}") from None
    if parts.scheme not in ("https", "http") or not host:
        raise PermanentError("webhook url must be http(s) with a host")
    if allow_private:
        return
    if parts.scheme != "https":
        raise PermanentError("webhook url must use https")
    try:
        infos = socket.getaddrinfo(host, port or 443, proto=socket.IPPROTO_TCP)
    except socket.gaierror as e:
        raise TemporaryError(f"dns: {e}") from e
    for info in infos:
        ip = ipaddress.ip_address(str(info[4][0]).split("%")[0])
        if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:  # ::ffff:127.0.0.1 is 127.0.0.1
            ip = ip.ipv4_mapped
        # allow-list, not deny-list: only globally routable unicast. A deny-list missed 100.64.0.0/10
        # (shared address space, used inside many cloud networks); found by fuzzing.
        if not ip.is_global or ip.is_multicast:
            raise PermanentError(f"webhook host resolves to a non-public address ({ip})")


def sign(secret: str, timestamp: int, body: bytes) -> str:
    """Stripe-style signature: receivers recompute it and reject old timestamps to stop replays."""
    mac = hmac.new(secret.encode(), f"{timestamp}.".encode() + body, hashlib.sha256).hexdigest()
    return f"t={timestamp},v1={mac}"


def verify(secret: str, header: str, body: bytes, now: float | None = None, tolerance: int = 300) -> bool:
    """What a receiver runs. Constant-time comparison, five-minute replay window."""
    try:
        fields = dict(p.split("=", 1) for p in header.split(","))
        ts = int(fields["t"])
    except (ValueError, KeyError):
        return False
    if abs((now if now is not None else time.time()) - ts) > tolerance:
        return False
    return hmac.compare_digest(sign(secret, ts, body).encode(), header.encode("utf-8", "surrogatepass"))  # bytes: non-ASCII str raises


class WebhookTransport:
    """POSTs a signed JSON event to the recipient's URL (for customer integrations, Slack-style bots, push gateways)."""

    def __init__(self, secret: str, timeout: float = 10, allow_private: bool = False):
        self.secret, self.timeout, self.allow_private = secret, timeout, allow_private

    def send(self, message: Message) -> str:
        check_public_url(message.address, self.allow_private)
        body = json.dumps({"id": message.id, "category": message.category, "subject": message.subject, "text": message.text}).encode()
        req = urllib.request.Request(message.address, data=body, method="POST", headers={  # noqa: S310 - scheme checked by check_public_url
            "content-type": "application/json", "user-agent": "renotify",
            "x-renotify-id": message.id, "x-renotify-signature": sign(self.secret, int(time.time()), body)})
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:  # noqa: S310 - scheme checked above
                return resp.headers.get("x-request-id") or message.id
        except urllib.error.HTTPError as e:
            if e.code in (408, 425, 429) or e.code >= 500:
                raise TemporaryError(f"http {e.code}") from e
            raise PermanentError(f"http {e.code}", suppress=e.code in (404, 410)) from e
        except (urllib.error.URLError, TimeoutError, OSError) as e:
            raise TemporaryError(str(e)) from e


class SmsTransport:
    """Any SMS provider with a form-encoded HTTP API (Twilio-shaped: To, From, Body, basic auth)."""

    def __init__(self, url: str, account: str, token: str, sender: str, timeout: float = 10):
        if not url.startswith("https://"):
            raise ValueError("SMS provider URL must use https")
        self.url, self.account, self.token, self.sender, self.timeout = url, account, token, sender, timeout

    def send(self, message: Message) -> str:
        body = urllib.parse.urlencode({"To": message.address, "From": self.sender, "Body": message.text[:1600]}).encode()
        auth = base64.b64encode(f"{self.account}:{self.token}".encode()).decode()
        req = urllib.request.Request(self.url, data=body, method="POST", headers={"authorization": f"Basic {auth}", "content-type": "application/x-www-form-urlencoded"})  # noqa: S310 - https enforced in __init__
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:  # noqa: S310 - operator-configured URL
                return json.loads(resp.read() or b"{}").get("sid", message.id)
        except urllib.error.HTTPError as e:
            if e.code == 429 or e.code >= 500:
                raise TemporaryError(f"http {e.code}") from e
            raise PermanentError(f"http {e.code}", suppress=e.code == 400) from e
        except (urllib.error.URLError, TimeoutError, OSError) as e:
            raise TemporaryError(str(e)) from e
