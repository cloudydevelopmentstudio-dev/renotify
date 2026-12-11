"""The notification pipeline: decide, queue, deliver, retry.

send() decides, for each channel, whether a message may go out at all (address known, not
suppressed, user hasn't opted out of the category, under the category's daily cap), renders it in
the user's language and queues it in SQLite. Nothing is delivered inside the request: dispatch()
(the worker) claims due messages with a lease, hands them to the transport and records the outcome,
retrying temporary failures with exponential backoff and jitter until max_attempts, then marking
them dead. Messages queued during a user's quiet hours are held until the quiet hours end.
"""

import base64
import hashlib
import hmac
import json
import random
import sqlite3
import threading
import time
import uuid
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from .templates import Template, TemplateError, render, validate
from .transports import Message, PermanentError, TemporaryError, Transport

CHANNELS = ("email", "sms", "webhook")
SCHEMA = """
CREATE TABLE IF NOT EXISTS templates (name TEXT, channel TEXT, locale TEXT, subject TEXT, text TEXT, html TEXT, updated_at REAL,
  PRIMARY KEY (name, channel, locale));
CREATE TABLE IF NOT EXISTS users (id TEXT PRIMARY KEY, email TEXT, phone TEXT, webhook_url TEXT, locale TEXT DEFAULT 'en',
  timezone TEXT DEFAULT 'UTC', quiet_start INTEGER, quiet_end INTEGER);
CREATE TABLE IF NOT EXISTS preferences (user_id TEXT, category TEXT, channel TEXT, enabled INTEGER, PRIMARY KEY (user_id, category, channel));
CREATE TABLE IF NOT EXISTS suppressions (address TEXT PRIMARY KEY, reason TEXT, at REAL);
CREATE TABLE IF NOT EXISTS notifications (id TEXT PRIMARY KEY, idem_key TEXT UNIQUE, user_id TEXT, category TEXT, channel TEXT, template TEXT,
  address TEXT, subject TEXT, text TEXT, html TEXT, status TEXT, reason TEXT, attempts INTEGER DEFAULT 0, next_at REAL, lease_until REAL,
  last_error TEXT, provider_id TEXT, created_at REAL, sent_at REAL);
CREATE INDEX IF NOT EXISTS due ON notifications (status, next_at);
CREATE INDEX IF NOT EXISTS per_user ON notifications (user_id, category, created_at);
"""


@dataclass(frozen=True)
class Category:
    """transactional: receipts, password resets. Can't be turned off, ignores quiet hours, no cap."""
    name: str
    opt_out: bool = True
    quiet_hours: bool = True
    max_per_day: int | None = None


DEFAULT_CATEGORIES = {
    "transactional": Category("transactional", opt_out=False, quiet_hours=False),
    "product": Category("product"),
    "marketing": Category("marketing", max_per_day=2),
}


class NotFound(LookupError):
    pass


@dataclass
class Notifier:
    db_path: str
    transports: dict[str, Transport]
    secret: str
    public_url: str = "http://localhost:8000"
    categories: dict[str, Category] = field(default_factory=lambda: dict(DEFAULT_CATEGORIES))
    max_attempts: int = 6
    base_delay: float = 30.0
    lease_seconds: float = 120.0
    now: Callable[[], float] = time.time
    rng: random.Random = field(default_factory=random.Random)

    def __post_init__(self):
        if len(self.secret) < 32:
            raise ValueError("secret must be at least 32 characters")
        self.db = sqlite3.connect(self.db_path, check_same_thread=False, isolation_level=None)
        self.db.row_factory = sqlite3.Row
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.executescript(SCHEMA)
        self.lock = threading.Lock()

    # ---------- templates, users, preferences ----------

    def put_template(self, t: Template) -> None:
        if t.channel not in CHANNELS:
            raise TemplateError(f"channel must be one of {CHANNELS}")
        validate(t)
        with self.lock:
            self.db.execute("INSERT OR REPLACE INTO templates VALUES (?,?,?,?,?,?,?)", (t.name, t.channel, t.locale, t.subject, t.text, t.html, self.now()))

    def _template(self, name: str, channel: str, locale: str) -> Template | None:
        # exact locale, then the language ("pt" for "pt-BR"), then English
        for loc in dict.fromkeys([locale, locale.split("-")[0], "en"]):
            r = self.db.execute("SELECT * FROM templates WHERE name=? AND channel=? AND locale=?", (name, channel, loc)).fetchone()
            if r:
                return Template(r["name"], r["channel"], r["locale"], r["subject"], r["text"], r["html"])
        return None

    def put_user(self, user_id: str, *, email: str | None = None, phone: str | None = None, webhook_url: str | None = None,
                 locale: str = "en", timezone: str = "UTC", quiet_start: int | None = None, quiet_end: int | None = None) -> None:
        try:
            ZoneInfo(timezone)
        except (ZoneInfoNotFoundError, ValueError) as e:
            raise ValueError(f"unknown timezone {timezone}") from e
        if (quiet_start is None) != (quiet_end is None) or any(h is not None and not 0 <= h <= 23 for h in (quiet_start, quiet_end)):
            raise ValueError("quiet hours: both start and end, 0-23")
        if email is not None and ("@" not in email or "\n" in email or "\r" in email):
            raise ValueError("invalid email")
        with self.lock:
            self.db.execute("INSERT OR REPLACE INTO users VALUES (?,?,?,?,?,?,?,?)", (user_id, email, phone, webhook_url, locale, timezone, quiet_start, quiet_end))

    def set_preference(self, user_id: str, category: str, channel: str, enabled: bool) -> None:
        cat = self._category(category)
        if not cat.opt_out and not enabled:
            raise ValueError(f"{category} notifications can't be turned off")
        with self.lock:
            self.db.execute("INSERT OR REPLACE INTO preferences VALUES (?,?,?,?)", (user_id, category, channel, int(enabled)))

    def preferences(self, user_id: str) -> dict[str, dict[str, bool]]:
        out = {c: dict.fromkeys(CHANNELS, True) for c in self.categories}
        for r in self.db.execute("SELECT category, channel, enabled FROM preferences WHERE user_id=?", (user_id,)):
            out.setdefault(r["category"], {})[r["channel"]] = bool(r["enabled"])
        return out

    def suppress(self, address: str, reason: str) -> None:
        with self.lock:
            self.db.execute("INSERT OR REPLACE INTO suppressions VALUES (?,?,?)", (address.lower(), reason, self.now()))

    def unsuppress(self, address: str) -> None:
        with self.lock:
            self.db.execute("DELETE FROM suppressions WHERE address=?", (address.lower(),))

    def _category(self, name: str) -> Category:
        if name not in self.categories:
            raise ValueError(f"unknown category {name}")
        return self.categories[name]

    # ---------- unsubscribe links ----------

    def unsubscribe_token(self, user_id: str, category: str) -> str:
        mac = hmac.new(self.secret.encode(), f"unsub:{user_id}:{category}".encode(), hashlib.sha256).digest()[:18]
        return base64.urlsafe_b64encode(mac).decode().rstrip("=")

    def unsubscribe_url(self, user_id: str, category: str) -> str:
        from urllib.parse import urlencode
        return f"{self.public_url}/unsubscribe?" + urlencode({"u": user_id, "c": category, "t": self.unsubscribe_token(user_id, category)})

    def unsubscribe(self, user_id: str, category: str, token: str) -> bool:
        # compared as bytes: compare_digest raises on non-ASCII str, which made forged links a 500 (found by fuzzing)
        if not hmac.compare_digest(self.unsubscribe_token(user_id, category).encode(), token.encode("utf-8", "surrogatepass")):
            return False
        if not self._category(category).opt_out:
            return False
        for ch in CHANNELS:
            self.set_preference(user_id, category, ch, False)
        return True

    # ---------- sending ----------

    def _quiet_until(self, user: sqlite3.Row, at: float) -> float:
        """If `at` falls in the user's quiet hours (their local time), the moment they end; otherwise `at`."""
        if user["quiet_start"] is None:
            return at
        tz = ZoneInfo(user["timezone"])
        local = datetime.fromtimestamp(at, tz)
        start, end, h = user["quiet_start"], user["quiet_end"], local.hour
        inside = (start <= h < end) if start < end else (h >= start or h < end)  # 22-7 wraps midnight
        if not inside:
            return at
        release = local.replace(hour=end, minute=0, second=0, microsecond=0)
        if release <= local:
            release += timedelta(days=1)
        return release.timestamp()

    def send(self, *, user_id: str, template: str, category: str, data: dict, channels: list[str] | None = None,
             idempotency_key: str | None = None) -> list[dict]:
        """Queue one notification per channel. Returns a record per channel, including the skipped ones and why."""
        cat = self._category(category)
        user = self.db.execute("SELECT * FROM users WHERE id=?", (user_id,)).fetchone()
        if not user:
            raise NotFound(f"user {user_id} not found")
        wanted = channels or list(CHANNELS)
        if bad := [c for c in wanted if c not in CHANNELS]:
            raise ValueError(f"unknown channel {bad[0]}")
        now = self.now()
        prefs = self.preferences(user_id).get(category, {})
        address_of = {"email": user["email"], "sms": user["phone"], "webhook": user["webhook_url"]}
        out: list[dict] = []
        with self.lock:
            for ch in wanted:
                idem = f"{idempotency_key}:{ch}" if idempotency_key else None
                if idem and (existing := self.db.execute("SELECT * FROM notifications WHERE idem_key=?", (idem,)).fetchone()):
                    out.append(self._view(existing))
                    continue
                t = self._template(template, ch, user["locale"])
                if t is None:
                    if channels:  # explicitly asked for a channel the template doesn't have
                        raise NotFound(f"template {template} has no {ch} version")
                    continue
                address = address_of[ch]
                status, reason = "queued", None
                if not address:
                    status, reason = "skipped", "no address for channel"
                elif self.db.execute("SELECT 1 FROM suppressions WHERE address=?", (address.lower(),)).fetchone():
                    status, reason = "skipped", "address suppressed"
                elif cat.opt_out and not prefs.get(ch, True):
                    status, reason = "skipped", "user opted out"
                elif cat.max_per_day is not None and self.db.execute(
                        "SELECT COUNT(*) FROM notifications WHERE user_id=? AND category=? AND channel=? AND status IN ('queued','sending','sent') AND created_at>?",
                        (user_id, category, ch, now - 86400)).fetchone()[0] >= cat.max_per_day:
                    status, reason = "skipped", "daily limit for category"
                rendered = render(t, {**data, "unsubscribe_url": self.unsubscribe_url(user_id, category)}) if status == "queued" else None
                next_at = self._quiet_until(user, now) if cat.quiet_hours else now
                nid = str(uuid.uuid4())
                self.db.execute("INSERT INTO notifications (id, idem_key, user_id, category, channel, template, address, subject, text, html, status, reason, next_at, created_at)"
                                " VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                                (nid, idem, user_id, category, ch, template, address, rendered and rendered.subject, rendered and rendered.text,
                                 rendered and rendered.html, status, reason or ("held for quiet hours" if next_at > now else None), next_at, now))
                out.append(self._view(self.db.execute("SELECT * FROM notifications WHERE id=?", (nid,)).fetchone()))
        if not out:
            raise NotFound(f"template {template} not found for any channel")
        return out

    # ---------- delivery ----------

    def _backoff(self, attempts: int) -> float:
        """30s, 1m, 2m, 4m... capped at 1h, with full jitter so a provider outage doesn't cause a retry stampede."""
        return self.rng.uniform(0.5, 1.0) * min(3600.0, self.base_delay * 2 ** (attempts - 1))

    def dispatch(self, limit: int = 50) -> int:
        """Deliver due messages. Safe to call from several workers: claiming is a conditional update."""
        now = self.now()
        with self.lock:
            # a worker that died mid-send leaves 'sending' with an expired lease: put it back
            self.db.execute("UPDATE notifications SET status='queued' WHERE status='sending' AND lease_until<?", (now,))
            due = [r["id"] for r in self.db.execute("SELECT id FROM notifications WHERE status='queued' AND next_at<=? ORDER BY next_at LIMIT ?", (now, limit))]
            claimed = []
            for nid in due:
                cur = self.db.execute("UPDATE notifications SET status='sending', attempts=attempts+1, lease_until=? WHERE id=? AND status='queued'",
                                      (now + self.lease_seconds, nid))
                if cur.rowcount:
                    claimed.append(self.db.execute("SELECT * FROM notifications WHERE id=?", (nid,)).fetchone())
        for row in claimed:
            self._deliver(row)
        return len(claimed)

    def _deliver(self, row: sqlite3.Row) -> None:
        transport = self.transports.get(row["channel"])
        headers = {}
        if row["channel"] == "email" and self.categories[row["category"]].opt_out:
            url = self.unsubscribe_url(row["user_id"], row["category"])
            headers = {"List-Unsubscribe": f"<{url}>", "List-Unsubscribe-Post": "List-Unsubscribe=One-Click"}
        msg = Message(row["id"], row["channel"], row["address"], row["subject"] or "", row["text"] or "", row["html"] or "", row["category"], headers)
        update, args = None, ()
        try:
            if transport is None:
                raise PermanentError(f"no transport configured for {row['channel']}")
            provider_id = transport.send(msg)
            update, args = "status='sent', sent_at=?, provider_id=?, last_error=NULL", (self.now(), provider_id)
        except PermanentError as e:
            if e.suppress:
                self.suppress(row["address"], str(e))
            update, args = "status='failed', last_error=?", (str(e),)
        except TemporaryError as e:
            if row["attempts"] >= self.max_attempts:
                update, args = "status='dead', last_error=?", (str(e),)
            else:
                update, args = "status='queued', next_at=?, last_error=?", (self.now() + self._backoff(row["attempts"]), str(e))
        except Exception as e:  # a bug in a transport must not leave the message stuck in 'sending'
            update, args = "status='queued', next_at=?, last_error=?", (self.now() + self._backoff(row["attempts"]), f"unexpected: {e}")
        with self.lock:
            # fenced by attempt number: if the lease expired and another worker re-claimed it, this result is stale
            self.db.execute(f"UPDATE notifications SET {update}, lease_until=NULL WHERE id=? AND attempts=?", (*args, row["id"], row["attempts"]))  # noqa: S608

    # ---------- reading ----------

    @staticmethod
    def _view(r: sqlite3.Row) -> dict:
        return {k: r[k] for k in ("id", "user_id", "category", "channel", "template", "status", "reason", "attempts", "last_error", "created_at", "sent_at", "next_at")}

    def get(self, nid: str) -> dict:
        r = self.db.execute("SELECT * FROM notifications WHERE id=?", (nid,)).fetchone()
        if not r:
            raise NotFound("notification not found")
        return self._view(r)

    def history(self, user_id: str, limit: int = 50) -> list[dict]:
        return [self._view(r) for r in self.db.execute("SELECT * FROM notifications WHERE user_id=? ORDER BY created_at DESC LIMIT ?", (user_id, limit))]

    def stats(self) -> dict:
        return {r[0]: r[1] for r in self.db.execute("SELECT status, COUNT(*) FROM notifications GROUP BY status")}

    def retry_dead(self, nid: str) -> dict:
        with self.lock:
            cur = self.db.execute("UPDATE notifications SET status='queued', attempts=0, next_at=? WHERE id=? AND status='dead'", (self.now(), nid))
        if not cur.rowcount:
            raise NotFound("no dead notification with that id")
        return self.get(nid)


def dumps(o) -> str:
    return json.dumps(o, separators=(",", ":"))
