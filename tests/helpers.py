"""Shared test fixtures: a controllable clock and a transport that records or fails on demand."""

import random

from renotify import Notifier, PermanentError, Template, TemporaryError

SECRET = "test-secret-0123456789abcdefghijklmnop"


class Clock:
    def __init__(self, t: float = 1_767_225_600.0):  # 2026-01-01 00:00 UTC
        self.t = t

    def __call__(self) -> float:
        return self.t

    def advance(self, seconds: float) -> None:
        self.t += seconds


class FakeTransport:
    """Delivers into a list. `plan` is consumed one entry per call: None = success, or an exception to raise."""

    def __init__(self, plan=None):
        self.sent, self.plan = [], list(plan or [])

    def send(self, message):
        if self.plan:
            outcome = self.plan.pop(0)
            if outcome is not None:
                raise outcome
        self.sent.append(message)
        return f"prov-{len(self.sent)}"


def make(tmp_path, plan=None, **kw):
    clock = Clock()
    email, sms, hook = FakeTransport(plan), FakeTransport(), FakeTransport()
    n = Notifier(str(tmp_path / "n.db"), {"email": email, "sms": sms, "webhook": hook}, SECRET, now=clock, rng=random.Random(1), **kw)
    n.put_template(Template("welcome", "email", "en", "Welcome, {{ name }}", "Hi {{ name }}, your plan is {{ plan.name }}.", "<p>Hi {{ name }}</p>"))
    n.put_template(Template("welcome", "email", "it", "Benvenuto, {{ name }}", "Ciao {{ name }}, il tuo piano è {{ plan.name }}."))
    n.put_template(Template("welcome", "sms", "en", "", "Welcome {{ name }}"))
    n.put_user("u1", email="ada@example.com", phone="+393331234567", locale="en")
    return n, clock, email, sms


DATA = {"name": "Ada", "plan": {"name": "Pro"}}
TEMP, PERM = TemporaryError("timeout"), PermanentError("mailbox does not exist", suppress=True)
