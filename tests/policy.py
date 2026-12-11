from datetime import datetime
from zoneinfo import ZoneInfo

import pytest
from helpers import DATA, make


def test_opt_out_is_per_category_and_channel(tmp_path):
    n, clock, email, sms = make(tmp_path)
    n.set_preference("u1", "product", "email", False)
    recs = {r["channel"]: r for r in n.send(user_id="u1", template="welcome", category="product", data=DATA)}
    assert recs["email"]["reason"] == "user opted out" and recs["sms"]["status"] == "queued"


def test_transactional_cannot_be_turned_off(tmp_path):
    n, *_ = make(tmp_path)
    with pytest.raises(ValueError, match="can't be turned off"):
        n.set_preference("u1", "transactional", "email", False)


def test_marketing_daily_cap(tmp_path):
    n, clock, *_ = make(tmp_path)
    statuses = [n.send(user_id="u1", template="welcome", category="marketing", data=DATA, channels=["email"])[0]["status"] for _ in range(3)]
    assert statuses == ["queued", "queued", "skipped"]
    clock.advance(86_401)
    assert n.send(user_id="u1", template="welcome", category="marketing", data=DATA, channels=["email"])[0]["status"] == "queued"


def test_quiet_hours_hold_until_morning_in_the_users_timezone(tmp_path):
    n, clock, email, _ = make(tmp_path)
    n.put_user("night", email="n@example.com", timezone="Europe/Rome", quiet_start=22, quiet_end=7)
    rome = ZoneInfo("Europe/Rome")
    clock.t = datetime(2026, 3, 10, 23, 30, tzinfo=rome).timestamp()
    [held] = n.send(user_id="night", template="welcome", category="product", data=DATA, channels=["email"])
    assert held["reason"] == "held for quiet hours"
    assert datetime.fromtimestamp(held["next_at"], rome) == datetime(2026, 3, 11, 7, 0, tzinfo=rome)
    assert n.dispatch() == 0
    # receipts ignore quiet hours
    [now] = n.send(user_id="night", template="welcome", category="transactional", data=DATA, channels=["email"])
    assert now["next_at"] == clock() and n.dispatch() == 1


def test_unsubscribe_token(tmp_path):
    n, *_ = make(tmp_path)
    token = n.unsubscribe_token("u1", "marketing")
    assert not n.unsubscribe("u1", "marketing", token[:-1] + ("A" if token[-1] != "A" else "B"))
    assert not n.unsubscribe("u2", "marketing", token)  # token is bound to the user
    assert n.unsubscribe("u1", "marketing", token)
    assert n.preferences("u1")["marketing"] == {"email": False, "sms": False, "webhook": False}
    assert not n.unsubscribe("u1", "transactional", n.unsubscribe_token("u1", "transactional"))


def test_input_validation(tmp_path):
    n, *_ = make(tmp_path)
    with pytest.raises(ValueError):
        n.put_user("x", email="a@b.c", timezone="Mars/Olympus")
    with pytest.raises(ValueError):
        n.put_user("x", email="a@b.c", quiet_start=22)
    with pytest.raises(ValueError):
        n.put_user("x", email="a@b.c\r\nBcc: x@y.z")
    with pytest.raises(ValueError, match="unknown category"):
        n.send(user_id="u1", template="welcome", category="spam", data=DATA)
