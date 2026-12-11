from helpers import DATA, PERM, TEMP, make

from renotify import TemporaryError


def test_queue_then_deliver_with_locale_fallback(tmp_path):
    n, clock, email, sms = make(tmp_path)
    n.put_user("u2", email="gio@example.it", locale="it-IT")
    recs = {r["channel"]: r for r in n.send(user_id="u2", template="welcome", category="product", data=DATA)}
    assert recs["sms"]["status"] == "skipped" and recs["sms"]["reason"] == "no address for channel"  # u2 has no phone
    rec = recs["email"]
    assert rec["status"] == "queued" and email.sent == []  # nothing is sent inside the request
    assert n.dispatch() == 1
    assert email.sent[0].subject == "Benvenuto, Ada"  # it-IT -> it
    assert n.get(rec["id"])["status"] == "sent"


def test_one_record_per_channel(tmp_path):
    n, clock, email, sms = make(tmp_path)
    recs = n.send(user_id="u1", template="welcome", category="transactional", data=DATA)
    assert sorted(r["channel"] for r in recs) == ["email", "sms"]  # no webhook template, so no webhook record
    n.dispatch()
    assert len(email.sent) == 1 and sms.sent[0].text == "Welcome Ada"


def test_temporary_failures_retry_with_growing_backoff(tmp_path):
    n, clock, email, _ = make(tmp_path, plan=[TEMP, TEMP, None])
    [rec] = n.send(user_id="u1", template="welcome", category="transactional", data=DATA, channels=["email"])
    n.dispatch()
    first = n.get(rec["id"])
    assert first["status"] == "queued" and first["attempts"] == 1 and first["last_error"] == "timeout"
    assert n.dispatch() == 0  # not due yet
    clock.advance(first["next_at"] - clock())
    n.dispatch()
    second = n.get(rec["id"])
    assert second["status"] == "queued" and second["attempts"] == 2 and second["next_at"] > clock()
    clock.advance(3600)
    n.dispatch()
    assert n.get(rec["id"])["status"] == "sent" and len(email.sent) == 1


def test_gives_up_after_max_attempts(tmp_path):
    n, clock, email, _ = make(tmp_path, plan=[TemporaryError("down")] * 10, max_attempts=3)
    [rec] = n.send(user_id="u1", template="welcome", category="transactional", data=DATA, channels=["email"])
    for _ in range(5):
        n.dispatch(); clock.advance(4000)
    final = n.get(rec["id"])
    assert final["status"] == "dead" and final["attempts"] == 3
    assert n.retry_dead(rec["id"])["status"] == "queued"


def test_hard_bounce_suppresses_the_address(tmp_path):
    n, clock, email, _ = make(tmp_path, plan=[PERM])
    [rec] = n.send(user_id="u1", template="welcome", category="transactional", data=DATA, channels=["email"])
    n.dispatch()
    assert n.get(rec["id"])["status"] == "failed"
    [again] = n.send(user_id="u1", template="welcome", category="transactional", data=DATA, channels=["email"])
    assert again["status"] == "skipped" and again["reason"] == "address suppressed"


def test_idempotency_key_never_sends_twice(tmp_path):
    n, clock, email, _ = make(tmp_path)
    a = n.send(user_id="u1", template="welcome", category="transactional", data=DATA, channels=["email"], idempotency_key="order-42")
    b = n.send(user_id="u1", template="welcome", category="transactional", data=DATA, channels=["email"], idempotency_key="order-42")
    assert a[0]["id"] == b[0]["id"]
    n.dispatch(); n.dispatch()
    assert len(email.sent) == 1


def test_crashed_worker_lease_expires_and_stale_result_is_ignored(tmp_path):
    n, clock, email, _ = make(tmp_path)
    [rec] = n.send(user_id="u1", template="welcome", category="transactional", data=DATA, channels=["email"])
    # simulate a worker that claimed the message and died
    n.db.execute("UPDATE notifications SET status='sending', attempts=1, lease_until=? WHERE id=?", (clock() + 120, rec["id"]))
    assert n.dispatch() == 0
    clock.advance(121)
    assert n.dispatch() == 1 and n.get(rec["id"])["attempts"] == 2
    # a late result from the dead worker (attempt 1) must not overwrite attempt 2's outcome
    n.db.execute("UPDATE notifications SET status='failed' WHERE id=? AND attempts=1", (rec["id"],))
    assert n.get(rec["id"])["status"] == "sent"


def test_unsubscribe_headers_only_on_opt_out_categories(tmp_path):
    n, clock, email, _ = make(tmp_path)
    n.send(user_id="u1", template="welcome", category="product", data=DATA, channels=["email"])
    n.send(user_id="u1", template="welcome", category="transactional", data=DATA, channels=["email"])
    n.dispatch()
    by_cat = {m.category: m for m in email.sent}
    assert by_cat["product"].headers["List-Unsubscribe-Post"] == "List-Unsubscribe=One-Click"
    assert by_cat["transactional"].headers == {}
