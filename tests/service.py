import json
import time
from urllib.parse import parse_qs, urlsplit

import pytest
from fastapi.testclient import TestClient
from helpers import SECRET, make

from renotify.server import create_app
from renotify.transports import PermanentError, check_public_url, sign, verify

KEY = "api-key-0123456789abcdefghijkl"
H = {"authorization": f"Bearer {KEY}"}


@pytest.fixture
def api(tmp_path):
    n, clock, email, sms = make(tmp_path)
    return TestClient(create_app(n, [KEY])), n, email


def test_api_key_required(api):
    c, *_ = api
    assert c.post("/v1/send", json={}).status_code == 401
    assert c.post("/v1/send", json={}, headers={"authorization": "Bearer nope-nope-nope-nope-nope-nope"}).status_code == 401
    assert c.get("/healthz").status_code == 200


def test_full_flow_over_http(api):
    c, n, email = api
    assert c.put("/v1/users/u9", json={"email": "z@example.com", "phone": "+15555550100"}, headers=H).status_code == 204
    r = c.post("/v1/send", json={"user_id": "u9", "template": "welcome", "category": "product", "data": {"name": "Zoe", "plan": {"name": "Free"}}}, headers=H)
    assert r.status_code == 202 and {x["channel"] for x in r.json()} == {"email", "sms"}
    n.dispatch()
    assert c.get(f"/v1/notifications/{r.json()[0]['id']}", headers=H).json()["status"] == "sent"
    assert len(c.get("/v1/users/u9/notifications", headers=H).json()) == 2


def test_errors_map_to_status_codes(api):
    c, *_ = api
    assert c.post("/v1/send", json={"user_id": "ghost", "template": "welcome", "category": "product"}, headers=H).status_code == 404
    assert c.post("/v1/send", json={"user_id": "u1", "template": "welcome", "category": "product", "data": {}}, headers=H).status_code == 422
    assert c.put("/v1/users/x", json={"phone": "12345"}, headers=H).status_code == 422
    assert c.put("/v1/templates/a/fax/en", json={"text": "x"}, headers=H).status_code == 422


def test_unsubscribe_link_from_the_email(api):
    c, n, email = api
    c.post("/v1/send", json={"user_id": "u1", "template": "welcome", "category": "marketing", "data": {"name": "A", "plan": {"name": "B"}}, "channels": ["email"]}, headers=H)
    n.dispatch()
    url = email.sent[0].headers["List-Unsubscribe"].strip("<>")
    q = {k: v[0] for k, v in parse_qs(urlsplit(url).query).items()}
    assert "Unsubscribe from marketing" in c.get("/unsubscribe", params=q).text  # GET only shows a button
    assert n.preferences("u1")["marketing"]["email"] is True
    assert c.post("/unsubscribe", data={**q, "t": "forged"}).status_code == 400
    assert c.post("/unsubscribe", data=q).status_code == 200
    assert n.preferences("u1")["marketing"]["email"] is False


def test_webhook_signature_and_replay_window():
    body = json.dumps({"id": "n1"}).encode()
    header = sign(SECRET, int(time.time()), body)
    assert verify(SECRET, header, body)
    assert not verify(SECRET, header, body + b" ")
    assert not verify("other-secret-0123456789abcdefghijkl", header, body)
    old = sign(SECRET, int(time.time()) - 3600, body)
    assert not verify(SECRET, old, body)


def test_webhooks_cannot_target_the_internal_network():
    for url in ["https://127.0.0.1/x", "https://10.0.0.5/x", "https://169.254.169.254/latest/meta-data", "http://example.com/x", "file:///etc/passwd"]:
        with pytest.raises(PermanentError):
            check_public_url(url)
