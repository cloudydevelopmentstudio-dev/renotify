"""Property-based fuzzing of what users and other services can reach: templates (written by staff,
filled with user data), webhook signatures, the SSRF guard on webhook URLs, unsubscribe links and the
HTTP API. Invariants: no unexpected exceptions, no 500s, nothing forged accepted, no private address
allowed. FUZZ_EXAMPLES scales the run."""

import json
import os
import socket
import time
from unittest import mock
from urllib.parse import quote

from fastapi.testclient import TestClient
from helpers import SECRET, make
from hypothesis import HealthCheck, Phase, given, settings
from hypothesis import strategies as st

from renotify.server import create_app
from renotify.templates import Template, TemplateError, render, validate
from renotify.transports import PermanentError, TemporaryError, check_public_url, sign, verify

N = int(os.environ.get("FUZZ_EXAMPLES", "300"))
# no shrinking phase: it can take forever when the interesting input is a slow one
FUZZ = settings(max_examples=N, deadline=None, database=None, suppress_health_check=list(HealthCheck), phases=[Phase.explicit, Phase.generate])
COUNT: dict[str, int] = {}


def count(name: str) -> None:
    COUNT[name] = COUNT.get(name, 0) + 1


scalars = st.none() | st.booleans() | st.integers() | st.floats(allow_nan=True) | st.text(max_size=40)
json_values = st.recursive(scalars, lambda c: st.lists(c, max_size=4) | st.dictionaries(st.text(max_size=10), c, max_size=4), max_leaves=15)
template_text = st.one_of(st.text(max_size=120), st.lists(st.sampled_from(["{{ name }}", "{{name}}", "{{ a.b }}", "{{", "}}", "{{ 1x }}", "{{ a..b }}",
                                                                          "Hello ", "<b>", "\r\n", "{{ __class__ }}", " "]), max_size=12).map("".join))


@FUZZ
@given(subject=template_text, text=template_text, html=template_text, data=st.dictionaries(st.text(max_size=8), json_values, max_size=5))
def test_templates_validate_and_render_safely(subject, text, html, data):
    count("templates")
    t = Template("t1", "email", "en", subject, text, html)
    try:
        validate(t)
        out = render(t, data)
    except TemplateError:
        return
    assert "\r" not in out.subject and "\n" not in out.subject  # no header injection
    for value in data.values():  # every inserted value is escaped in HTML
        if isinstance(value, str) and "<" in value and "{{" in html:
            assert value not in out.html or "<" not in value


@FUZZ
@given(body=st.binary(max_size=300), header=st.one_of(st.text(max_size=120), st.builds(lambda v: f"t={int(time.time())},v1={v}", st.text(max_size=80))))
def test_webhook_verify_rejects_everything_unsigned(body, header):
    count("webhook signatures")
    assert verify(SECRET, header, body) is False


@FUZZ
@given(body=st.binary(min_size=1, max_size=300), at=st.integers(min_value=0))
def test_webhook_signature_breaks_on_any_change(body, at):
    count("webhook signatures")
    header = sign(SECRET, int(time.time()), body)
    assert verify(SECRET, header, body)
    bad = bytearray(body)
    bad[at % len(bad)] ^= 0x01
    assert not verify(SECRET, header, bytes(bad))


PRIVATE = ["127.0.0.1", "10.1.2.3", "172.16.5.4", "192.168.0.10", "169.254.169.254", "0.0.0.0", "::1", "fc00::1", "fe80::1", "100.64.0.1",
           "::ffff:127.0.0.1", "::ffff:169.254.169.254", "198.18.0.1", "224.0.0.1", "fe80::1%eth0"]


@FUZZ
@given(url=st.one_of(st.text(max_size=100), st.builds(lambda s, h, p: f"{s}://{h}{p}", st.sampled_from(["https", "http", "file", "ftp", "gopher", "HTTPS", ""]),
                                                        st.text(max_size=30), st.text(max_size=20))),
       resolves_to=st.sampled_from(PRIVATE + ["93.184.216.34"]))
def test_ssrf_guard_never_lets_a_private_address_through(url, resolves_to):
    # DNS is faked: whatever the host name, it resolves to the chosen address (a DNS-rebinding attacker controls this)
    count("SSRF guard")
    family = socket.AF_INET6 if ":" in resolves_to else socket.AF_INET
    with mock.patch("socket.getaddrinfo", return_value=[(family, socket.SOCK_STREAM, 6, "", (resolves_to, 443))]):
        try:
            check_public_url(url)
        except (PermanentError, TemporaryError):
            return
    assert resolves_to == "93.184.216.34", f"{url} resolving to {resolves_to} was allowed"


KEY = "api-key-0123456789abcdefghijkl"
_api = None


def api(tmp_path_factory=None):
    global _api
    if _api is None:
        import tempfile
        from pathlib import Path
        n, *_ = make(Path(tempfile.mkdtemp()))
        # entered once: a TestClient used without "with" starts a new thread per request, and thousands of them stall the run
        _api = (TestClient(create_app(n, [KEY]), raise_server_exceptions=False).__enter__(), n)
    return _api


@FUZZ
@given(u=st.text(max_size=40), c=st.text(max_size=20), t=st.text(max_size=40))
def test_unsubscribe_links_cannot_be_forged(u, c, t):
    count("unsubscribe links")
    client, n = api()
    r = client.post("/unsubscribe", data={"u": u, "c": c, "t": t})
    assert r.status_code in (400, 422), r.status_code
    assert client.get("/unsubscribe", params={"u": u, "c": c, "t": t}).status_code < 500


ROUTES = [("POST", "/v1/send"), ("PUT", "/v1/users/{x}"), ("PUT", "/v1/users/{x}/preferences"), ("PUT", "/v1/templates/{x}/email/en"),
          ("GET", "/v1/notifications/{x}"), ("POST", "/v1/notifications/{x}/retry"), ("GET", "/v1/users/{x}/notifications")]


@FUZZ
@given(route=st.sampled_from(ROUTES), body=json_values, seg=st.text(max_size=40), authed=st.booleans(), raw=st.one_of(st.none(), st.binary(max_size=200)))
def test_http_api_never_crashes(route, body, seg, authed, raw):
    count("HTTP endpoints")
    client, _ = api()
    method, path = route
    path = path.replace("{x}", quote(seg, safe="") or "x")
    headers = {"authorization": f"Bearer {KEY}", "content-type": "application/json"} if authed else {"content-type": "application/json"}
    try:
        content = raw if raw is not None else json.dumps(body, allow_nan=True)
    except (TypeError, ValueError):
        return
    r = client.request(method, path, content=content, headers=headers)
    assert r.status_code < 500, f"{method} {path} -> {r.status_code} {r.text[:300]}"


def test_regression_bugs_found_by_fuzzing():
    """Non-ASCII signatures and unsubscribe tokens raised TypeError (500), a malformed URL raised
    ValueError, and 100.64.0.0/10 and IPv4-mapped IPv6 addresses got past the SSRF guard."""
    import pytest
    assert verify(SECRET, f"t={int(time.time())},v1=éé", b"{}") is False
    client, _ = api()
    assert client.post("/unsubscribe", data={"u": "x", "c": "marketing", "t": "é"}).status_code == 400
    with pytest.raises(PermanentError):
        check_public_url("http://[")
    for addr in ["100.64.0.1", "::ffff:127.0.0.1"]:
        family = socket.AF_INET6 if ":" in addr else socket.AF_INET
        with mock.patch("socket.getaddrinfo", return_value=[(family, socket.SOCK_STREAM, 6, "", (addr, 443))]):
            with pytest.raises(PermanentError):
                check_public_url("https://example.com/hook")


def test_regression_infinity_in_a_body_is_a_422_not_a_500():
    """A body containing -Infinity is valid for Python's JSON parser; echoing it back in the validation error crashed the
    default handler (found by fuzzing). Errors no longer contain the client's input."""
    client, _ = api()
    r = client.post("/v1/send", content=b'[{"a": -Infinity}]', headers={"authorization": f"Bearer {KEY}", "content-type": "application/json"})
    assert r.status_code == 422 and "Infinity" not in r.text
