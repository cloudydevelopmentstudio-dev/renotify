"""HTTP API. Everything under /v1 needs an API key; /unsubscribe is public and protected by its HMAC token."""

import hashlib
import hmac
import os

from fastapi import Depends, FastAPI, Form, Header, HTTPException, Query, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import HTMLResponse, JSONResponse
from pydantic import BaseModel, Field

from .notifier import CHANNELS, NotFound, Notifier
from .templates import Template, TemplateError


class TemplateIn(BaseModel):
    subject: str = Field("", max_length=998)
    text: str = Field(..., max_length=100_000)
    html: str = Field("", max_length=100_000)


class UserIn(BaseModel):
    email: str | None = Field(None, max_length=254)
    phone: str | None = Field(None, pattern=r"^\+[1-9][0-9]{6,14}$")
    webhook_url: str | None = Field(None, max_length=2048)
    locale: str = Field("en", pattern=r"^[a-z]{2}(-[A-Z]{2})?$")
    timezone: str = "UTC"
    quiet_start: int | None = None
    quiet_end: int | None = None


class SendIn(BaseModel):
    user_id: str = Field(..., max_length=128)
    template: str = Field(..., max_length=64)
    category: str
    data: dict = Field(default_factory=dict)
    channels: list[str] | None = None
    idempotency_key: str | None = Field(None, max_length=128)


class PreferenceIn(BaseModel):
    category: str
    channel: str
    enabled: bool


def create_app(notifier: Notifier, api_keys: list[str]) -> FastAPI:
    digests = [hashlib.sha256(k.encode()).digest() for k in api_keys if len(k) >= 24]
    if not digests:
        raise ValueError("at least one API key of 24+ characters is required")
    app = FastAPI(title="renotify", version="0.1.0")
    app.state.notifier = notifier

    @app.exception_handler(RequestValidationError)
    async def invalid_request(request: Request, exc: RequestValidationError):
        # Never echo the client's input back: it can be unserializable (a body containing -Infinity made the
        # default handler answer 500; found by fuzzing) and reflecting input is how injection payloads travel.
        errors = [{"loc": list(e.get("loc", ())), "msg": e.get("msg", ""), "type": e.get("type", "")} for e in exc.errors()]
        return JSONResponse({"detail": errors}, status_code=422)

    def auth(authorization: str = Header("")) -> None:
        d = hashlib.sha256(authorization.removeprefix("Bearer ").strip().encode()).digest()
        if not authorization.startswith("Bearer ") or not any(hmac.compare_digest(d, k) for k in digests):
            raise HTTPException(401, "missing or invalid API key")

    def guard(fn, *a, **kw):
        try:
            return fn(*a, **kw)
        except NotFound as e:
            raise HTTPException(404, str(e)) from e
        except (ValueError, TemplateError) as e:
            raise HTTPException(422, str(e)) from e

    @app.get("/healthz")
    def health():
        return {"status": "ok", "notifications": notifier.stats()}

    @app.put("/v1/templates/{name}/{channel}/{locale}", dependencies=[Depends(auth)], status_code=204)
    def put_template(name: str, channel: str, locale: str, body: TemplateIn):
        guard(notifier.put_template, Template(name, channel, locale, body.subject, body.text, body.html))

    @app.put("/v1/users/{user_id}", dependencies=[Depends(auth)], status_code=204)
    def put_user(user_id: str, body: UserIn):
        guard(notifier.put_user, user_id, **body.model_dump())

    @app.get("/v1/users/{user_id}/preferences", dependencies=[Depends(auth)])
    def get_prefs(user_id: str):
        return notifier.preferences(user_id)

    @app.put("/v1/users/{user_id}/preferences", dependencies=[Depends(auth)])
    def put_pref(user_id: str, body: PreferenceIn):
        if body.channel not in CHANNELS:
            raise HTTPException(422, "unknown channel")
        guard(notifier.set_preference, user_id, body.category, body.channel, body.enabled)
        return notifier.preferences(user_id)

    @app.get("/v1/users/{user_id}/notifications", dependencies=[Depends(auth)])
    def history(user_id: str, limit: int = Query(50, ge=1, le=500)):
        return notifier.history(user_id, limit)

    @app.post("/v1/send", dependencies=[Depends(auth)], status_code=202)
    def send(body: SendIn):
        return guard(notifier.send, **body.model_dump())

    @app.get("/v1/notifications/{nid}", dependencies=[Depends(auth)])
    def get(nid: str):
        return guard(notifier.get, nid)

    @app.post("/v1/notifications/{nid}/retry", dependencies=[Depends(auth)])
    def retry(nid: str):
        return guard(notifier.retry_dead, nid)

    @app.post("/v1/suppressions", dependencies=[Depends(auth)], status_code=204)
    def suppress(address: str = Form(...), reason: str = Form("manual")):
        notifier.suppress(address, reason)

    @app.delete("/v1/suppressions/{address}", dependencies=[Depends(auth)], status_code=204)
    def unsuppress(address: str):
        notifier.unsuppress(address)

    page = "<!doctype html><meta charset=utf-8><title>Unsubscribe</title><body style='font-family:sans-serif;max-width:32rem;margin:4rem auto'><p>{}</p>"

    # GET shows a confirmation button (mail scanners follow links, so GET alone must not unsubscribe);
    # POST does it, which is also what RFC 8058 one-click unsubscribe from the mail client sends.
    @app.get("/unsubscribe", response_class=HTMLResponse)
    def unsubscribe_page(u: str, c: str, t: str):
        from html import escape
        form = (f"<form method=post><input type=hidden name=u value='{escape(u)}'><input type=hidden name=c value='{escape(c)}'>"
                f"<input type=hidden name=t value='{escape(t)}'><button>Unsubscribe from {escape(c)} messages</button></form>")
        return page.format(form)

    @app.post("/unsubscribe", response_class=HTMLResponse)
    def unsubscribe(u: str = Form(...), c: str = Form(...), t: str = Form(...)):
        try:
            ok = notifier.unsubscribe(u, c, t)
        except ValueError:
            ok = False
        if not ok:
            raise HTTPException(400, "invalid or expired unsubscribe link")
        return page.format("You're unsubscribed. You'll still get messages you can't opt out of, like receipts and security alerts.")

    return app


def from_env() -> FastAPI:
    """uvicorn renotify.server:from_env --factory"""
    from .transports import EmailTransport, SmsTransport, WebhookTransport
    env = os.environ
    transports = {}
    if env.get("SMTP_HOST"):
        transports["email"] = EmailTransport(env["SMTP_HOST"], int(env.get("SMTP_PORT", 587)), env.get("SMTP_USER", ""), env.get("SMTP_PASSWORD", ""), env["MAIL_FROM"],
                                             starttls=env.get("SMTP_STARTTLS", "true").lower() != "false")
    if env.get("SMS_URL"):
        transports["sms"] = SmsTransport(env["SMS_URL"], env["SMS_ACCOUNT"], env["SMS_TOKEN"], env["SMS_FROM"])
    transports["webhook"] = WebhookTransport(env["RENOTIFY_SECRET"])
    notifier = Notifier(env.get("RENOTIFY_DB", "renotify.db"), transports, env["RENOTIFY_SECRET"], public_url=env.get("PUBLIC_URL", "http://localhost:8000"))
    return create_app(notifier, [k for k in env.get("RENOTIFY_API_KEYS", "").split(",") if k])
