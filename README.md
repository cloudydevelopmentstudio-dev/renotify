# renotify

[![ci](https://github.com/cloudydevelopmentstudio-dev/renotify/actions/workflows/ci.yml/badge.svg)](https://github.com/cloudydevelopmentstudio-dev/renotify/actions/workflows/ci.yml)

renotify is the service that sends your product's emails, text messages and webhooks: the receipt after a payment, the password reset, the "your export is ready", the weekly newsletter. Your backend says *what* happened and *to whom*; renotify decides whether the message may go out, writes it in the user's language, delivers it, retries when the provider is down, and stops when the user asked it to stop.

Python 3.12, FastAPI and SQLite. One small service plus a worker, no broker.

---

## What happens when you send

```
POST /v1/send { user_id, template: "welcome", category: "product", data: {...} }
         │
         ├─ for each channel the template exists for (email, sms, webhook):
         │     no address for this channel?           → skipped
         │     address on the suppression list?       → skipped   (hard bounces end up here)
         │     user opted out of this category?       → skipped
         │     over the category's daily cap?         → skipped
         │     render in the user's locale            (pt-BR → pt → en)
         │     inside the user's quiet hours?         → held until they end, in their timezone
         └─ queued                                     202, one record per channel with the reason

worker: claim due messages with a lease → transport
         delivered                → sent
         temporary failure        → retried: 30s, 1m, 2m, 4m ... (capped at 1h, with jitter)
         permanent failure        → failed, and the address is suppressed if it was a hard bounce
         still failing after 6    → dead, can be retried by hand
```

Nothing is sent inside the HTTP request, so a slow mail provider never slows down your checkout.

## Categories

| Category | Can the user turn it off? | Quiet hours | Daily cap |
|---|---|---|---|
| `transactional` (receipts, password resets, security alerts) | No | Ignored | None |
| `product` (feature updates, reminders) | Yes | Respected | None |
| `marketing` (newsletters, offers) | Yes | Respected | 2 per day |

Categories are plain configuration; add your own.

## Templates

```
PUT /v1/templates/welcome/email/en
{ "subject": "Welcome, {{ name }}", "text": "Hi {{ name }}, you're on the {{ plan.name }} plan.", "html": "<p>Hi {{ name }}</p>" }
```

The template language is deliberately tiny: `{{ name }}` and `{{ plan.name }}`, nothing else. Templates are often edited by people who aren't engineers, so they can't run code, call methods or read anything that wasn't passed in. In HTML every value is escaped. A missing variable is an error at send time, so "Hello {{ name }}" never goes out as "Hello ". A subject that would contain a line break (header injection through user data) is refused. `{{ unsubscribe_url }}` is always available.

## Unsubscribe that works

Every email in a category the user can opt out of carries `List-Unsubscribe` and `List-Unsubscribe-Post: List-Unsubscribe=One-Click` (RFC 8058), which Gmail and Yahoo require from bulk senders. The link is signed with HMAC and bound to the user and category, so it can't be forged or reused for someone else. Opening the link only shows a button, because mail scanners follow links and must not unsubscribe people; the POST does the work.

## Webhooks

Webhook notifications are signed like Stripe's: `x-renotify-signature: t=<unix time>,v1=<hmac-sha256 of "t.body">`. Receivers verify with `renotify.verify(secret, header, body)`, which compares in constant time and rejects anything older than five minutes. Target URLs must be HTTPS and must resolve to a public address: loopback, private ranges, link-local and cloud metadata addresses are refused, so a user can't point a webhook at your internal network.

## HTTP API

All `/v1` routes need `Authorization: Bearer <api key>`.

| Method | Path | |
|---|---|---|
| PUT | `/v1/templates/{name}/{channel}/{locale}` | Create or replace a template |
| PUT | `/v1/users/{id}` | Email, phone (E.164), webhook URL, locale, timezone, quiet hours |
| GET / PUT | `/v1/users/{id}/preferences` | Per category and channel |
| POST | `/v1/send` | Queue; `idempotency_key` makes retries from your side safe |
| GET | `/v1/notifications/{id}` | Status, attempts, last error |
| POST | `/v1/notifications/{id}/retry` | Requeue a dead message |
| GET | `/v1/users/{id}/notifications` | History |
| POST / DELETE | `/v1/suppressions` | Manage the suppression list |
| GET / POST | `/unsubscribe` | Public, signed link |
| GET | `/healthz` | Counts by status |

## Guarantees, and the tests that check them

| Promise | Test |
|---|---|
| Delivery happens in the worker, never in the request | `test_queue_then_deliver_with_locale_fallback` |
| Temporary failures retry with growing delays; give up after the limit, can be revived | `test_temporary_failures_retry…`, `test_gives_up_after_max_attempts` |
| A hard bounce stops all future mail to that address | `test_hard_bounce_suppresses_the_address` |
| The same idempotency key never sends twice | `test_idempotency_key_never_sends_twice` |
| A worker that dies mid-send doesn't lose the message, and its late result can't overwrite a newer one | `test_crashed_worker_lease_expires…` |
| Quiet hours follow the user's own timezone and wrap past midnight; receipts ignore them | `test_quiet_hours_hold_until_morning…` |
| Marketing cap, per-category opt-out, transactional can't be disabled | `policy.py` |
| Unsubscribe links can't be forged or reused for another user; GET alone does nothing | `test_unsubscribe_token`, `test_unsubscribe_link_from_the_email` |
| Templates can't run code, escape HTML, refuse header injection | `templating.py` |
| Webhooks are signed, replay-protected, and can't reach private addresses | `test_webhook_signature…`, `test_webhooks_cannot_target…` |

25 tests, all with a controllable clock, so nothing sleeps.

## Running it

```bash
cp .env.example .env
docker compose up --build      # API on :8000, worker, and a mail catcher on :8025
```

or without Docker:

```bash
pip install -e ".[dev]"
python -m renotify serve       # API
python -m renotify worker      # delivery
pytest -q && ruff check .
```

## Known limits and roadmap

- SQLite: one database file, which suits a single node; PostgreSQL support for several workers on different machines is next.
- Provider webhooks for bounces and complaints (SES, Postmark) feeding the suppression list automatically.
- Digests: merge several product notifications into one email.
- Mobile push (APNs, FCM) as a fourth channel.

## Fuzzing

`tests/fuzzing.py` uses Hypothesis on templates (written by staff, filled with user data), webhook signatures, the SSRF guard on webhook URLs (with DNS faked, so whatever the host name it resolves to the address under test, as a DNS-rebinding attacker would), unsubscribe links and the HTTP API. The invariants: documented errors only, nothing forged accepted, no private address ever allowed through, no 500.

Measured run, `FUZZ_EXAMPLES=5000 pytest tests/fuzzing.py`: **30,000 generated inputs in 46 seconds, no failures.** It found five real bugs on the way, all fixed and pinned by regression tests:

- **the SSRF guard was a deny-list and let `100.64.0.0/10` and IPv4-mapped IPv6 addresses through**; it now allows only globally routable unicast addresses;
- a webhook signature with non-ASCII characters and a current timestamp made `compare_digest` raise, so the endpoint answered 500;
- the same crash in the unsubscribe link, so a forged link returned 500 instead of 400;
- a malformed webhook URL (`http://[`) raised `ValueError` instead of a permanent delivery error;
- a body containing `-Infinity` made FastAPI's default validation handler answer 500; validation errors no longer contain the client's input.

The normal `pytest` run uses a small size.

## License

MIT, see [LICENSE](LICENSE).
