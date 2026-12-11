"""Message templates.

Syntax is deliberately tiny: ``{{ name }}`` or ``{{ order.total }}`` inserts a value, nothing else.
No loops, no expressions, no attribute access on objects: a template written by a marketing person
can't run code or read anything that wasn't passed in. Values are HTML-escaped in the HTML body.
A missing variable is an error at send time, so "Hello {{ name }}" never goes out as "Hello ".
"""

import html
import re
from dataclasses import dataclass

PLACEHOLDER = re.compile(r"\{\{\s*([A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*)\s*\}\}")
MAX_TEMPLATE = 100_000


class TemplateError(ValueError):
    pass


@dataclass(frozen=True)
class Template:
    name: str
    channel: str
    locale: str
    subject: str
    text: str
    html: str = ""

    def variables(self) -> set[str]:
        """Every variable the template uses, so callers can validate data before sending."""
        return {m.group(1) for part in (self.subject, self.text, self.html) for m in PLACEHOLDER.finditer(part)}


def validate(t: Template) -> None:
    if not re.fullmatch(r"[a-z0-9][a-z0-9._-]{0,63}", t.name):
        raise TemplateError("name: 1-64 of a-z 0-9 . _ -")
    if not re.fullmatch(r"[a-z]{2}(-[A-Z]{2})?", t.locale):
        raise TemplateError("locale: like en or pt-BR")
    if not t.text.strip():
        raise TemplateError("text body is required")
    if t.channel == "email" and not t.subject.strip():
        raise TemplateError("email templates need a subject")
    for part in (t.subject, t.text, t.html):
        if len(part) > MAX_TEMPLATE:
            raise TemplateError("template too large")
        # an unbalanced or malformed placeholder is a typo that would otherwise be sent verbatim
        stripped = PLACEHOLDER.sub("", part)
        if "{{" in stripped or "}}" in stripped:
            raise TemplateError("malformed placeholder, use {{ name }} or {{ a.b }}")


def _lookup(data: dict, path: str):
    value = data
    for key in path.split("."):
        if not isinstance(value, dict) or key not in value:
            raise TemplateError(f"missing variable: {path}")
        value = value[key]
    if isinstance(value, dict | list):
        raise TemplateError(f"variable {path} is not a plain value")
    return "" if value is None else str(value)


def _fill(text: str, data: dict, escape: bool) -> str:
    return PLACEHOLDER.sub(lambda m: html.escape(_lookup(data, m.group(1))) if escape else _lookup(data, m.group(1)), text)


@dataclass(frozen=True)
class Rendered:
    subject: str
    text: str
    html: str


def render(t: Template, data: dict) -> Rendered:
    subject = _fill(t.subject, data, escape=False)
    if "\r" in subject or "\n" in subject:  # header injection through a variable
        raise TemplateError("subject must be a single line")
    return Rendered(subject=subject, text=_fill(t.text, data, escape=False), html=_fill(t.html, data, escape=True) if t.html else "")
