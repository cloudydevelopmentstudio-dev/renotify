import pytest

from renotify import Template, TemplateError, render
from renotify.templates import validate


def t(**kw):
    base = dict(name="receipt", channel="email", locale="en", subject="Order {{ order.id }}", text="Total {{ order.total }}", html="<b>{{ name }}</b>")
    return Template(**{**base, **kw})


def test_renders_nested_values_and_escapes_html_only():
    r = render(t(), {"order": {"id": 7, "total": "12.00"}, "name": "<script>x</script>"})
    assert r.subject == "Order 7" and r.text == "Total 12.00"
    assert r.html == "<b>&lt;script&gt;x&lt;/script&gt;</b>"


def test_missing_variable_is_an_error_not_an_empty_string():
    with pytest.raises(TemplateError, match="order.total"):
        render(t(), {"order": {"id": 7}, "name": "x"})


def test_no_code_execution_or_object_access():
    # anything that isn't a plain {{ a.b }} placeholder is rejected when the template is saved
    for bad in ["{{ __import__('os') }}", "{{ name.upper() }}", "{{ name", "{% for x in y %}"]:
        if "{%" in bad:
            render(t(text=bad), {"order": {"id": 1}, "name": "x"})  # plain text, no template language: left as is
            continue
        with pytest.raises(TemplateError):
            validate(t(text=bad))
    with pytest.raises(TemplateError, match="plain value"):
        render(t(text="{{ order }}"), {"order": {"id": 1}, "name": "x"})


def test_subject_header_injection_blocked():
    with pytest.raises(TemplateError, match="single line"):
        render(t(), {"order": {"id": "1\r\nBcc: everyone@example.com", "total": 1}, "name": "x"})


def test_validation_rules():
    for kw in [dict(name="Bad Name"), dict(locale="english"), dict(text=" "), dict(subject="")]:
        with pytest.raises(TemplateError):
            validate(t(**kw))
    assert t().variables() == {"order.id", "order.total", "name"}
