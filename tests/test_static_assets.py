"""The verdict-labeling UX must not depend on external CDNs and must not lose
the scroll position on the plain-POST fallback.

Background: the labeling forms carry hx-* attributes, but htmx itself was
loaded from unpkg.com. When that CDN is blocked (privacy extensions, offline
use) or slow (clicking before the script loads), every form falls back to a
full POST → redirect → page reload → the page jumps to the top — exactly what
the in-place-swap fix was meant to prevent. These tests pin the self-contained
setup: htmx served locally, no CDN references anywhere, and the scroll-keeper
fallback in place."""
from html.parser import HTMLParser


class _LabelFormParser(HTMLParser):
    def __init__(self):
        super().__init__()
        self.forms = []

    def handle_starttag(self, tag, attrs):
        if tag != "form":
            return
        attributes = dict(attrs)
        action = attributes.get("hx-post", attributes.get("action", ""))
        if "/label" in action:
            self.forms.append(attributes)


def _assert_label_forms_disable_while_inflight(body):
    parser = _LabelFormParser()
    parser.feed(body)
    assert parser.forms
    assert all(form.get("hx-disabled-elt") == "find button" for form in parser.forms)


def test_htmx_served_locally():
    from fastapi.testclient import TestClient

    from app.main import app

    client = TestClient(app)
    r = client.get("/static/htmx.min.js")
    assert r.status_code == 200
    assert "javascript" in r.headers["content-type"]
    assert "htmx" in r.text[:2000]


def test_base_template_has_no_cdn_references(client_with_shared_demo):
    client, pid = client_with_shared_demo
    r = client.get(f"/p/{pid}/cluster/942100")
    assert r.status_code == 200
    body = r.text
    assert "unpkg.com" not in body
    assert "cdn.jsdelivr.net" not in body
    assert '<script src="/static/htmx.min.js">' in body
    assert '<script src="/static/chart.umd.min.js">' in body


def test_scroll_keeper_present(client_with_shared_demo):
    """The no-htmx fallback (plain POST → 303 → reload) must restore the scroll
    position instead of jumping to the top."""
    client, pid = client_with_shared_demo
    r = client.get(f"/p/{pid}/cluster/942100")
    body = r.text
    assert "fpwb-scroll:" in body            # remembers scroll on POST
    assert "DOMContentLoaded" in body       # restores after the reload
    assert "htmx:beforeSwap" in body         # viewport pinned across in-place swaps
    assert "htmx:afterSwap" in body


def test_inflight_feedback_present(client_with_shared_demo):
    """Applying a verdict answers instantly: a progress bar runs during htmx
    requests and every labeling form disables itself (no double submits)."""
    import re

    client, pid = client_with_shared_demo
    r = client.get(f"/p/{pid}/cluster/942100")
    body = r.text
    assert 'id="fpwb-busy"' in body            # thin top progress bar
    assert "htmx:beforeRequest" in body        # bar switches on
    assert "htmx:afterRequest" in body         # bar switches off
    _assert_label_forms_disable_while_inflight(body)

    # The request detail has the same double-submit protection.
    listing = client.get(f"/p/{pid}/explore", params={"view": "requests", "score": "ge:93"})
    match = re.search(rf'href="/p/{pid}/req/([A-Za-z0-9_-]+)"', listing.text)
    assert match
    detail = client.get(f"/p/{pid}/req/{match.group(1)}")
    assert detail.status_code == 200
    _assert_label_forms_disable_while_inflight(detail.text)


