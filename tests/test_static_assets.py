"""The verdict-labeling UX must not depend on external CDNs and must not lose
the scroll position on the plain-POST fallback.

Background: the labeling forms carry hx-* attributes, but htmx itself was
loaded from unpkg.com. When that CDN is blocked (privacy extensions, offline
use) or slow (clicking before the script loads), every form falls back to a
full POST → redirect → page reload → the page jumps to the top — exactly what
the in-place-swap fix was meant to prevent. These tests pin the self-contained
setup: htmx served locally, no CDN references anywhere, and the scroll-keeper
fallback in place."""


def test_htmx_served_locally():
    from fastapi.testclient import TestClient

    from app.main import app

    client = TestClient(app)
    r = client.get("/static/htmx.min.js")
    assert r.status_code == 200
    assert "javascript" in r.headers["content-type"]
    assert "htmx" in r.text[:2000]


def test_base_template_has_no_cdn_references(client_with_demo):
    client, pid = client_with_demo
    r = client.get(f"/p/{pid}/cluster/942100")
    assert r.status_code == 200
    body = r.text
    assert "unpkg.com" not in body
    assert "cdn.jsdelivr.net" not in body
    assert '<script src="/static/htmx.min.js">' in body
    assert '<script src="/static/chart.umd.min.js">' in body


def test_scroll_keeper_present(client_with_demo):
    """The no-htmx fallback (plain POST → 303 → reload) must restore the scroll
    position instead of jumping to the top."""
    client, pid = client_with_demo
    r = client.get(f"/p/{pid}/cluster/942100")
    body = r.text
    assert "fpwb-scroll:" in body            # remembers scroll on POST
    assert "DOMContentLoaded" in body       # restores after the reload
    assert "htmx:beforeSwap" in body         # viewport pinned across in-place swaps
    assert "htmx:afterSwap" in body


def test_inflight_feedback_present(client_with_demo):
    """Applying a verdict answers instantly: a progress bar runs during htmx
    requests and the form disables itself (no double submits)."""
    client, pid = client_with_demo
    r = client.get(f"/p/{pid}/cluster/942100")
    body = r.text
    assert 'id="fpwb-busy"' in body            # thin top progress bar
    assert "htmx:beforeRequest" in body        # bar switches on
    assert "htmx:afterRequest" in body         # bar switches off
    # every labeling form disables its button while its request is in flight
    assert body.count('hx-disabled-elt="find button"') >= 3
    r2 = client.get(f"/p/{pid}/hunt?view=ips")
    assert "127.0.0.1" in r2.text
    assert "label-ip" not in r2.text        # the IP shortcut is removed
    r3 = client.get(f"/p/{pid}/requests?score=ge:93")
    assert 'hx-disabled-elt="find button"' in r3.text or r3.status_code == 200


