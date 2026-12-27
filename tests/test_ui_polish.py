"""Structural UI regressions: navigation, tables, backlinks and HTMX swaps.

Read-only tests share the session demo. The one mutating test uses an isolated
project. Rendered keyboard/CSS behavior needs a browser runtime; source-token
checks are deliberately not presented as proof of that behavior."""

import pytest


@pytest.fixture(scope="module")
def client():
    """A plain TestClient against the session demo project (fixture `pid`)."""
    from fastapi.testclient import TestClient

    from app.main import app

    return TestClient(app)


def test_nav_flattened_and_sticky(client, pid):
    """The five pipeline stages are visible links, not hidden behind a menu;
    the nav carries the live label counters exactly once."""
    r = client.get(f"/p/{pid}?lens=rules")
    assert r.status_code == 200
    body = r.text
    assert 'class="nav-links"' in body
    for label in ("Overview", "Worklist", "Explore", "Judgments", "Coverage"):
        assert f">{label}</a>" in body
    assert 'aria-current="page"' in body        # active page announced
    assert body.count('id="nav-labels"') == 1  # counters exactly once
    assert "hx-swap-oob" not in body            # OOB only in htmx partials


def test_worklist_endpoints_table_has_scroll_wrapper(client, pid):
    """The wide by-endpoint worklist table has its horizontal scroll container."""
    r = client.get(f"/p/{pid}?lens=endpoints")
    assert r.status_code == 200
    assert 'class="table-scroll"' in r.text


def test_htmx_label_swap_refreshes_nav_counters(client_with_demo):
    """Applying a label in place also swaps the top-nav counters out-of-band,
    so they never go stale after an htmx action."""
    client, pid = client_with_demo
    r = client.post(f"/p/{pid}/cluster/942100/label-value",
                    data={"value": "union select from users",
                          "label": "false-positive", "note": "owner search"},
                    headers={"HX-Request": "true"})
    assert r.status_code == 200
    body = r.text
    assert '<div id="cluster-content">' in body
    assert 'id="nav-labels"' in body and 'hx-swap-oob="true"' in body
    assert body.count('id="nav-labels"') == 1  # span once, not nested twice


def test_cluster_and_request_pages_have_backlinks(client, pid):
    """Detail pages link back to their list — no dead ends after drilling."""
    import re

    r = client.get(f"/p/{pid}/cluster/942100")
    assert f'<a href="/p/{pid}?lens=rules">' in r.text
    assert "Back to worklist" in r.text
    r = client.get(f"/p/{pid}/explore", params={"view": "requests", "score": "ge:171"})
    m = re.search(rf'href="/p/{pid}/req/([A-Za-z0-9_-]+)"', r.text)
    assert m
    r = client.get(f"/p/{pid}/req/{m.group(1)}")
    assert f'<a href="/p/{pid}/explore?view=requests">' in r.text
    assert "All requests" in r.text


def test_overview_stat_cards_and_fallback_button(client, pid):
    """The 4th stat carries avg/median/σ as a sub-line (not an uppercase
    label), and the no-JS Apply button reads as a real (enabled) control —
    not a ghost button that looks disabled."""
    r = client.get(f"/p/{pid}/overview")
    body = r.text
    assert "Average incoming score" in body
    assert "median" in body and "σ" in body
    assert 'class="btn-sm"' in body
    assert 'role="img"' in body               # chart has an accessible name
    assert "10,000" in body                    # big counts get separators


def test_structural_icons_are_svg(client, pid):
    """No ⚠/☰/▾ text glyphs remain as structural icons on checked pages."""
    for url, marker in ((f"/p/{pid}?lens=endpoints", "By endpoint"),
                        (f"/p/{pid}", "By rule"),
                        (f"/p/{pid}/cluster/942100", 'class="ic"')):
        response = client.get(url)
        assert response.status_code == 200
        assert marker in response.text       # positive: the page actually rendered
        assert not any(glyph in response.text for glyph in ("⚠", "☰", "▾"))


def test_htmx_failed_actions_surface_inline(client, pid):
    """htmx never swaps a non-2xx response, so a rejected action (unknown
    verdict, missing justification…) used to look like nothing happened.
    base.html carries a global htmx:responseError listener that renders the
    server's error text in a role="alert" box next to the acted form — the
    form is not swapped on error, so the analyst's input survives — and a
    retry clears the stale message. Source-token check: real browser
    behavior needs a runtime this suite does not have."""
    body = client.get(f"/p/{pid}/overview").text
    assert "htmx:responseError" in body
    assert 'setAttribute("role", "alert")' in body
    assert 'className = "riskbox"' in body   # the existing red-box style, reused


def test_no_verdict_is_preselected(labeling_client):
    """UX plan 1.1: the forms must not anchor the analyst toward FP — no
    verdict radio arrives pre-checked, broad propagation ('all occurrences',
    'as parameter') is opt-in, and every verdict select starts on an
    explicit 'choose' placeholder instead of FP as the first option. The
    signature form itself is opt-in: it only renders once a signature is
    selected from the score breakdown. Source-token check on the rendered
    HTML (u1 has sibling u2)."""
    client, pid = labeling_client
    # no signature selected — the signature verdict form is not offered
    body = client.get(f"/p/{pid}/req/u1").text
    assert 'name="sig_rule"' not in body
    assert "No signature selected" in body
    # signature context in the URL — that is what renders the form
    body = client.get(f"/p/{pid}/req/u1",
                      params={"sig_rule": "942460", "sig_target": "ARGS:x",
                              "sig_value": "alpha"}).text
    assert 'value="false-positive" checked' not in body
    assert 'name="sig_rule" value="942460"' in body   # the opt-in form is there
    assert '<option value=""' in body             # choose-placeholder, not FP-first

    body = client.get(f"/p/{pid}/cluster/942460").text
    assert 'value="false-positive" checked' not in body
    assert 'name="apply_matches" value="true" checked' not in body
    assert 'name="as_param" value="true" checked' not in body
    assert '<option value=""' in body


def test_broad_action_forms_offer_a_preview(labeling_client):
    """UX plan 1.4: every broad/pattern verdict form carries a 'preview'
    button that posts to the same route with preview=true and swaps the
    answer into a role="status" result div next to the form — the blast
    radius is visible before the action is applied. Source-token check on
    the rendered HTML."""
    client, pid = labeling_client
    body = client.get(f"/p/{pid}/cluster/942460").text
    assert 'name="preview" value="true"' in body
    assert 'hx-target="next .preview-result"' in body
    assert 'class="preview-result" role="status"' in body

    body = client.get(f"/p/{pid}/req/u1",
                      params={"sig_rule": "942460", "sig_target": "ARGS:x",
                              "sig_value": "alpha"}).text
    assert 'name="preview" value="true"' in body
    assert 'class="preview-result" role="status"' in body


def test_stored_verdict_values_render_as_short_text(labeling_client):
    """Raw stored values (false-positive) never reach the page as display
    text: verdict badges render the short form (FP / TP). Form values keep
    the stored strings — only display is mapped."""
    client, pid = labeling_client
    from app import db

    alert = next(a for a in db.alerts_iter(pid) if a["unique_id"] == "u1")
    db.bulk_set_alert_label(pid, [alert["id"]], "false-positive", "benign")

    page = client.get(f"/p/{pid}/req/u1").text
    assert '<span class="badge l-fp">FP</span>' in page
    assert '>false-positive</span>' not in page
