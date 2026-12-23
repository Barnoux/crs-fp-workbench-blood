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
    """The seven working pages are visible links, not hidden behind a menu;
    the nav carries the live label counters exactly once."""
    r = client.get(f"/p/{pid}/clusters")
    assert r.status_code == 200
    body = r.text
    assert 'class="nav-links"' in body
    for label in ("Dashboard", "Requests", "Clusters", "Hotspots", "Hunt",
                  "Your rules", "Verdicts"):
        assert f">{label}</a>" in body
    assert 'aria-current="page"' in body        # active page announced
    assert body.count('id="nav-labels"') == 1  # counters exactly once
    assert "hx-swap-oob" not in body            # OOB only in htmx partials


def test_hotspots_table_has_scroll_wrapper(client, pid):
    """The wide hotspots table has its horizontal scroll container."""
    r = client.get(f"/p/{pid}/hotspots")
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
    assert f'<a href="/p/{pid}/clusters">' in r.text
    assert "All clusters" in r.text
    r = client.get(f"/p/{pid}/requests", params={"score": "ge:171"})
    m = re.search(rf'href="/p/{pid}/req/([A-Za-z0-9_-]+)"', r.text)
    assert m
    r = client.get(f"/p/{pid}/req/{m.group(1)}")
    assert f'<a href="/p/{pid}/requests">' in r.text
    assert "All requests" in r.text


def test_dashboard_stat_cards_and_fallback_button(client, pid):
    """The 4th stat carries avg/median/σ as a sub-line (not an uppercase
    label), and the no-JS Apply button reads as the secondary control."""
    r = client.get(f"/p/{pid}")
    body = r.text
    assert "Average incoming score" in body
    assert "median" in body and "σ" in body
    assert 'class="btn-ghost"' in body
    assert 'role="img"' in body               # chart has an accessible name
    assert "10,000" in body                    # big counts get separators


def test_structural_icons_are_svg(client, pid):
    """No ⚠/☰/▾ text glyphs remain as structural icons on checked pages."""
    for url in (f"/p/{pid}/hotspots", f"/p/{pid}", f"/p/{pid}/cluster/942100"):
        response = client.get(url)
        assert response.status_code == 200
        assert not any(glyph in response.text for glyph in ("⚠", "☰", "▾"))
    assert 'class="ic"' in client.get(f"/p/{pid}/cluster/942100").text
