"""The four high-impact UX features: quick-jump search, request-list
pagination, keyboard match-group labeling markers, and the pattern-verdict
undo toast.

Client-side keyboard behavior (Ctrl+K handling, F/T/C keys, focus return)
needs a browser runtime; the server contracts and rendered markers are
pinned here, following the repo convention that source-token checks are not
presented as proof of runtime behavior."""

import re

import pytest


# ------------------------------------------------------------- quick jump

def test_search_finds_rule_by_id(client_with_shared_demo):
    client, pid = client_with_shared_demo
    r = client.get(f"/p/{pid}/search", params={"q": "942100"})
    assert r.status_code == 200
    assert "json" in r.headers["content-type"]
    data = r.json()
    assert any(x["rule_id"] == 942100 for x in data["rules"])


def test_search_finds_requests_by_uri(client_with_shared_demo):
    client, pid = client_with_shared_demo
    data = client.get(f"/p/{pid}/search", params={"q": "drupal"}).json()
    assert data["requests"]
    assert all("uri" in x and "unique_id" in x for x in data["requests"])


def test_search_finds_payload_values(client_with_shared_demo):
    client, pid = client_with_shared_demo
    data = client.get(f"/p/{pid}/search", params={"q": "union select"}).json()
    assert any("union select" in v for v in data["values"])


def test_search_short_query_returns_empty_without_scan(client_with_shared_demo):
    client, pid = client_with_shared_demo
    data = client.get(f"/p/{pid}/search", params={"q": "9"}).json()
    assert data["rules"] == [] and data["requests"] == [] and data["values"] == []


def test_search_escapes_like_wildcards(client_with_shared_demo):
    """A query of '%%' must match literal percent signs only — unescaped it
    would be the match-everything LIKE pattern '%%%%'."""
    client, pid = client_with_shared_demo
    data = client.get(f"/p/{pid}/search", params={"q": "%%"}).json()
    assert all("%%" in (x.get("msg") or "") for x in data["rules"])
    assert all("%%" in (x["unique_id"] or "") + (x["uri"] or "")
               for x in data["requests"])
    assert all("%%" in v for v in data["values"])


def test_search_unknown_project_404(client_with_shared_demo):
    client, _ = client_with_shared_demo
    assert client.get("/p/999999/search", params={"q": "abc"}).status_code == 404


def test_quickjump_markup_and_scripts_present(client_with_shared_demo):
    client, pid = client_with_shared_demo
    r = client.get(f"/p/{pid}")
    assert r.status_code == 200
    body = r.text
    assert 'id="fpwb-jump-btn"' in body          # trigger (hidden until JS runs)
    assert 'id="fpwb-jump"' in body              # dialog overlay
    assert 'role="dialog"' in body
    for script in ("quickjump.js", "labelkeys.js", "undo.js"):
        assert f"/static/{script}" in body


def test_new_static_scripts_served():
    from fastapi.testclient import TestClient

    from app.main import app

    client = TestClient(app)
    for name in ("quickjump.js", "labelkeys.js", "undo.js"):
        r = client.get(f"/static/{name}")
        assert r.status_code == 200
        assert "javascript" in r.headers["content-type"]


# -------------------------------------------------------------- pagination

def test_requests_view_paginates(client_with_shared_demo):
    """The demo set has 10,000 requests: limit=100 must yield 100 pages and
    page 2 must show different rows than page 1 (the old cap hid them)."""
    client, pid = client_with_shared_demo
    r1 = client.get(f"/p/{pid}/explore", params={"view": "requests", "limit": 100})
    assert r1.status_code == 200
    assert "Page 1 of 100" in r1.text
    assert "(10,000 matching, showing 100)" in r1.text   # header format kept
    first1 = re.search(rf'href="/p/{pid}/req/([A-Za-z0-9_-]+)"', r1.text).group(1)

    r2 = client.get(f"/p/{pid}/explore",
                    params={"view": "requests", "limit": 100, "page": 2})
    assert "Page 2 of 100" in r2.text
    first2 = re.search(rf'href="/p/{pid}/req/([A-Za-z0-9_-]+)"', r2.text).group(1)
    assert first1 != first2


def test_requests_page_clamped_into_range(client_with_shared_demo):
    client, pid = client_with_shared_demo
    r = client.get(f"/p/{pid}/explore",
                   params={"view": "requests", "limit": 100, "page": 9999})
    assert "Page 100 of 100" in r.text
    for bad in (0, -5):
        r = client.get(f"/p/{pid}/explore",
                       params={"view": "requests", "limit": 100, "page": bad})
        assert "Page 1 of 100" in r.text


def test_pager_links_preserve_filters(client_with_shared_demo):
    client, pid = client_with_shared_demo
    # ge:90 matches 708 demo requests — several pages at limit=10
    r = client.get(f"/p/{pid}/explore",
                   params={"view": "requests", "score": "ge:90", "limit": 10})
    assert r.status_code == 200
    assert "Page 1 of" in r.text
    # the next-page link keeps the score filter and the view
    m = re.search(r'href="([^"]*page=2[^"]*)"', r.text)
    assert m, "no next-page link rendered"
    href = m.group(1)
    assert "view=requests" in href
    assert "score=ge%3A90" in href or "score=ge:90" in href


def test_pager_hidden_when_result_fits_one_page(client_with_shared_demo):
    client, pid = client_with_shared_demo
    r = client.get(f"/p/{pid}/explore",
                   params={"view": "requests", "score": "171"})
    assert r.status_code == 200
    assert "Page 1 of" not in r.text


# ------------------------------------------------- keyboard labeling markers

def test_request_page_rows_carry_keyboard_markers(client_with_shared_demo):
    client, pid = client_with_shared_demo
    listing = client.get(f"/p/{pid}/explore",
                         params={"view": "requests", "score": "ge:171"})
    uid = re.search(rf'href="/p/{pid}/req/([A-Za-z0-9_-]+)"', listing.text).group(1)
    r = client.get(f"/p/{pid}/req/{uid}")
    assert r.status_code == 200
    assert "data-lg-row" in r.text
    assert 'data-lg-row data-lg-label="' in r.text   # judged state for focus advance
    assert 'tabindex="0"' in r.text
    # the hint tells the analyst the keys exist and that focus advances
    assert "F</b> false positive" in r.text
    assert "T</b> true positive" in r.text
    assert "next unreviewed row" in r.text


def test_cluster_page_rows_carry_keyboard_markers(client_with_shared_demo):
    """Cluster payload / sub-split rows carry the assist-mode markers: the
    keys open the Label… form (pattern verdicts require a justification)."""
    client, pid = client_with_shared_demo
    r = client.get(f"/p/{pid}/cluster/942100")
    assert r.status_code == 200
    assert "data-kb-row" in r.text
    assert 'data-kb-open="' in r.text
    assert 'tabindex="0"' in r.text
    assert "verdict preselected" in r.text      # the hint explains assist mode
    assert "/static/labelkeys.js" in r.text


# ------------------------------------------------------------- undo toast

def _label_value(client, pid, value="union select from users",
                 label="false-positive", htmx=True):
    # apply_matches: the broad path — fills only unreviewed alerts under any
    # rule and preserves explicit judgments (the precise cluster-scoped path
    # intentionally re-judges the alerts it covers, see test_labeling_safety)
    headers = {"HX-Request": "true"} if htmx else {}
    return client.post(f"/p/{pid}/cluster/942100/label-value",
                       data={"value": value, "label": label, "note": "owner search",
                             "apply_matches": "true"},
                       headers=headers, follow_redirects=False)


def test_htmx_new_pattern_carries_undo_header(client_with_demo):
    client, pid = client_with_demo
    r = _label_value(client, pid)
    assert r.status_code == 200
    h = r.headers.get("X-FPWB-Undo")
    assert h, "new pattern verdict must offer undo"
    vid, n, desc = h.split(";", 2)
    assert vid.isdigit() and int(n) > 0
    from urllib.parse import unquote
    assert "union select from users" in unquote(desc)


def test_rejudgment_offers_no_undo(client_with_demo):
    """A re-judgment replaces the previous verdict record — there is no
    prior state to restore, so no undo may be offered."""
    client, pid = client_with_demo
    assert _label_value(client, pid).status_code == 200
    r = _label_value(client, pid, label="true-positive")
    assert r.status_code == 200
    assert r.headers.get("X-FPWB-Undo") is None


def test_plain_post_redirect_carries_undo_params(client_with_demo):
    client, pid = client_with_demo
    r = _label_value(client, pid, htmx=False)
    assert r.status_code == 303                     # no-JS fallback intact
    loc = r.headers["location"]
    assert "fpwb_undo=" in loc and "fpwb_n=" in loc and "fpwb_desc=" in loc


def test_undo_clears_only_owned_labels(client_with_demo):
    """Undo withdraws the pattern AND clears the labels it owns — but an
    explicit judgment on the same value must survive."""
    from app import db

    client, pid = client_with_demo
    # one explicit (source-NULL) judgment on an alert carrying the value
    alert = next(a for a in db.alerts_iter(pid, 942100)
                 if (a["full_value"] or a["matched_value"]) == "union select from users")
    r = client.post(f"/p/{pid}/req/{alert['unique_id']}/label-group",
                    data={"rule_id": 942100, "target": alert["target"],
                          "matched_value": alert["matched_value"] or "",
                          "full_value": alert["full_value"] or "",
                          "label": "false-positive", "note": "explicit"})
    assert r.status_code in (200, 303)
    by_id = next(a for a in db.alerts_iter(pid, 942100) if a["id"] == alert["id"])
    assert by_id["label"] == "false-positive" and by_id["label_source"] is None

    r = _label_value(client, pid)
    vid = int(r.headers["X-FPWB-Undo"].split(";")[0])
    owned = [a for a in db.alerts_iter(pid)
             if a["label_source"] == f"verdict:{vid}"]
    assert owned, "the pattern action must own labels before undo"

    r = client.post(f"/p/{pid}/judgments/{vid}/undo", follow_redirects=False)
    assert r.status_code == 303

    # owned labels cleared, pattern tombstoned
    assert not [a for a in db.alerts_iter(pid)
                if a["label_source"] == f"verdict:{vid}"]
    assert all(v["id"] != vid for v in db.verdicts(pid))
    assert any(v["id"] == vid for v in db.deleted_verdicts(pid))

    # the explicit judgment survives untouched (tracked by alert id — the
    # same request can carry several alerts with this value)
    again = next(a for a in db.alerts_iter(pid, 942100) if a["id"] == alert["id"])
    assert again["label"] == "false-positive"
    assert again["label_source"] is None


def test_undo_unknown_project_404(client_with_demo):
    client, _ = client_with_demo
    r = client.post("/p/999999/judgments/1/undo", follow_redirects=False)
    assert r.status_code == 404


def test_undo_toast_server_rendered_on_handoff_params(client_with_demo):
    """The plain-POST redirect target renders the toast with a working
    Undo form (autoescaped — the desc comes from the query string)."""
    client, pid = client_with_demo
    r = _label_value(client, pid, htmx=False)
    loc = r.headers["location"]
    r = client.get(loc)
    assert r.status_code == 200
    assert 'id="fpwb-toast"' in r.text
    assert f"/p/{pid}/judgments/" in r.text and "/undo" in r.text
    # the one-time params are stripped client-side; the raw URL must not
    # leak unescaped markup into the page
    assert "<script>" not in r.text.split('id="fpwb-toast"')[1][:400]
