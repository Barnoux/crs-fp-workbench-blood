"""End-to-end HTTP tests with the FastAPI TestClient (demo flow)."""
import re


def test_full_demo_flow(project_cleanup):
    from fastapi.testclient import TestClient
    from app.main import app

    client = TestClient(app)

    # home
    r = client.get("/")
    assert r.status_code == 200
    assert "CRS" in r.text

    # create demo project
    r = client.post("/projects/demo", follow_redirects=False)
    assert r.status_code == 303
    pid = int(re.search(r"/p/(\d+)", r.headers["location"]).group(1))
    project_cleanup.append(pid)

    # overview shows verified numbers
    r = client.get(f"/p/{pid}/overview")
    assert r.status_code == 200
    normalized = r.text.replace(",", "")
    assert "10000" in normalized
    assert "126065" in normalized

    # clusters list and detail
    r = client.get(f"/p/{pid}?lens=rules")
    assert r.status_code == 200
    assert "920273" in r.text
    r = client.get(f"/p/{pid}/cluster/942431")
    assert r.status_code == 200
    assert "Diagnosed" in r.text
    assert "ARGS:ajax_page_state[libraries]" in r.text

    # requests list + inspector
    r = client.get(f"/p/{pid}/explore", params={"view": "requests", "score": "ge:171"})
    assert r.status_code == 200
    m = re.search(r'href="/p/%d/req/([A-Za-z0-9_-]+)"' % pid, r.text)
    assert m
    r = client.get(f"/p/{pid}/req/{m.group(1)}")
    assert r.status_code == 200
    assert "Score breakdown" in r.text

    # label one signature on the request (there is no whole-request action)
    from app import db
    uid = m.group(1)
    anchor = next(iter(db.request_alerts(pid, uid)))
    r = client.post(f"/p/{pid}/req/{uid}/label",
                    data={"label": "false-positive", "note": "install wizard",
                          "sig_rule": str(anchor["rule_id"]),
                          "sig_target": anchor["target"],
                          "sig_value": anchor["full_value"] or anchor["matched_value"] or ""},
                    follow_redirects=False)
    assert r.status_code == 303

    # label one precise combo through the current fine-grained route
    uri = "/drupal/index.php/contextual/render"
    target = "ARGS:ids[]"
    r = client.post(f"/p/{pid}/cluster/942431/label-combo",
                   data={"uri": uri, "target": target,
                         "label": "false-positive", "note": "structural"},
                   follow_redirects=False)
    assert r.status_code == 303
    # the justification is the audit trail on every alert labeled by this action
    from app import analysis
    labeled = analysis.alerts_for_combo(pid, 942431, uri, target)
    assert len(labeled) == 85
    assert all(a["label"] == "false-positive" and a["label_note"] == "structural"
               for a in labeled)

    # the by-rule worklist shows the cluster with confirmed FP mass
    # ("tuning candidates" is a defined term — lowercase in the dfn)
    r = client.get(f"/p/{pid}?lens=rules")
    assert "942431" in r.text and "tuning candidates" in r.text

    # worklist by endpoint: tuples by alert mass, with coverage badges
    r = client.get(f"/p/{pid}?lens=endpoints")
    assert r.status_code == 200
    assert "By endpoint" in r.text
    assert "not covered" in r.text or "covered" in r.text

    # custom-rules page renders (demo logs carry no 900-series rules)
    r = client.get(f"/p/{pid}/coverage")
    assert r.status_code == 200
    assert "No custom" in r.text

    # explore views
    r = client.get(f"/p/{pid}/explore", params={"view": "outliers"})
    assert r.status_code == 200 and "ARGS:date" in r.text
    r = client.get(f"/p/{pid}/explore", params={"dim": "value", "q": "union select"})
    assert r.status_code == 200 and "union select from users" in r.text

def test_cluster_page_shows_rule_dependency_warning(client_with_shared_demo):
    """921180 fires only because 921170 (pass,nolog) counted the parameters.
    The cluster page must say so: excluding 921170 by id would disarm 921180
    silently, and 921170 never logs, so no log evidence would remain."""
    client, pid = client_with_shared_demo
    r = client.get(f"/p/{pid}/cluster/921180")
    assert r.status_code == 200
    assert "Depends on" in r.text
    assert "921170" in r.text and "silently disarms" in r.text


def test_explore_score_filter_rejects_invalid_input(client_with_shared_demo):
    """A malformed score filter answers in the app's own voice, never a 500 —
    the input comes from a free-text field. UX plan 0.4: the requests view
    re-renders (200) with the syntax guidance inline as a role="alert" error
    instead of stranding the analyst on a bare 400 page."""
    client, pid = client_with_shared_demo
    for bad in ("abc", "ge:abc", "ge:", "-5", "ge:-5", "5.5"):
        r = client.get(f"/p/{pid}/explore", params={"view": "requests", "score": bad})
        assert r.status_code == 200, f"score={bad!r}: expected 200, got {r.status_code}"
        assert "ge:N" in r.text
        assert 'role="alert"' in r.text


def test_explore_score_filter_accepts_valid_input(client_with_shared_demo):
    client, pid = client_with_shared_demo
    for good in ("", "0", "5", "ge:5", "ge:171"):
        r = client.get(f"/p/{pid}/explore", params={"view": "requests", "score": good})
        assert r.status_code == 200, f"score={good!r}: expected 200, got {r.status_code}"
