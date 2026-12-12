"""End-to-end HTTP tests with the FastAPI TestClient (demo flow)."""
import re


def test_full_demo_flow():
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

    # dashboard shows verified numbers
    r = client.get(f"/p/{pid}")
    assert r.status_code == 200
    assert "10,000" in r.text.replace(",", "") or "10000" in r.text
    assert "126065" in r.text.replace(",", "") or "126,065" in r.text

    # clusters list and detail
    r = client.get(f"/p/{pid}/clusters")
    assert r.status_code == 200
    assert "920273" in r.text
    r = client.get(f"/p/{pid}/cluster/942431")
    assert r.status_code == 200
    assert "Diagnosed" in r.text
    assert "ARGS:ajax_page_state[libraries]" in r.text

    # requests list + inspector
    r = client.get(f"/p/{pid}/requests", params={"score": "ge:171"})
    assert r.status_code == 200
    m = re.search(r'href="/p/%d/req/([A-Za-z0-9_-]+)"' % pid, r.text)
    assert m
    r = client.get(f"/p/{pid}/req/{m.group(1)}")
    assert r.status_code == 200
    assert "Score breakdown" in r.text

    # label a request
    r = client.post(f"/p/{pid}/req/{m.group(1)}/label",
                   data={"label": "false-positive", "note": "install wizard"}, follow_redirects=False)
    assert r.status_code == 303

    # bulk label cluster 942431
    r = client.post(f"/p/{pid}/cluster/942431/bulk-label",
                   data={"label": "false-positive", "note": "structural"}, follow_redirects=False)
    assert r.status_code == 303
    # the justification is the audit trail: it lands on every alert labeled
    # by this action (killed the mutant that silently dropped the note)
    from app import db
    assert all(a["label_note"] is not None for a in db.alerts_iter(pid, 942431))

    # the FP worklist shows the confirmed cluster
    r = client.get(f"/p/{pid}/clusters")
    assert "942431" in r.text and "confirmed FP clusters" in r.text

    # hotspots: tuples by alert mass, with coverage badges
    r = client.get(f"/p/{pid}/hotspots")
    assert r.status_code == 200
    assert "Tuning hotspots" in r.text
    assert "not covered" in r.text or "covered" in r.text

    # custom-rules page renders (demo logs carry no 900-series rules)
    r = client.get(f"/p/{pid}/custom-rules")
    assert r.status_code == 200
    assert "No custom" in r.text

    # hunt views
    r = client.get(f"/p/{pid}/hunt", params={"view": "outliers"})
    assert r.status_code == 200 and "ARGS:date" in r.text
    r = client.get(f"/p/{pid}/hunt", params={"dim": "value", "q": "union select"})
    assert r.status_code == 200 and "union select from users" in r.text

    # partial
    r = client.get(f"/p/{pid}/partial/blocked", params={"threshold": 5})
    assert r.status_code == 200 and "blocked" in r.text


def test_cluster_page_shows_rule_dependency_warning(client_with_demo):
    """921180 fires only because 921170 (pass,nolog) counted the parameters.
    The cluster page must say so: excluding 921170 by id would disarm 921180
    silently, and 921170 never logs, so no log evidence would remain."""
    client, pid = client_with_demo
    r = client.get(f"/p/{pid}/cluster/921180")
    assert r.status_code == 200
    assert "Depends on" in r.text
    assert "921170" in r.text and "silently disarms" in r.text
