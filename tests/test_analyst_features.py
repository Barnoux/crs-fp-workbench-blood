"""Analyst-approach features ported from the SO-CRATES pivot model:
correlate view, pivot menu markup, KB 'questions to ask', cluster summary."""
import re


def test_kb_questions_curated_and_default():
    from app import kb

    # curated entries carry their own investigation checklist
    e = kb.entry(942432)
    assert isinstance(e.get("questions"), list) and len(e["questions"]) >= 3
    assert any("ARGS_NAMES" in q for q in e["questions"])

    # rules without curated questions get the generic playbook fallback
    gen_only = next(rid for rid in __import__("app.kb_generated", fromlist=["RULES"]).RULES
                     if rid not in kb.CURATED)
    e2 = kb.entry(gen_only)
    assert e2["questions"] == kb.DEFAULT_QUESTIONS

    # even unknown/custom rules get the fallback via the stub
    e3 = kb.entry(99999999, {"msg": "local rule"})
    assert e3["questions"] == kb.DEFAULT_QUESTIONS


def test_cluster_summary_plain_english(pid):
    from app import analysis, kb

    detail = analysis.cluster_detail(pid, 942431)
    assert detail is not None
    s = analysis.cluster_summary(detail, kb.entry(942431))
    text = " ".join(s)
    assert "942431" in text and "PL" in text
    assert "fired" in text and "score points" in text
    assert "KB:" in text
    # deterministic across fresh reads, not just repeated use of one object
    fresh = analysis.cluster_detail(pid, 942431)
    assert s == analysis.cluster_summary(fresh, kb.entry(942431))


def test_correlate_analysis_kinds(pid):
    from app import analysis

    # by payload value: take the dominant payload of cluster 942431 and
    # correlate on it — it must surface requests and the rule itself
    detail = analysis.cluster_detail(pid, 942431)
    top_value = detail["payloads"][0]["value"]
    rep = analysis.correlate(pid, "value", top_value)
    assert rep and rep["n_requests"] > 0
    assert any(rid == 942431 for rid, _ in rep["rules_on_value"])
    assert rep["n_matched_alerts"] >= detail["payloads"][0]["count"]
    assert rep["n_request_alerts"] == sum(r["n_alerts"] for r in rep["requests"])
    assert rep["n_request_alerts"] >= rep["n_matched_alerts"]
    assert rep["requests"]

    # by endpoint pattern
    rep_uri = analysis.correlate(pid, "uri", "/drupal/index.php/search/node")
    assert rep_uri is not None and rep_uri["n_requests"] > 0
    # by client ip (demo is all 127.0.0.1)
    rep_ip = analysis.correlate(pid, "ip", "127.0.0.1")
    assert rep_ip["n_requests"] > 100
    assert rep_ip["n_request_alerts"] > 0
    # by combo: a known tutorial-8 combination with real matches
    rep_c = analysis.correlate(pid, "combo", "/drupal/index.php/contextual/render", "ARGS:ids[]")
    assert rep_c is not None and rep_c["n_matched_alerts"] > 0

    # invalid kind / empty value -> None
    assert analysis.correlate(pid, "bogus", "x") is None
    assert analysis.correlate(pid, "value", "") is None


def test_correlate_routes(client_with_shared_demo):
    client, pid = client_with_shared_demo

    r = client.get(f"/p/{pid}/correlate", params={"kind": "ip", "value": "127.0.0.1"})
    assert r.status_code == 200
    assert "Correlate" in r.text and "127.0.0.1" in r.text
    assert "Matched requests" in r.text
    assert "Alerts on those requests" in r.text
    assert "0 matched · total mass" not in r.text

    from app import analysis
    top_value = analysis.cluster_detail(pid, 942431)["payloads"][0]["value"]
    r = client.get(f"/p/{pid}/correlate", params={"kind": "value", "value": top_value})
    assert r.status_code == 200
    assert "payload value" in r.text
    assert "Direct alert matches" in r.text

    r = client.get(f"/p/{pid}/correlate", params={"kind": "value"})
    assert r.status_code == 400


def test_cluster_detail_has_summary_and_questions(client_with_shared_demo):
    client, pid = client_with_shared_demo

    r = client.get(f"/p/{pid}/cluster/942432")
    assert r.status_code == 200
    assert "<h2>Summary</h2>" in r.text
    assert "Questions to ask" in r.text
    assert "fired" in r.text and "score points" in r.text
    # pivot markup on payload values
    assert 'data-pv-kind="value"' in r.text
    assert 'data-pv-kind="combo"' in r.text
    assert 'data-pv-kind="target"' in r.text


def test_request_detail_has_pivots(client_with_shared_demo):
    client, pid = client_with_shared_demo

    r = client.get(f"/p/{pid}/explore", params={"view": "requests", "score": "ge:171"})
    m = re.search(r'href="/p/%d/req/([A-Za-z0-9_-]+)"' % pid, r.text)
    assert m
    r = client.get(f"/p/{pid}/req/{m.group(1)}")
    assert r.status_code == 200
    assert 'data-pv-kind="ip"' in r.text          # client IP
    assert 'data-pv-kind="uri"' in r.text         # request URI / endpoint pattern
    assert 'data-pv-kind="value"' in r.text       # payload in the score breakdown
    assert 'data-pv-kind="target"' in r.text       # parameters
    assert 'data-pid="%d"' % pid in r.text       # pivot.js needs the project id
    assert "/static/pivot.js" in r.text


def test_hotspots_have_endpoint_pivots(client_with_shared_demo):
    client, pid = client_with_shared_demo
    r = client.get(f"/p/{pid}?lens=endpoints")
    assert r.status_code == 200
    assert 'data-pv-kind="uri"' in r.text


def test_tp_only_cluster_wording_does_not_claim_all_alerts_are_owed(labeling_client):
    client, pid = labeling_client

    assert client.post(f"/p/{pid}/req/u1/label-group",
                       data={"rule_id": "942460", "target": "ARGS:x",
                             "matched_value": "a", "full_value": "alpha",
                             "label": "true-positive", "note": "attack"},
                       follow_redirects=False).status_code == 303
    page = client.get(f"/p/{pid}/cluster/942460")

    assert page.status_code == 200
    assert "1 of 2 alerts still await judgment" in page.text
    assert "alert(s)" not in page.text      # pluralization, not debug-style "(s)"
    assert "all 2 alerts still owed" not in page.text
    assert "the judgment is still owed" not in page.text


def test_hotspots_render_fp_label_count(labeling_client):
    client, pid = labeling_client
    from app import db

    alert = next(db.alerts_iter(pid, 942460))
    db.bulk_set_alert_label(pid, [alert["id"]], "false-positive", "benign")

    page = client.get(f"/p/{pid}?lens=endpoints")

    assert page.status_code == 200
    # the judgment progress cell carries the FP count twice — as text
    # beside the bar (never color-only) and inside the bar's label
    assert '<div class="jp"' in page.text
    assert "FP 1" in page.text
    assert "1 false positive" in page.text


def test_hotspots_blocked_tp_is_computed_per_request(labeling_client):
    client, pid = labeling_client
    from app import analysis, db
    from app.parsers import AccessRecord, AlertRecord

    reqs = [AccessRecord(unique_id=uid, client_ip="9.9.9.9", ts="2026-01-01 00:00:00",
                         method="GET", uri="/api/blocked-tp", protocol="HTTP/2.0",
                         status=200, score_in=score)
            for uid, score in (("blocked-fp", 5), ("unblocked-tp", 0))]
    alerts = [AlertRecord(unique_id=r.unique_id, rule_id=942460, msg="m",
                          severity="critical", uri=r.uri, target="ARGS:case",
                          matched_value="x", full_value="x", data="d",
                          pl=3, attack_class="attack-sqli") for r in reqs]
    db.insert_dataset(pid, reqs, alerts)
    ids = {a["unique_id"]: a["id"] for a in db.alerts_iter(pid)
           if a["unique_id"] in {"blocked-fp", "unblocked-tp"}}
    db.bulk_set_alert_label(pid, [ids["blocked-fp"]], "false-positive", "blocked noise")
    db.bulk_set_alert_label(pid, [ids["unblocked-tp"]], "true-positive", "other attack")

    row = next(r for r in analysis.hotspots(pid) if r["uri"] == "/api/blocked-tp")
    assert row["blocked_tp"] is False

    db.bulk_set_alert_label(pid, [ids["blocked-fp"]], "true-positive", "blocked attack")
    row = next(r for r in analysis.hotspots(pid) if r["uri"] == "/api/blocked-tp")
    assert row["blocked_tp"] is True


def test_pivot_js_served():
    from fastapi.testclient import TestClient
    from app.main import app

    client = TestClient(app)
    r = client.get("/static/pivot.js")
    assert r.status_code == 200
    assert "data-pv-kind" in r.text
    assert "correlate" in r.text


def test_cluster_combo_links_keep_drilldown_reachable(client_with_shared_demo):
    """pivot.js preventDefaults every click/Enter on [data-pv-kind]; a link's
    own href stays reachable only via data-pv-href (the first menu item).
    Every combo drill-down link must carry it — otherwise the drill-down is
    dead for mouse and keyboard alike."""
    client, pid = client_with_shared_demo
    r = client.get(f"/p/{pid}/cluster/942431")
    assert r.status_code == 200
    tags = [t for t in re.findall(r'<a [^>]*href="[^"]*/combo\?[^"]*"[^>]*>', r.text)
            if 'data-pv-kind="combo"' in t]
    assert tags, "no combo drill-down links found on the cluster page"
    for tag in tags:
        assert "data-pv-href=" in tag, f"drill-down href unreachable: {tag[:120]}"
