"""Route contracts not covered by the demo acceptance flow."""
import pytest


def _record(uid, rule_id=942460, uri="/api/other", target="ARGS:x", value="alpha"):
    from app.parsers import AccessRecord, AlertRecord

    request = AccessRecord(unique_id=uid, client_ip="9.9.9.9", ts="2026-01-01 00:00:00",
                           method="POST", uri=uri, protocol="HTTP/2.0", status=200, score_in=5)
    alert = AlertRecord(unique_id=uid, rule_id=rule_id, msg="m", severity="critical", uri=uri,
                        target=target, matched_value="a", full_value=value, data="d",
                        pl=3, attack_class="attack-sqli")
    return request, alert


def test_delete_project_route(labeling_client):
    client, pid = labeling_client
    from app import db

    response = client.post(f"/p/{pid}/delete", follow_redirects=False)

    assert response.status_code == 303
    assert response.headers["location"] == "/"
    assert db.get_project(pid) is None


def test_overview_and_requests_filter_by_derived_verdict(labeling_client):
    client, pid = labeling_client
    from app import db

    # u1: TP; u2: one FP plus one open alert = partial; u3: fully FP.
    assert client.post(
        f"/p/{pid}/req/u1/label-group",
        data={"rule_id": "942460", "target": "ARGS:x", "matched_value": "a",
              "full_value": "alpha", "label": "true-positive", "note": "attack"},
        follow_redirects=False).status_code == 303
    _, extra = _record("u2", rule_id=920273, uri="/api/ciphers/00000000-0000-0000-0000-000000000001",
                       target="ARGS:other", value="other")
    db.insert_dataset(pid, [], [extra])
    assert client.post(
        f"/p/{pid}/req/u2/label-group",
        data={"rule_id": "942460", "target": "ARGS:x", "matched_value": "a",
              "full_value": "alpha", "label": "false-positive", "note": "benign"},
        follow_redirects=False,
    ).status_code == 303
    assert client.post(
        f"/p/{pid}/req/u3/label-group",
        data={"rule_id": "942431", "target": "ARGS:x", "matched_value": "a",
              "full_value": "alpha", "label": "false-positive", "note": "benign"},
        follow_redirects=False).status_code == 303
    request4, alert4 = _record("u4")
    db.insert_dataset(pid, [request4], [alert4])  # u4 stays unreviewed

    for verdict, expected_uid in (("true-positive", "u1"), ("partial", "u2"),
                                  ("false-positive", "u3"), ("unreviewed", "u4")):
        overview = client.get(f"/p/{pid}/overview", params={"label": f"label:{verdict}"})
        assert overview.status_code == 200
        assert "across 1 filtered requests" in overview.text

        listing = client.get(f"/p/{pid}/explore", params={"view": "requests", "label": verdict})
        assert listing.status_code == 200
        assert "(1 matching, showing 1)" in listing.text
        assert f"/req/{expected_uid}" in listing.text
        for other_uid in {"u1", "u2", "u3", "u4"} - {expected_uid}:
            assert f"/req/{other_uid}" not in listing.text


def test_unknown_request_routes_return_404_without_mutation(labeling_client):
    client, pid = labeling_client
    from app import db

    assert client.get(f"/p/{pid}/req/missing").status_code == 404
    plain = client.post(f"/p/{pid}/req/missing/label",
                        data={"label": "false-positive", "note": "x"},
                        follow_redirects=False)
    assert plain.status_code == 404
    htmx = client.post(f"/p/{pid}/req/missing/label-group",
                       data={"rule_id": "942460", "target": "ARGS:x",
                             "label": "false-positive", "note": "x"},
                       headers={"HX-Request": "true"})
    assert htmx.status_code == 404
    assert all(a["label"] is None for a in db.alerts_iter(pid))
    assert db.verdicts(pid) == []


def test_empty_cluster_labeling_returns_404_without_recording_verdicts(labeling_client):
    client, pid = labeling_client
    from app import db

    value = client.post(f"/p/{pid}/cluster/999999/label-value",
                        data={"value": "alpha", "label": "false-positive", "note": "x"},
                        headers={"HX-Request": "true"})
    combo = client.post(f"/p/{pid}/cluster/999999/label-combo",
                        data={"uri": "/api/x", "target": "ARGS:x",
                              "label": "false-positive", "note": "x"},
                        headers={"HX-Request": "true"})

    assert value.status_code == 404
    assert combo.status_code == 404
    assert db.verdicts(pid) == []
    assert client.get(f"/p/{pid}/cluster/999999").status_code == 404


def test_request_htmx_label_refreshes_nav_counters(labeling_client):
    client, pid = labeling_client

    response = client.post(f"/p/{pid}/req/u1/label",
                           data={"label": "false-positive", "note": "benign",
                                 "sig_rule": "942460", "sig_target": "ARGS:x",
                                 "sig_value": "alpha"},
                           headers={"HX-Request": "true"})

    assert response.status_code == 200
    assert '<div id="request-content">' in response.text
    assert response.text.count('id="nav-labels"') == 1
    assert 'hx-swap-oob="true"' in response.text


def test_signature_context_survives_htmx_and_plain_redirects(labeling_client):
    client, pid = labeling_client
    from urllib.parse import parse_qs, urlparse

    sig = {"sig_rule": "942460", "sig_target": "ARGS:x", "sig_value": "alpha"}
    page = client.get(f"/p/{pid}/req/u1", params=sig)
    assert 'name="sig_rule" value="942460"' in page.text

    htmx = client.post(f"/p/{pid}/req/u1/label",
                       data={"label": "false-positive", "note": "benign", **sig},
                       headers={"HX-Request": "true"})
    assert htmx.status_code == 200
    assert 'name="sig_rule" value="942460"' in htmx.text
    assert 'name="sig_target" value="ARGS:x"' in htmx.text

    group = client.post(f"/p/{pid}/req/u2/label-group",
                        data={"rule_id": "942460", "target": "ARGS:x",
                              "matched_value": "a", "full_value": "alpha",
                              "label": "false-positive", "note": "benign"},
                        headers={"HX-Request": "true"})
    assert group.status_code == 200
    assert 'name="sig_rule" value="942460"' in group.text
    assert 'name="sig_target" value="ARGS:x"' in group.text

    plain = client.post(f"/p/{pid}/req/u1/label",
                        data={"label": "false-positive", "note": "benign", **sig},
                        follow_redirects=False)
    assert plain.status_code == 303
    query = parse_qs(urlparse(plain.headers["location"]).query)
    assert query["sig_rule"] == ["942460"]
    assert query["sig_target"] == ["ARGS:x"]
    assert query["sig_value"] == ["alpha"]


def _expand_cluster(pid):
    from app import db

    records = [_record(f"extra-{i}", uri=f"/api/extra/page-{i}", value=f"value-{i}")
               for i in range(21)]
    db.insert_dataset(pid, [r for r, _ in records], [a for _, a in records])


def test_show_payloads_survives_htmx_labeling(labeling_client):
    client, pid = labeling_client
    _expand_cluster(pid)

    response = client.post(f"/p/{pid}/cluster/942460/label-value",
                           data={"value": "alpha", "label": "false-positive",
                                 "note": "benign", "show": "payloads"},
                           headers={"HX-Request": "true"})

    assert response.status_code == 200
    assert "showing all 22 values" in response.text
    assert 'name="show" value="payloads"' in response.text


def test_show_combos_survives_htmx_labeling(labeling_client):
    client, pid = labeling_client
    _expand_cluster(pid)

    response = client.post(f"/p/{pid}/cluster/942460/label-combo",
                           data={"uri": "/api/ciphers/{id}", "target": "ARGS:x",
                                 "label": "false-positive", "note": "benign",
                                 "show": "combos"},
                           headers={"HX-Request": "true"})

    assert response.status_code == 200
    assert "showing all 22 combos" in response.text
    assert 'name="show" value="combos"' in response.text


def test_legacy_null_uri_and_missing_rule_facts_are_safe_for_analysis(labeling_client):
    client, pid = labeling_client
    from app import analysis, db

    with db.get_db() as conn:
        conn.execute("UPDATE alerts SET uri=NULL WHERE project_id=? AND unique_id='u1'",
                     (pid,))
        conn.execute("DELETE FROM rules WHERE project_id=? AND rule_id=942460", (pid,))

    saved = next(a for a in db.alerts_iter(pid) if a["unique_id"] == "u1")
    assert saved["uri"] == ""
    assert saved["msg"] == ""
    assert analysis.pivot(pid, "rule_id", q="api") is not None
    detail = analysis.cluster_detail(pid, 942460)
    assert detail is not None and detail["n"] == 2


def test_missing_signature_uri_returns_400_without_mutation(labeling_client):
    client, pid = labeling_client
    from app import db

    with db.get_db() as conn:
        conn.execute("UPDATE alerts SET uri=NULL WHERE project_id=? AND unique_id='u1'",
                     (pid,))

    response = client.post(
        f"/p/{pid}/req/u1/label",
        data={"label": "false-positive", "note": "missing evidence",
              "sig_rule": "942460", "sig_target": "ARGS:x", "sig_value": "alpha"},
        follow_redirects=False)

    assert response.status_code == 400
    assert all(a["label"] is None for a in db.alerts_iter(pid))


def test_explore_validates_view_and_dimension(labeling_client):
    """A mistyped/bookmarked view or dimension falls back to the default
    with an inline notice — never a bare error page (UX plan 0.4 standard)."""
    client, pid = labeling_client

    valid = client.get(f"/p/{pid}/explore", params={"view": "pivot", "dim": "target"})
    unknown_view = client.get(f"/p/{pid}/explore", params={"view": "bogus"})
    unknown_dim = client.get(f"/p/{pid}/explore",
                             params={"view": "pivot", "dim": "bogus"})

    assert valid.status_code == 200
    assert unknown_view.status_code == 200
    assert "Unknown explore view" in unknown_view.text
    assert 'class="topnav"' in unknown_view.text     # rendered inside the shell
    assert unknown_dim.status_code == 200
    assert "Unknown pivot dimension" in unknown_dim.text


def test_explore_bad_score_filter_rerenders_with_guidance(labeling_client):
    """UX plan 0.4: a free-text score filter that does not parse must never
    500 and never strand the analyst on a bare error page. The requests view
    re-renders (200) with an inline role="alert" error carrying the syntax
    guidance, the analyst's other filters preserved in the form, and the
    invalid value echoed back so it can be corrected."""
    client, pid = labeling_client
    for bad in ("ge:abc", "abc", "ge:", "-5"):
        r = client.get(f"/p/{pid}/explore",
                       params={"view": "requests", "score": bad,
                               "label": "unreviewed", "q": "ciphers"})
        assert r.status_code == 200, bad
        body = r.text
        assert 'role="alert"' in body, bad          # inline, announced error
        assert "ge:N" in body, bad                   # syntax guidance
        assert f'value="{bad}"' in body, bad         # the bad value echoed back
        assert 'value="ciphers"' in body, bad        # other filters preserved
        assert "unreviewed" in body, bad


def test_overview_unknown_project_is_404(client_with_shared_demo):
    """A stale or deleted project id must not 500 — worklist already 404s,
    overview must answer the same way."""
    client, _ = client_with_shared_demo
    r = client.get("/p/999999/overview")
    assert r.status_code == 404


@pytest.mark.parametrize("old_path,new_path", [
    ("/p/{pid}/requests", "/p/{pid}/explore?view=requests"),
    ("/p/{pid}/clusters", "/p/{pid}?lens=rules"),
    ("/p/{pid}/hotspots", "/p/{pid}?lens=endpoints"),
    ("/p/{pid}/custom-rules", "/p/{pid}/coverage"),
    ("/p/{pid}/hunt", "/p/{pid}/explore"),
    ("/p/{pid}/verdicts", "/p/{pid}/judgments"),
])
def test_legacy_bookmark_redirects_preserve_query(client_with_shared_demo,
                                                 old_path, new_path):
    """Old bookmarks keep working AND keep their query string — a redirect
    that drops it strands every filtered link an analyst bookmarked."""
    client, pid = client_with_shared_demo
    old = old_path.format(pid=pid)
    new = new_path.format(pid=pid)
    r = client.get(old, follow_redirects=False)
    assert r.status_code == 302
    assert r.headers["location"] == new
    query = "score=ge:5&x=1"
    r = client.get(f"{old}?{query}", follow_redirects=False)
    assert r.status_code == 302
    sep = "&" if "?" in new else "?"
    assert r.headers["location"] == f"{new}{sep}{query}"


def test_verdict_delete_legacy_alias_matches_judgments_route(labeling_client):
    """POST /p/{pid}/verdicts/{vid}/delete is an alias of the judgments route."""
    client, pid = labeling_client
    a = client.post(f"/p/{pid}/judgments/999/delete", follow_redirects=False)
    b = client.post(f"/p/{pid}/verdicts/999/delete", follow_redirects=False)
    assert a.status_code == b.status_code
    assert a.headers.get("location") == b.headers.get("location")


def test_worklist_renders_when_all_cluster_mass_is_zero(project_cleanup):
    """Zero-point alerts (Coraza 'emergency' severity scores 0) must not
    divide by zero in the worklist's Mass % column."""
    from fastapi.testclient import TestClient
    from app import db
    from app.main import app
    from app.parsers import AccessRecord, AlertRecord

    db.init_db()
    pid = db.create_project("zero-mass", {})
    project_cleanup.append(pid)
    uri = "/api/monitor"
    request = AccessRecord(unique_id="z1", client_ip="9.9.9.9",
                           ts="2026-01-01 00:00:00", method="GET", uri=uri,
                           protocol="HTTP/2.0", status=200, score_in=0)
    alert = AlertRecord(unique_id="z1", rule_id=942100, msg="m",
                        severity="emergency", uri=uri, target="ARGS:x",
                        matched_value="a", full_value="alpha", data="d",
                        pl=1, attack_class="attack-sqli")
    db.insert_dataset(pid, [request], [alert])
    client = TestClient(app)
    r = client.get(f"/p/{pid}?lens=rules")
    assert r.status_code == 200
    assert "0.0%" in r.text
