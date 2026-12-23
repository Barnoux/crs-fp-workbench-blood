"""Route contracts not covered by the demo acceptance flow."""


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


def test_dashboard_and_requests_filter_by_derived_verdict(labeling_client):
    client, pid = labeling_client
    from app import db

    # u1: TP; u2: one FP plus one open alert = partial; u3: fully FP.
    assert client.post(f"/p/{pid}/req/u1/label",
                       data={"label": "true-positive", "note": "attack"},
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
    assert client.post(f"/p/{pid}/req/u3/label",
                       data={"label": "false-positive", "note": "benign"},
                       follow_redirects=False).status_code == 303
    request4, alert4 = _record("u4")
    db.insert_dataset(pid, [request4], [alert4])  # u4 stays unreviewed

    for verdict, expected_uid in (("true-positive", "u1"), ("partial", "u2"),
                                  ("false-positive", "u3"), ("unreviewed", "u4")):
        dashboard = client.get(f"/p/{pid}", params={"label": f"label:{verdict}"})
        assert dashboard.status_code == 200
        assert "across 1 filtered requests" in dashboard.text

        listing = client.get(f"/p/{pid}/requests", params={"label": verdict})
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
                           data={"label": "false-positive", "note": "benign"},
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
    assert 'name="propagate"' in page.text

    htmx = client.post(f"/p/{pid}/req/u1/label",
                       data={"label": "false-positive", "note": "benign",
                             "propagate": "true", **sig},
                       headers={"HX-Request": "true"})
    assert htmx.status_code == 200
    assert 'name="propagate"' in htmx.text
    assert 'name="sig_rule" value="942460"' in htmx.text
    assert 'name="sig_target" value="ARGS:x"' in htmx.text

    group = client.post(f"/p/{pid}/req/u2/label-group",
                        data={"rule_id": "942460", "target": "ARGS:x",
                              "matched_value": "a", "full_value": "alpha",
                              "label": "false-positive", "note": "benign"},
                        headers={"HX-Request": "true"})
    assert group.status_code == 200
    assert 'name="propagate"' in group.text
    assert 'name="sig_rule" value="942460"' in group.text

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
        data={"label": "false-positive", "note": "missing evidence", "propagate": "true",
              "sig_rule": "942460", "sig_target": "ARGS:x", "sig_value": "alpha"},
        follow_redirects=False)

    assert response.status_code == 400
    assert all(a["label"] is None for a in db.alerts_iter(pid))


def test_hunt_validates_view_and_dimension(labeling_client):
    client, pid = labeling_client

    valid = client.get(f"/p/{pid}/hunt", params={"view": "pivot", "dim": "target"})
    unknown_view = client.get(f"/p/{pid}/hunt", params={"view": "bogus"})
    unknown_dim = client.get(f"/p/{pid}/hunt",
                             params={"view": "pivot", "dim": "bogus"})

    assert valid.status_code == 200
    assert unknown_view.status_code == 400
    assert unknown_dim.status_code == 400
