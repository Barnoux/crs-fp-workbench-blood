"""Combo patterns, analysis views, and custom-rule coverage."""

def test_uri_pattern_collapses_endpoint_noise():
    """Sub-splits group by endpoint pattern: query strings stripped, uuid /
    long-token path segments collapsed — so a REST API is readable rows
    instead of one row per request. Numeric segments (Drupal /node/8) stay."""
    from app.analysis import uri_pattern

    assert uri_pattern("/api/ciphers/2f0daa45-8425-4401-a670-61ca5cabf177") \
        == "/api/ciphers/{id}"
    assert uri_pattern("/notifications/hub?access_token=eyJhbGci.eyJ.SflKx") \
        == "/notifications/hub"
    assert uri_pattern("/admin/diagnostics/http?code=403") == "/admin/diagnostics/http"
    assert uri_pattern("/drupal/index.php/node/8") == "/drupal/index.php/node/8"
    assert uri_pattern("/drupal/index.php/search/node") == "/drupal/index.php/search/node"


def test_pattern_combo_labels_whole_group(client_with_demo):
    """Labeling a patterned sub-split row (uuid collapsed, query stripped)
    labels every request of the group — and the demo's literal rows still
    label exactly as before."""
    import uuid as _uuid

    from app import analysis, db
    from app.parsers import AccessRecord, AlertRecord

    client, pid = client_with_demo
    uids = [f"c-{i}" for i in range(3)]
    requests = [AccessRecord(unique_id=u, client_ip="9.9.9.9", ts="2026-01-01 00:00:00",
                              method="POST", uri=f"/api/ciphers/{_uuid.uuid4()}",
                              protocol="HTTP/2.0", status=200, score_in=5)
                for u in uids]
    alerts = [AlertRecord(unique_id=u, rule_id=942460, msg="m", severity="critical",
                          uri=r.uri, target="ARGS:json.login.password",
                          matched_value="==|/", full_value="==|/abc", data="d",
                          pl=3, attack_class="attack-sqli")
              for u, r in zip(uids, requests)]
    db.insert_dataset(pid, requests, alerts)

    d = analysis.cluster_detail(pid, 942460)
    row = next(c for c in d["combos"] if c["uri"] == "/api/ciphers/{id}")
    assert row["count"] == 3                       # three uuids, one row
    assert d["n_exact_combos"] == 3                # ladder sees the real cost

    # labeling through the pattern selects all three uuid requests
    alerts = analysis.alerts_for_combo(pid, 942460, "/api/ciphers/{id}",
                                       "ARGS:json.login.password")
    assert len(alerts) == 3


def test_pattern_combo_never_overwrites_existing_verdict(client_with_demo):
    """A pattern row is a broad brush: labeling it as FP must fill only the
    UNREVIEWED alerts. A true positive already judged on one request of the
    group survives — the pattern can never silently hide a TP in the id."""
    import uuid as _uuid

    from app import analysis, db
    from app.parsers import AccessRecord, AlertRecord

    client, pid = client_with_demo
    uids = [f"tp-{i}" for i in range(3)]
    requests = [AccessRecord(unique_id=u, client_ip="9.9.9.9", ts="2026-01-01 00:00:00",
                              method="POST", uri=f"/api/ciphers/{_uuid.uuid4()}",
                              protocol="HTTP/2.0", status=200, score_in=5)
                for u in uids]
    alerts = [AlertRecord(unique_id=u, rule_id=942460, msg="m", severity="critical",
                          uri=r.uri, target="ARGS:json.login.password",
                          matched_value="==|/", full_value="==|/abc", data="d",
                          pl=3, attack_class="attack-sqli")
              for u, r in zip(uids, requests)]
    db.insert_dataset(pid, requests, alerts)

    # a human reviewed the middle request and judged it a true attack
    tp_row = next(a for a in db.alerts_iter(pid, 942460) if a["unique_id"] == uids[1])
    db.bulk_set_alert_label(pid, [tp_row["id"]], "true-positive", "real injection")

    # labeling the whole pattern row as FP must not touch that judgment
    r = client.post(f"/p/{pid}/cluster/942460/label-combo",
                    data={"uri": "/api/ciphers/{id}",
                          "target": "ARGS:json.login.password",
                          "label": "false-positive", "note": "app noise"},
                   follow_redirects=False)
    assert r.status_code == 303

    labels = {a["unique_id"]: a["label"] for a in
              analysis.alerts_for_combo(pid, 942460, "/api/ciphers/{id}",
                                        "ARGS:json.login.password")}
    assert labels[uids[0]] == "false-positive"
    assert labels[uids[1]] == "true-positive"    # the TP in the id survives
    assert labels[uids[2]] == "false-positive"

    # the cluster page shows the row breakdown honestly: 2 FP + 1 TP + uri count
    page = client.get(f"/p/{pid}/cluster/942460").text
    assert "/api/ciphers/{id}" in page
    assert "3 URIs" in page                      # coverage count remains visible
    assert all(request.uri in page for request in requests)  # literal ids stay inspectable
    assert 'class="badge l-tp"' in page          # TP badge visible in the row

    # clearing the pattern verdict also spares judged alerts (lab=None path)
    r = client.post(f"/p/{pid}/cluster/942460/label-combo",
                    data={"uri": "/api/ciphers/{id}",
                          "target": "ARGS:json.login.password",
                          "label": "unreviewed"},
                   follow_redirects=False)
    assert r.status_code == 303
    labels = {a["unique_id"]: a["label"] for a in
              analysis.alerts_for_combo(pid, 942460, "/api/ciphers/{id}",
                                        "ARGS:json.login.password")}
    assert labels[uids[0]] is None
    assert labels[uids[1]] == "true-positive"    # still intact after the clear


def test_combo_drilldown_shows_payloads_behind_pattern(client_with_demo):
    """The {id} collapse must not hide payloads: the combo drill-down shows
    every alert with its literal URI, matched payload and request link."""
    import uuid as _uuid

    from app import db
    from app.parsers import AccessRecord, AlertRecord

    client, pid = client_with_demo
    uids = [f"dd-{i}" for i in range(3)]
    uris = [f"/api/ciphers/{_uuid.uuid4()}" for _ in range(3)]
    requests = [AccessRecord(unique_id=u, client_ip="9.9.9.9", ts="2026-01-01 00:00:00",
                             method="POST", uri=r, protocol="HTTP/2.0",
                             status=200, score_in=5)
                for u, r in zip(uids, uris)]
    alerts = [AlertRecord(unique_id=u, rule_id=942460, msg="m", severity="critical",
                          uri=r, target="ARGS:json.login.password",
                          matched_value="==|/", full_value="==|/abc", data="d",
                          pl=3, attack_class="attack-sqli")
              for u, r in zip(uids, uris)]
    db.insert_dataset(pid, requests, alerts)

    r = client.get(f"/p/{pid}/cluster/942460/combo",
                   params={"uri": "/api/ciphers/{id}",
                           "target": "ARGS:json.login.password"})
    assert r.status_code == 200
    page = r.text
    for uri in uris:                            # literal URIs visible again
        assert uri in page
    assert "<mark>==|/</mark>abc" in page       # the payload, match highlighted
    for u in uids:                              # drill further into each request
        assert f"/p/{pid}/req/{u}" in page
    assert "pattern row" in page                # explains the collapse
    assert f"/p/{pid}/cluster/942460" in page    # back link

    # unknown combo 404s instead of rendering an empty table
    r = client.get(f"/p/{pid}/cluster/942460/combo",
                   params={"uri": "/api/nope/{id}", "target": "ARGS:x"})
    assert r.status_code == 404


def test_label_combo_with_empty_target(client_with_demo):
    """Chain/anomaly rules (942430/942431) fire with no target variable — the
    combo row has an empty target. FastAPI rejects required Form fields that
    arrive as empty strings (422), which made these rows impossible to label."""
    from app import db
    from app.parsers import AccessRecord, AlertRecord

    client, pid = client_with_demo
    requests = [AccessRecord(unique_id=f"et-{i}", client_ip="9.9.9.9",
                             ts="2026-01-01 00:00:00", method="GET",
                             uri="/notifications/hub", protocol="HTTP/2.0",
                             status=200, score_in=5) for i in range(2)]
    alerts = [AlertRecord(unique_id=f"et-{i}", rule_id=942431, msg="m",
                           severity="critical", uri="/notifications/hub", target="",
                           matched_value=None, full_value=None, data="d",
                           pl=3, attack_class="attack-sqli") for i in range(2)]
    db.insert_dataset(pid, requests, alerts)

    r = client.post(f"/p/{pid}/cluster/942431/label-combo",
                    data={"uri": "/notifications/hub", "target": "",
                          "label": "false-positive", "note": "hub noise"},
                   follow_redirects=False)
    assert r.status_code == 303
    labels = {a["unique_id"]: a["label"] for a in db.alerts_iter(pid, 942431)
              if a["unique_id"].startswith("et-")}
    assert labels == {"et-0": "false-positive", "et-1": "false-positive"}

    # same trap on the request page: match-group labeling with an empty target
    db.bulk_set_alert_label(pid, [a["id"] for a in db.alerts_iter(pid, 942431)
                                  if a["unique_id"] == "et-0"], None, None)
    r = client.post(f"/p/{pid}/req/et-0/label-group",
                    data={"rule_id": "942431", "target": "",
                          "matched_value": "", "full_value": "",
                          "label": "false-positive"},
                   follow_redirects=False)
    assert r.status_code == 303
    assert next(a["label"] for a in db.alerts_iter(pid, 942431)
                if a["unique_id"] == "et-0") == "false-positive"

    # and the rendered row explains the empty target instead of a blank cell
    page = client.get(f"/p/{pid}/cluster/942431").text
    assert "(no variable)" in page


def test_custom_rules_flagged_and_hotspots_coverage(client_with_demo):
    """The 900-series rules are kept at ingest, flagged custom, excluded from
    CRS views, and shown as coverage on the hotspots worklist: a tuple the
    analyst's rule already fires on is 'covered', the rest is new work."""
    from app import analysis, db
    from app.parsers import AccessRecord, AlertRecord

    client, pid = client_with_demo
    # one vault endpoint: CRS noise on a param + the analyst's own monitor rule
    reqs = [AccessRecord(unique_id=u, client_ip="9.9.9.9", ts="2026-01-01 00:00:00",
                         method="PUT", uri="/api/ciphers/2f0daa45-2b2c-4c06-9195-53b707de2240",
                         protocol="HTTP/2.0", status=200, score_in=5)
            for u in ("cr-0", "cr-1")]
    crs = [AlertRecord(unique_id=u, rule_id=942460, msg="m", severity="critical",
                       uri="/api/ciphers/2f0daa45-2b2c-4c06-9195-53b707de2240",
                       target="ARGS:json.login.password", matched_value="==|/",
                       full_value="==|/abc", data="d", pl=3, attack_class="attack-sqli")
           for u in ("cr-0", "cr-1")]
    customs = [AlertRecord(unique_id=u, rule_id=1007, msg="User is modifying a element in the vault.",
                           severity="emergency", uri=r.uri, target="",
                           matched_value=None, full_value=None, data="",
                           tags=[], pl=None, attack_class=None)
               for u, r in zip(("cr-0", "cr-1"), reqs)]
    # a second endpoint with CRS noise but NO covering custom rule
    crs.append(AlertRecord(unique_id="cr-2", rule_id=942460, msg="m", severity="critical",
                           uri="/api/other", target="ARGS:json.notes",
                           matched_value=None, full_value=None, data="d",
                           pl=3, attack_class="attack-sqli"))
    reqs.append(AccessRecord(unique_id="cr-2", client_ip="9.9.9.9", ts="2026-01-01 00:00:01",
                             method="POST", uri="/api/other", protocol="HTTP/2.0",
                             status=200, score_in=5))
    db.insert_dataset(pid, reqs, crs + customs)

    # custom rule visible on its own page, with the CRS-still-fires truth
    rules = analysis.custom_rules(pid)
    r1007 = next(r for r in rules if r["rule_id"] == 1007)
    assert r1007["alerts"] == 2 and r1007["reqs"] == 2
    ep = next(e for e in r1007["endpoints"] if e["endpoint"] == "/api/ciphers/{id}")
    assert ep["crs_alerts"] == 2            # the rule fires but silences nothing

    # clusters are CRS-only: the custom rule never appears there
    assert all(c["rule_id"] >= 900000 for c in analysis.clusters(pid))

    # hotspots: covered vs not covered, ranked by mass
    rows = analysis.hotspots(pid)
    covered = [r for r in rows if r["target"] == "ARGS:json.login.password"]
    assert covered and covered[0]["covered_by"] == [1007]
    uncovered = [r for r in rows if r["uri"] == "/api/other"]
    assert uncovered and uncovered[0]["covered_by"] == []

    # and the pages render the badges (top-40 window: not all tuples shown)
    page = client.get(f"/p/{pid}?lens=endpoints").text
    assert "not covered" in page and "By endpoint" in page
    page = client.get(f"/p/{pid}/coverage").text
    assert "User is modifying a element in the vault." in page
    assert "CRS still fires" in page


def test_custom_rule_covering_a_true_positive_is_red(client_with_demo):
    """A custom rule can be WRONG: if it fires on a request whose CRS alerts
    are labeled true positive, it covers an attack — the red judgment, shown
    on both the rules page and the hotspots worklist. And when a covered
    endpoint keeps scoring on tuples the rule's requests never touch, the
    exclusion is too narrow — the coverage gap names them."""
    from app import analysis, db
    from app.parsers import AccessRecord, AlertRecord

    client, pid = client_with_demo
    # an attack request: 932240 fires, the analyst labels it TP
    reqs = [AccessRecord(unique_id="tp-x", client_ip="6.6.6.6", ts="2026-01-01 00:00:00",
                         method="POST", uri="/api/ciphers/2f0daa45-2b2c-4c06-9195-53b707de2240",
                         protocol="HTTP/2.0", status=200, score_in=5)]
    crs = [AlertRecord(unique_id="tp-x", rule_id=932240, msg="Unix command injection",
                       severity="critical",
                       uri="/api/ciphers/2f0daa45-2b2c-4c06-9195-53b707de2240",
                       target="ARGS:cmd", matched_value="cat /etc/passwd",
                       full_value="cat /etc/passwd", data="d", pl=1,
                       attack_class="attack-rce")]
    # the analyst's own rule fires on that same request (too broad: matches it)
    customs = [AlertRecord(unique_id="tp-x", rule_id=1010, msg="User is doing vault stuff",
                           severity="emergency",
                           uri="/api/ciphers/2f0daa45-2b2c-4c06-9195-53b707de2240",
                           target="", matched_value=None, full_value=None,
                           data="", tags=[], pl=None, attack_class=None)]
    # plus a same-endpoint FP tuple the custom rule's requests never touch
    reqs.append(AccessRecord(unique_id="fp-y", client_ip="6.6.6.6", ts="2026-01-01 00:00:02",
                             method="PUT", uri="/api/ciphers/2f0daa45-2b2c-4c06-9195-53b707de2240",
                             protocol="HTTP/2.0", status=200, score_in=5))
    crs.append(AlertRecord(unique_id="fp-y", rule_id=942460, msg="m", severity="critical",
                           uri="/api/ciphers/2f0daa45-2b2c-4c06-9195-53b707de2240",
                           target="ARGS:json.notes", matched_value=None, full_value=None,
                           data="d", pl=3, attack_class="attack-sqli"))
    db.insert_dataset(pid, reqs, crs + customs)
    db.bulk_set_alert_label(pid, [next(a["id"] for a in db.crs_alerts_iter(pid, 932240)
                                       if a["unique_id"] == "tp-x")],
                            "true-positive", "real command injection")

    # the rule is judged red: it fires on a TP request
    rules = analysis.custom_rules(pid)
    r1010 = next(r for r in rules if r["rule_id"] == 1010)
    assert r1010["verdict"] == "red"
    assert r1010["tp_alerts"] == 1 and r1010["tp_reqs"] == 1

    # the coverage gap names the uncovered tuple on the covered endpoint
    gaps = analysis.coverage_gaps(pid)
    gap = next(g for g in gaps if g["endpoint"] == "/api/ciphers/{id}")
    assert gap["tp_alerts"] == 1                    # blind-spot case first
    assert gap["tuples"] == 2 and gap["covered_tuples"] == 1
    assert gap["top_tuples"] and gap["top_tuples"][0][0] == "ARGS:json.notes"

    # and both pages surface it
    page = client.get(f"/p/{pid}/coverage").text
    assert "covers TP" in page and "covers what looks like a real attack" in page
    assert "Too narrow?" in page and "ARGS:json.notes" in page
    hs = client.get(f"/p/{pid}?lens=endpoints").text
    assert "Your own rule covers what looks like a real attack" in hs


def test_coverage_gap_order_and_crs_request_alerts(client_with_demo):
    """The coverage-gap worklist is an ORDERED judgment: endpoints carrying a
    TP (the live blind spot) come first, then by CRS mass descending. And a
    request's CRS alerts never mix in the analyst's own rules."""
    from app import analysis, db
    from app.parsers import AccessRecord, AlertRecord

    client, pid = client_with_demo

    def rec(uid, uri, score):
        return AccessRecord(unique_id=uid, client_ip="7.7.7.7",
                            ts="2026-01-01 00:00:00", method="POST",
                            uri=uri, protocol="HTTP/2.0", status=200, score_in=score)

    def alert(uid, rule, uri, target):
        return AlertRecord(unique_id=uid, rule_id=rule, msg="m", severity="critical",
                           uri=uri, target=target, matched_value="x", full_value="x",
                           data="d", tags=[], pl=None, attack_class=None)

    uri_a = "/api/ciphers/2f0daa45-2b2c-4c06-9195-53b707de2240"
    uri_b = "/vault/00000000-0000-0000-0000-00000000000a"
    reqs = [rec("ord-a", uri_a, 10), rec("ord-b", uri_b, 50), rec("ord-c", "/healthz", 5)]
    alerts = [
        # endpoint A: a true positive — the blind spot, must rank first
        alert("ord-a", 932240, uri_a, "ARGS:cmd"),
        alert("ord-a", 942100, uri_a, "ARGS:keys"),
        alert("ord-a", 1020, uri_a, ""),          # the analyst's own monitor
        # endpoint B: clean but heavy CRS mass (10 x critical)
        *[alert("ord-b", 942460, uri_b, f"ARGS:k{i}") for i in range(10)],
        alert("ord-b", 1021, uri_b, ""),
        # endpoint C: clean and light
        alert("ord-c", 942460, "/healthz", "ARGS:k"),
        alert("ord-c", 1022, "/healthz", ""),
    ]
    db.insert_dataset(pid, reqs, alerts)
    tp_id = next(a["id"] for a in db.crs_alerts_iter(pid, 932240)
                 if a["unique_id"] == "ord-a")
    db.bulk_set_alert_label(pid, [tp_id], "true-positive", "real injection")

    gaps = analysis.coverage_gaps(pid)
    assert [g["endpoint"] for g in gaps] == ["/api/ciphers/{id}", "/vault/{id}", "/healthz"]
    assert gaps[0]["tp_alerts"] == 1

    # a request's CRS alerts exclude the analyst's own rules; the raw view keeps them
    assert [a["rule_id"] for a in db.crs_request_alerts(pid, "ord-a")] == [932240, 942100]
    assert [a["rule_id"] for a in db.request_alerts(pid, "ord-a", crs_only=False)] \
        == [1020, 932240, 942100]
