"""Acceptance test for the alert-level verdict model — the motivating case:

FP all occurrences of the payload 'fields[]' on cluster 920273 must label
ONLY the fields[] alerts (6,650 across rules 920273 + 942432). The entities[]
alerts on the very same requests must stay UNREVIEWED — no more request-level
inheritance masking unrelated parameters.
"""


def test_fields_payload_does_not_whitelist_entities(client_with_demo):
    client, pid = client_with_demo
    from app import analysis, db

    # FP all occurrences of 'fields[]' from 920273's cluster view
    r = client.post(f"/p/{pid}/cluster/920273/label-value",
                    data={"value": "fields[]", "label": "false-positive",
                          "note": "quickedit form array parameter name",
                          "apply_matches": "true"},
                    follow_redirects=False)
    assert r.status_code == 303

    # exactly the pattern alerts are labeled: ARGS_NAMES:fields[] on 2 rules
    alerts = analysis.alerts_for_pattern(pid, "payload", "fields[]")
    assert len(alerts) == 6650
    assert all(a["label"] == "false-positive" for a in alerts)
    rules = {a["rule_id"] for a in alerts}
    assert rules == {920273, 942432}

    # the entities[] sub-split is NOT whitelisted — same requests, unjudged params
    d = analysis.cluster_detail(pid, 920273)
    by_combo = {(c["uri"], c["target"]): c["labels"] for c in d["combos"]}
    ent = by_combo[("/drupal/index.php/quickedit/metadata", "ARGS:entities[]")]
    assert ent.get("unreviewed") == 665
    assert ent.get("false-positive", 0) == 0
    # the payload 'fields[]' is the NAME echo (ARGS_NAMES evidence): exactly
    # the ARGS_NAMES:fields[] alerts are labeled...
    fnames = by_combo[("/drupal/index.php/quickedit/metadata", "ARGS_NAMES:fields[]")]
    assert fnames.get("false-positive") == 3325
    # ...while the ARGS:fields[] VALUE alerts are different payloads — unjudged
    fvals = by_combo[("/drupal/index.php/quickedit/metadata", "ARGS:fields[]")]
    assert fvals.get("unreviewed") == 3325
    assert fvals.get("false-positive", 0) == 0

    # clusters: 942432's fields[] mass confirmed, everything else untouched
    c273 = next(c for c in analysis.clusters(pid) if c["rule_id"] == 920273)
    assert c273["n_fp"] == 3325 and c273["n_unreviewed"] == 12961 - 3325
    c432 = next(c for c in analysis.clusters(pid) if c["rule_id"] == 942432)
    assert c432["n_fp"] == 3325 and c432["n_unreviewed"] == 7277 - 3325

    # derived verdicts: the 665 quickedit/metadata requests are 'partial'
    derived = analysis.request_stats(pid)
    meta_uids = {a["unique_id"] for a in alerts}
    assert len(meta_uids) == 665
    assert all(derived[u]["verdict"] == "partial" for u in meta_uids)


def test_fields_param_scope_covers_the_whole_parameter(client_with_demo):
    """FPing 'fields[]' with the parameter scope covers the whole parameter:
    the name echo (ARGS_NAMES:fields[]) AND the value alerts (ARGS:fields[]),
    across rules — so the ARGS:fields[] sub-split becomes FP too.
    Content scope (as_param off) stays available for literal-string judgments."""
    client, pid = client_with_demo
    from app import analysis, db

    r = client.post(f"/p/{pid}/cluster/920273/label-value",
                    data={"value": "fields[]", "label": "false-positive",
                          "note": "the fields[] parameter is benign",
                          "apply_matches": "true", "as_param": "true"},
                    follow_redirects=False)
    assert r.status_code == 303

    # the whole-parameter pattern: 9,975 alerts across the two target flavors
    alerts = analysis.alerts_for_pattern(pid, "param", "fields[]")
    assert len(alerts) == 9975
    assert all(a["label"] == "false-positive" for a in alerts)
    import collections
    targets = collections.Counter(a["target"] for a in alerts)
    assert targets == {"ARGS_NAMES:fields[]": 6650, "ARGS:fields[]": 3325}

    # BOTH fields[] sub-splits now show FP — the user's expectation
    d = analysis.cluster_detail(pid, 920273)
    by_combo = {(c["uri"], c["target"]): c["labels"] for c in d["combos"]}
    fvals = by_combo[("/drupal/index.php/quickedit/metadata", "ARGS:fields[]")]
    fnames = by_combo[("/drupal/index.php/quickedit/metadata", "ARGS_NAMES:fields[]")]
    assert fvals.get("false-positive") == 3325 and fvals.get("unreviewed", 0) == 0
    assert fnames.get("false-positive") == 3325

    # ...while entities[] on the same requests is still untouched
    ent = by_combo[("/drupal/index.php/quickedit/metadata", "ARGS:entities[]")]
    assert ent.get("unreviewed") == 665 and ent.get("false-positive", 0) == 0

    # the verdict pattern is recorded as parameter-scoped
    vs = [v for v in db.verdicts(pid) if v["kind"] == "param" and v["value"] == "fields[]"]
    assert len(vs) == 1 and vs[0]["label"] == "false-positive"

    # the payload hunt marks the row as a parameter name (the UI affordance)
    assert any(p["is_param"] for p in d["payloads"] if p["value"] == "fields[]")
    r = client.get(f"/p/{pid}/cluster/920273")
    # UX plan 1.1: the parameter scope is offered but opt-in, not pre-checked
    assert 'name="as_param" value="true"' in r.text
    assert 'name="as_param" value="true" checked' not in r.text
    assert "parameter name" in r.text


def test_entities_param_scope_confirms_its_values_transparently(client_with_demo):
    """The motivating transparency case: FP 'entities[]' as parameter covers the
    parameter's VALUES — 'node/8', 'node/4', … (the nodes being edited) — all on
    quickedit/metadata requests. Nothing on the /node/8 PAGE gets labeled, and
    the payload hunt now attributes value rows to their carrying parameter.
    Content scope (as_param off) keeps the values unreviewed."""
    client, pid = client_with_demo
    from app import analysis, db

    # PARAM scope from a fresh project: name echoes + value alerts on quickedit.
    # Content-only scope is covered independently in the fields[] test above.
    r = client.post(f"/p/{pid}/cluster/920273/label-value",
                    data={"value": "entities[]", "label": "false-positive",
                          "note": "quickedit entities parameter",
                          "apply_matches": "true", "as_param": "true"},
                    follow_redirects=False)
    assert r.status_code == 303
    alerts = analysis.alerts_for_pattern(pid, "param", "entities[]")
    assert len(alerts) == 1995
    assert {a["uri"] for a in alerts} == {"/drupal/index.php/quickedit/metadata"}
    assert all(a["label"] == "false-positive" for a in alerts)
    assert [(v["kind"], v["value"]) for v in db.verdicts(pid)] == [("param", "entities[]")]

    # the VALUES of the parameter ('node/8' x333 etc.) are confirmed — and now
    # the payload hunt attributes them to their carrying parameter
    d = analysis.cluster_detail(pid, 920273)
    by_val = {p["value"]: p for p in d["payloads"]}
    node8 = by_val["node/8"]
    assert node8["labels"].get("false-positive") == 333
    assert node8["params"] == ["entities[]"]          # the self-explanatory bit
    assert node8["is_param"] is False                  # a value, not a name

    # nothing on the /node/8 page was labeled: zero overlap with pattern requests
    node_page_uids = {r["unique_id"] for r in db.requests_iter(pid)
                      if (r["uri"] or "").startswith("/drupal/index.php/node/8")}
    pattern_uids = analysis.pattern_matches(pid, "param", "entities[]")["uids"]
    assert not (node_page_uids & set(pattern_uids))


def test_fields_case_then_group_label_completes_the_request(client_with_demo):
    """The workflow: after the payload FP, the analyst judges the remaining
    match groups one by one (per-group forms) until the request is clean."""
    client, pid = client_with_demo
    from app import analysis

    # FP fields[] (all occurrences)
    client.post(f"/p/{pid}/cluster/920273/label-value",
                data={"value": "fields[]", "label": "false-positive",
                      "apply_matches": "true"}, follow_redirects=False)
    # now FP the entities[] group on ONE quickedit/metadata request via the
    # per-match-group endpoint — only that group changes
    from app import db
    sample = next(a for a in db.alerts_iter(pid, 920273)
                  if a["target"] == "ARGS:entities[]")
    uid = sample["unique_id"]
    r = client.post(f"/p/{pid}/req/{uid}/label-group",
                    data={"rule_id": "920273", "target": "ARGS:entities[]",
                          "matched_value": sample["matched_value"] or "",
                          "full_value": sample["full_value"] or "",
                          "label": "false-positive", "note": "same block ids"},
                    headers={"HX-Request": "true"})
    assert r.status_code == 200
    assert '<div id="request-content">' in r.text
    # the entities[] group on THIS request is labeled; others untouched
    same_group = [a for a in db.alerts_iter(pid, 920273)
                  if a["unique_id"] == uid and a["target"] == "ARGS:entities[]"]
    assert all(a["label"] == "false-positive" for a in same_group)
    others = [a for a in db.alerts_iter(pid, 920273)
              if a["unique_id"] != uid and a["target"] == "ARGS:entities[]"]
    assert all(a["label"] is None for a in others)
    # Judge every remaining match group on this request through the same route.
    seen = set()
    for alert in [a for a in db.request_alerts(pid, uid) if a["label"] is None]:
        key = (alert["rule_id"], alert["target"],
               alert["matched_value"], alert["full_value"])
        if key in seen:
            continue
        seen.add(key)
        response = client.post(
            f"/p/{pid}/req/{uid}/label-group",
            data={"rule_id": str(alert["rule_id"]), "target": alert["target"],
                  "matched_value": alert["matched_value"] or "",
                  "full_value": alert["full_value"] or "",
                  "label": "false-positive", "note": "remaining benign evidence"},
            headers={"HX-Request": "true"})
        assert response.status_code == 200

    assert all(a["label"] == "false-positive" for a in db.request_alerts(pid, uid))
    stats = analysis.request_stats(pid)[uid]
    assert stats["verdict"] == "false-positive"
    assert stats["unreviewed"] == 0
