"""Safety contracts for broad labeling actions, using a tiny synthetic project."""
PATTERN = "/api/ciphers/{id}"
URI_ONE = "/api/ciphers/00000000-0000-0000-0000-000000000001"
URI_TWO = "/api/ciphers/00000000-0000-0000-0000-000000000002"
TARGET = "ARGS:x"
VALUE = "alpha"


def _record(uid, rule_id=942460, uri=URI_ONE, target=TARGET, value=VALUE):
    from app.parsers import AccessRecord, AlertRecord

    request = AccessRecord(unique_id=uid, client_ip="9.9.9.9", ts="2026-01-01 00:00:00",
                           method="POST", uri=uri, protocol="HTTP/2.0", status=200, score_in=5)
    alert = AlertRecord(unique_id=uid, rule_id=rule_id, msg="m", severity="critical", uri=uri,
                        target=target, matched_value="a", full_value=value, data="d",
                        pl=3, attack_class="attack-sqli")
    return request, alert


def _alert(pid, uid, rule_id=None):
    from app import db

    matches = [a for a in db.alerts_iter(pid)
               if a["unique_id"] == uid and (rule_id is None or a["rule_id"] == rule_id)]
    assert len(matches) == 1
    return matches[0]


def _judge(pid, uid, label, note="individual judgment", rule_id=None):
    from app import db

    alert = _alert(pid, uid, rule_id)
    db.bulk_set_alert_label(pid, [alert["id"]], label, note)


def _combo(client, pid, label, uri=PATTERN, propagate=True, note="pattern judgment"):
    data = {"uri": uri, "target": TARGET, "label": label, "note": note}
    if propagate:
        data["apply_matches"] = "true"
    return client.post(f"/p/{pid}/cluster/942460/label-combo", data=data,
                       follow_redirects=False)


def _payload(client, pid, label, propagate=True, value=VALUE, as_param=False,
             note="pattern judgment"):
    data = {"value": value, "label": label, "note": note}
    if propagate:
        data["apply_matches"] = "true"
    if as_param:
        data["as_param"] = "true"
    return client.post(f"/p/{pid}/cluster/942460/label-value", data=data,
                       follow_redirects=False)


def test_combo_propagation_preserves_explicit_judgments(labeling_client):
    client, pid = labeling_client
    _judge(pid, "u1", "true-positive", "confirmed attack")
    _judge(pid, "u2", "false-positive", "already judged")

    response = _combo(client, pid, "false-positive")

    assert response.status_code == 303
    assert _alert(pid, "u1")["label"] == "true-positive"
    assert _alert(pid, "u1")["label_note"] == "confirmed attack"
    # an explicit same-label judgment keeps its own note: the broad action
    # fills only unreviewed alerts, it never rewrites an existing judgment
    assert _alert(pid, "u2")["label"] == "false-positive"
    assert _alert(pid, "u2")["label_note"] == "already judged"
    assert _alert(pid, "u3")["label"] == "false-positive"
    assert _alert(pid, "u3")["label_note"] == "pattern judgment"


def test_payload_propagation_preserves_explicit_judgment(labeling_client):
    client, pid = labeling_client
    _judge(pid, "u1", "true-positive", "confirmed attack")

    response = _payload(client, pid, "false-positive")

    assert response.status_code == 303
    assert _alert(pid, "u1")["label"] == "true-positive"
    assert _alert(pid, "u1")["label_note"] == "confirmed attack"
    assert _alert(pid, "u2")["label"] == "false-positive"
    assert _alert(pid, "u3")["label"] == "false-positive"


def test_combo_clear_propagates_and_preserves_different_judgments(labeling_client):
    client, pid = labeling_client
    assert _combo(client, pid, "false-positive").status_code == 303
    _judge(pid, "u1", "true-positive", "separate attack judgment")

    response = _combo(client, pid, "none")

    assert response.status_code == 303
    assert _alert(pid, "u1")["label"] == "true-positive"
    assert _alert(pid, "u2")["label"] is None
    assert _alert(pid, "u3")["label"] is None

    from app import db
    assert not [v for v in db.verdicts(pid) if v["kind"] == "combo"]
    deleted = [v for v in db.deleted_verdicts(pid) if v["kind"] == "combo"]
    assert len(deleted) == 1 and deleted[0]["label"] == "false-positive"

    # A repeat clear has no live pattern to sweep and cannot erase later work.
    _judge(pid, "u3", "false-positive", "later explicit judgment")
    assert _combo(client, pid, "none").status_code == 303
    assert _alert(pid, "u3")["label"] == "false-positive"
    assert _alert(pid, "u3")["label_note"] == "later explicit judgment"


def test_payload_clear_propagates_and_preserves_different_judgments(labeling_client):
    client, pid = labeling_client
    assert _payload(client, pid, "false-positive").status_code == 303
    _judge(pid, "u1", "true-positive", "separate judgment")

    response = _payload(client, pid, "none")

    assert response.status_code == 303
    assert _alert(pid, "u1")["label"] == "true-positive"
    assert _alert(pid, "u2")["label"] is None
    assert _alert(pid, "u3")["label"] is None

    from app import db
    assert not [v for v in db.verdicts(pid) if v["kind"] == "payload"]
    assert len([v for v in db.deleted_verdicts(pid) if v["kind"] == "payload"]) == 1


def test_literal_combo_remains_an_explicit_rejudgment(labeling_client):
    client, pid = labeling_client
    _judge(pid, "u1", "true-positive")

    response = _combo(client, pid, "false-positive", uri=URI_ONE, propagate=False)

    assert response.status_code == 303
    assert _alert(pid, "u1")["label"] == "false-positive"
    assert _alert(pid, "u2")["label"] == "false-positive"
    assert _alert(pid, "u3")["label"] is None


def test_query_collapsed_row_preserves_explicit_judgments(labeling_client):
    client, pid = labeling_client
    from app import db

    request4, alert4 = _record("u4", uri="/api/ciphers/same?variant=1")
    request5, alert5 = _record("u5", uri="/api/ciphers/same?variant=2")
    db.insert_dataset(pid, [request4, request5], [alert4, alert5])
    _judge(pid, "u4", "true-positive", "query variant attack")

    response = _combo(client, pid, "false-positive", uri="/api/ciphers/same", propagate=False)

    assert response.status_code == 303
    assert _alert(pid, "u4")["label"] == "true-positive"
    assert _alert(pid, "u4")["label_note"] == "query variant attack"
    assert _alert(pid, "u5")["label"] == "false-positive"


def test_pattern_rejudgment_updates_previous_pattern_labels(labeling_client):
    client, pid = labeling_client
    from app import db

    _judge(pid, "u1", "true-positive", "individual attack")
    assert _combo(client, pid, "false-positive").status_code == 303
    response = _combo(client, pid, "true-positive", note="new pattern judgment")

    assert response.status_code == 303
    assert _alert(pid, "u1")["label"] == "true-positive"
    assert _alert(pid, "u1")["label_note"] == "individual attack"
    assert _alert(pid, "u2")["label"] == "true-positive"
    assert _alert(pid, "u2")["label_note"] == "new pattern judgment"
    assert _alert(pid, "u3")["label"] == "true-positive"
    verdict = next(v for v in db.verdicts(pid) if v["kind"] == "combo")
    assert verdict["label"] == "true-positive"


def test_pattern_rejudgment_preserves_same_label_explicit_judgment(labeling_client):
    client, pid = labeling_client
    assert _combo(client, pid, "true-positive").status_code == 303
    _judge(pid, "u1", "true-positive", "explicit same-label attack")

    response = _combo(client, pid, "false-positive", note="new pattern judgment")

    assert response.status_code == 303
    assert _alert(pid, "u1")["label"] == "true-positive"
    assert _alert(pid, "u1")["label_note"] == "explicit same-label attack"
    assert _alert(pid, "u2")["label"] == "false-positive"
    assert _alert(pid, "u2")["label_note"] == "new pattern judgment"
    assert _alert(pid, "u3")["label"] == "false-positive"


def test_pattern_clear_preserves_same_label_explicit_judgment(labeling_client):
    client, pid = labeling_client
    assert _combo(client, pid, "true-positive").status_code == 303
    _judge(pid, "u1", "true-positive", "explicit same-label attack")

    response = _combo(client, pid, "none")

    assert response.status_code == 303
    assert _alert(pid, "u1")["label"] == "true-positive"
    assert _alert(pid, "u1")["label_note"] == "explicit same-label attack"
    assert _alert(pid, "u2")["label"] is None
    assert _alert(pid, "u3")["label"] is None


def test_signature_propagation_preserves_sibling_judgments(labeling_client):
    client, pid = labeling_client
    from app import analysis, db

    _judge(pid, "u2", "true-positive", "sibling attack")
    _, other = _record("u2", rule_id=920273, target="ARGS:other", value="other")
    db.insert_dataset(pid, [], [other])

    # Wrong-target evidence comes first; two genuine identical matches must
    # still produce one sibling and both matching alerts must be filled.
    request4, matching = _record("u4")
    _, wrong = _record("u4", target="ARGS:wrong", value="wrong")
    db.insert_dataset(pid, [request4], [wrong, matching, matching])
    siblings = analysis.signature_siblings(pid, "u1", 942460, TARGET, VALUE)
    sibling_uids = [s["unique_id"] for s in siblings]
    assert "u2" in sibling_uids
    assert sibling_uids.count("u4") == 1

    response = client.post(
        f"/p/{pid}/req/u1/label",
        data={"label": "false-positive", "note": "anchor judgment",
              "sig_rule": "942460", "sig_target": TARGET, "sig_value": VALUE},
        follow_redirects=False)

    assert response.status_code == 303
    assert _alert(pid, "u2", 942460)["label"] == "true-positive"
    assert _alert(pid, "u2", 942460)["label_note"] == "sibling attack"
    assert _alert(pid, "u2", 920273)["label"] is None
    filled = [a for a in db.alerts_iter(pid, 942460)
              if a["unique_id"] == "u4" and a["target"] == TARGET]
    assert len(filled) == 2 and all(a["label"] == "false-positive" for a in filled)
    wrong_saved = [a for a in db.alerts_iter(pid, 942460)
                   if a["unique_id"] == "u4" and a["target"] == "ARGS:wrong"]
    assert len(wrong_saved) == 1 and wrong_saved[0]["label"] is None


def test_signature_clear_propagates_and_preserves_different_judgments(labeling_client):
    client, pid = labeling_client
    from app import db

    request4, alert4 = _record("u4")
    db.insert_dataset(pid, [request4], [alert4])
    data = {"label": "false-positive", "note": "anchor",
            "sig_rule": "942460", "sig_target": TARGET, "sig_value": VALUE}
    assert client.post(f"/p/{pid}/req/u1/label", data=data,
                       follow_redirects=False).status_code == 303
    _judge(pid, "u2", "true-positive", "separate sibling attack")

    data["label"] = "none"
    data["note"] = ""
    response = client.post(f"/p/{pid}/req/u1/label", data=data, follow_redirects=False)

    assert response.status_code == 303
    assert _alert(pid, "u1")["label"] is None
    assert _alert(pid, "u2")["label"] == "true-positive"
    assert _alert(pid, "u4")["label"] is None


def test_signature_clear_preserves_same_label_explicit_judgment(labeling_client):
    client, pid = labeling_client
    from app import db

    request4, alert4 = _record("u4")
    db.insert_dataset(pid, [request4], [alert4])
    data = {"label": "false-positive", "note": "anchor",
            "sig_rule": "942460", "sig_target": TARGET, "sig_value": VALUE}
    assert client.post(f"/p/{pid}/req/u1/label", data=data,
                       follow_redirects=False).status_code == 303
    _judge(pid, "u2", "false-positive", "explicit same-label judgment")

    data["label"] = "none"
    data["note"] = ""
    response = client.post(f"/p/{pid}/req/u1/label", data=data, follow_redirects=False)

    assert response.status_code == 303
    assert _alert(pid, "u2")["label"] == "false-positive"
    assert _alert(pid, "u2")["label_note"] == "explicit same-label judgment"
    assert _alert(pid, "u4")["label"] is None


def test_param_clear_is_kind_aware_and_withdraws_the_pattern(labeling_client):
    client, pid = labeling_client
    from app import db

    request4, alert4 = _record("u4", uri=URI_TWO, target="ARGS_NAMES:x", value="x")
    db.insert_dataset(pid, [request4], [alert4])
    assert _payload(client, pid, "false-positive", value="x", as_param=True).status_code == 303
    assert all(a["label"] == "false-positive" for a in db.alerts_iter(pid))

    # Payload clear cannot withdraw or clear a parameter-scoped pattern.
    assert _payload(client, pid, "none", value="x").status_code == 303
    assert all(a["label"] == "false-positive" for a in db.alerts_iter(pid))

    assert _payload(client, pid, "none", value="x", as_param=True).status_code == 303
    assert all(a["label"] is None for a in db.alerts_iter(pid))
    assert not [v for v in db.verdicts(pid) if v["kind"] == "param"]
    assert len([v for v in db.deleted_verdicts(pid) if v["kind"] == "param"]) == 1


def test_request_routes_derive_verdicts_and_reject_unknown_ones(labeling_client):
    client, pid = labeling_client
    from app import analysis

    tp = client.post(f"/p/{pid}/req/u1/label-group",
                     data={"rule_id": "942460", "target": TARGET,
                           "matched_value": "a", "full_value": VALUE,
                           "label": "true-positive", "note": "attack"},
                     follow_redirects=False)
    fp = client.post(f"/p/{pid}/req/u2/label-group",
                     data={"rule_id": "942460", "target": TARGET,
                           "matched_value": "a", "full_value": VALUE,
                           "label": "false-positive", "note": "benign"},
                     follow_redirects=False)
    unknown = client.post(f"/p/{pid}/req/u3/label",
                          data={"label": "suspicious", "note": "retired verdict"},
                          follow_redirects=False)

    assert tp.status_code == 303 and fp.status_code == 303
    assert unknown.status_code == 400      # 'suspicious' is no longer a verdict
    stats = analysis.request_stats(pid)
    assert stats["u1"]["verdict"] == "true-positive"
    assert stats["u2"]["verdict"] == "false-positive"
    assert stats["u3"]["verdict"] == "unreviewed"   # the rejected post changed nothing


def test_request_label_normalizes_an_empty_note(labeling_client):
    client, pid = labeling_client

    response = client.post(f"/p/{pid}/req/u1/label-group",
                           data={"rule_id": "942460", "target": TARGET,
                                 "matched_value": "a", "full_value": VALUE,
                                 "label": "false-positive", "note": ""},
                           follow_redirects=False)

    assert response.status_code == 303
    assert _alert(pid, "u1")["label_note"] is None


def test_request_label_without_signature_is_rejected_without_mutation(labeling_client):
    """There is deliberately no whole-request action: a post without a selected
    signature is rejected visibly and labels nothing — alerts are the judgment
    unit, and a request's verdict is derived, never judged."""
    client, pid = labeling_client
    from app import db

    response = client.post(
        f"/p/{pid}/req/u1/label",
        data={"label": "false-positive", "note": "whole request"},
        follow_redirects=False)

    assert response.status_code == 400
    assert "No signature selected" in response.text
    assert all(a["label"] is None for a in db.alerts_iter(pid))


def test_incomplete_signature_target_returns_400_without_mutation(labeling_client):
    client, pid = labeling_client
    from app import db

    _, anchor_empty = _record("u1", target="", value="")
    _, sibling_empty = _record("u2", target="", value="")
    db.insert_dataset(pid, [], [anchor_empty, sibling_empty])

    response = client.post(
        f"/p/{pid}/req/u1/label",
        data={"label": "false-positive", "note": "anchor only",
              "sig_rule": "942460", "sig_target": "", "sig_value": ""},
        follow_redirects=False)

    assert response.status_code == 400
    assert all(a["label"] is None for a in db.alerts_iter(pid))


def test_signature_without_value_filter_labels_all_values_with_provenance(labeling_client):
    client, pid = labeling_client
    import json
    from app import db

    _, beta = _record("u2", value="beta")
    db.insert_dataset(pid, [], [beta])

    response = client.post(
        f"/p/{pid}/req/u1/label",
        data={"label": "false-positive", "note": "benign",
              "sig_rule": "942460", "sig_target": TARGET, "sig_value": ""},
        follow_redirects=False)

    assert response.status_code == 303
    assert _alert(pid, "u1")["label_note"] == "benign"
    saved = [a for a in db.alerts_iter(pid, 942460)
             if a["unique_id"] == "u2" and a["target"] == TARGET]
    assert len(saved) == 2
    assert all(a["label"] == "false-positive" and a["label_note"] == "benign"
               for a in saved)
    key = json.dumps([942460, URI_ONE, TARGET, None],
                     ensure_ascii=False, separators=(",", ":"))
    assert {a["label_source"] for a in saved} == {f"signature:{key}"}


def test_signature_propagation_scopes_anchor_to_matching_alerts(labeling_client):
    client, pid = labeling_client
    from app import db

    _, other = _record("u1", rule_id=920273, target="ARGS:other", value="other")
    db.insert_dataset(pid, [], [other])

    response = client.post(
        f"/p/{pid}/req/u1/label",
        data={"label": "false-positive", "note": "signature",
              "sig_rule": "942460", "sig_target": TARGET, "sig_value": VALUE},
        follow_redirects=False)

    assert response.status_code == 303
    assert _alert(pid, "u1", 942460)["label"] == "false-positive"
    assert _alert(pid, "u1", 920273)["label"] is None
    assert _alert(pid, "u2", 942460)["label"] == "false-positive"


def test_signature_clear_preserves_other_anchor_judgments(labeling_client):
    client, pid = labeling_client
    from app import db

    _, other = _record("u1", rule_id=920273, target="ARGS:other", value="other")
    db.insert_dataset(pid, [], [other])
    data = {"label": "false-positive", "note": "signature",
            "sig_rule": "942460", "sig_target": TARGET, "sig_value": VALUE}
    assert client.post(f"/p/{pid}/req/u1/label", data=data,
                       follow_redirects=False).status_code == 303
    _judge(pid, "u1", "true-positive", "separate attack", rule_id=920273)

    data.update(label="none", note="")
    response = client.post(f"/p/{pid}/req/u1/label", data=data,
                           follow_redirects=False)

    assert response.status_code == 303
    assert _alert(pid, "u1", 942460)["label"] is None
    assert _alert(pid, "u2", 942460)["label"] is None
    preserved = _alert(pid, "u1", 920273)
    assert preserved["label"] == "true-positive"
    assert preserved["label_note"] == "separate attack"


def test_signature_value_scope_can_be_narrowed_then_cleared(labeling_client):
    client, pid = labeling_client
    from app import db

    _, beta = _record("u2", value="beta")
    db.insert_dataset(pid, [], [beta])
    broad = {"label": "false-positive", "note": "broad",
             "sig_rule": "942460", "sig_target": TARGET, "sig_value": ""}
    assert client.post(f"/p/{pid}/req/u1/label", data=broad,
                       follow_redirects=False).status_code == 303

    narrow = dict(broad, label="true-positive", note="narrow", sig_value=VALUE)
    assert client.post(f"/p/{pid}/req/u1/label", data=narrow,
                       follow_redirects=False).status_code == 303

    assert _alert(pid, "u1", 942460)["label"] == "true-positive"
    sibling = [a for a in db.alerts_iter(pid, 942460)
               if a["unique_id"] == "u2" and a["target"] == TARGET]
    alpha = next(a for a in sibling if a["full_value"] == VALUE)
    other = next(a for a in sibling if a["full_value"] == "beta")
    assert (alpha["label"], alpha["label_note"]) == ("true-positive", "narrow")
    assert (other["label"], other["label_note"]) == ("false-positive", "broad")
    assert alpha["label_source"] != other["label_source"]

    narrow.update(label="none", note="")
    assert client.post(f"/p/{pid}/req/u1/label", data=narrow,
                       follow_redirects=False).status_code == 303

    assert _alert(pid, "u1", 942460)["label"] is None
    alpha = next(a for a in db.alerts_iter(pid, 942460)
                 if a["unique_id"] == "u2" and a["full_value"] == VALUE)
    other = next(a for a in db.alerts_iter(pid, 942460)
                 if a["unique_id"] == "u2" and a["full_value"] == "beta")
    assert alpha["label"] is None
    assert (other["label"], other["label_note"]) == ("false-positive", "broad")


def test_unknown_signature_anchor_returns_400_without_mutation(labeling_client):
    client, pid = labeling_client
    from app import db

    response = client.post(
        f"/p/{pid}/req/u1/label",
        data={"label": "false-positive", "note": "bad signature",
              "sig_rule": "999999", "sig_target": TARGET, "sig_value": VALUE},
        follow_redirects=False)

    assert response.status_code == 400
    assert all(a["label"] is None for a in db.alerts_iter(pid))


def test_empty_full_value_uses_matched_value_for_signature(labeling_client):
    client, pid = labeling_client
    from app import db

    _, anchor = _record("u1", rule_id=920273, target="ARGS:empty", value="")
    _, sibling = _record("u2", rule_id=920273, target="ARGS:empty", value="")
    anchor.matched_value = sibling.matched_value = "x"
    db.insert_dataset(pid, [], [anchor, sibling])

    response = client.post(
        f"/p/{pid}/req/u1/label",
        data={"label": "false-positive", "note": "matched evidence",
              "sig_rule": "920273", "sig_target": "ARGS:empty", "sig_value": "x"},
        follow_redirects=False)

    assert response.status_code == 303
    saved = [a for a in db.alerts_iter(pid, 920273) if a["target"] == "ARGS:empty"]
    assert len(saved) == 2
    assert all(a["label"] == "false-positive" for a in saved)
    assert all(a["full_value"] is None for a in saved)


def test_signature_owner_normalizes_value_scope_and_unicode():
    import json
    from app.main import _signature_owner

    def source(value):
        key = json.dumps([942460, "/é", TARGET, value],
                         ensure_ascii=False, separators=(",", ":"))
        return f"signature:{key}"

    expected = json.dumps([942460, "/é", TARGET],
                          ensure_ascii=False, separators=(",", ":"))
    assert _signature_owner(source(None)) == expected
    assert _signature_owner(source(VALUE)) == expected
    assert _signature_owner(None) == ""
    assert _signature_owner("verdict:7") == "verdict:7"


def test_pattern_verdicts_require_a_justification(labeling_client):
    """UX plan 0.3: broad/pattern verdicts must carry a note — it is the audit
    trail for every alert the action labels. Blank notes are rejected with 400
    and mutate nothing."""
    client, pid = labeling_client
    from app import db

    # combo pattern, whitespace-only note -> 400, nothing recorded or labeled
    r = client.post(f"/p/{pid}/cluster/942460/label-combo",
                    data={"uri": URI_ONE, "target": TARGET,
                          "label": "false-positive", "note": "   "},
                    follow_redirects=False)
    assert r.status_code == 400
    assert "justification" in r.text.lower()
    assert db.verdicts(pid) == []
    assert _alert(pid, "u1")["label"] is None

    # cluster payload pattern, no note -> 400
    r = client.post(f"/p/{pid}/cluster/942460/label-value",
                    data={"value": VALUE, "label": "false-positive"},
                    follow_redirects=False)
    assert r.status_code == 400
    assert db.verdicts(pid) == []

    # project-scoped value verdict, no note -> 400
    r = client.post(f"/p/{pid}/label-value",
                    data={"value": VALUE, "label": "false-positive"},
                    follow_redirects=False)
    assert r.status_code == 400
    assert db.verdicts(pid) == []

    # signature propagation, no note -> 400
    r = client.post(f"/p/{pid}/req/u1/label",
                    data={"label": "false-positive",
                          "sig_rule": "942460", "sig_target": TARGET},
                    follow_redirects=False)
    assert r.status_code == 400
    assert _alert(pid, "u1")["label"] is None


def test_missing_verdict_selection_is_rejected_not_treated_as_clear(labeling_client):
    """UX plan 1.1: no verdict is preselected, so an empty label means the
    analyst submitted without choosing. That must be rejected with a visible
    message and mutate nothing — never silently interpreted as 'clear'.
    'none'/'unreviewed' remain the explicit clear values."""
    client, pid = labeling_client
    from app import db

    posts = (
        (f"/p/{pid}/req/u1/label", {"note": "x"}),
        (f"/p/{pid}/req/u1/label-group", {"rule_id": "942460", "target": TARGET,
                                          "matched_value": "a", "full_value": VALUE}),
        (f"/p/{pid}/cluster/942460/label-combo", {"uri": URI_ONE, "target": TARGET,
                                                  "note": "x"}),
        (f"/p/{pid}/cluster/942460/label-value", {"value": VALUE, "note": "x"}),
        (f"/p/{pid}/label-value", {"value": VALUE, "note": "x"}),
    )
    for url, data in posts:
        r = client.post(url, data=data, follow_redirects=False)
        assert r.status_code == 400, url
        assert "choose a verdict" in r.text.lower(), url
    assert db.verdicts(pid) == []
    assert all(a["label"] is None for a in db.alerts_iter(pid))

    # the explicit clear values still work
    r = client.post(f"/p/{pid}/req/u1/label-group",
                    data={"rule_id": "942460", "target": TARGET,
                          "matched_value": "a", "full_value": VALUE,
                          "label": "none"},
                    follow_redirects=False)
    assert r.status_code == 303


def test_broad_action_preview_reports_blast_radius_without_mutating(labeling_client):
    """UX plan 1.4: before a broad/pattern action is applied, a preview
    reports what it would touch — computed from the SAME selection the
    apply path uses, so the preview cannot drift from the action — and
    mutates nothing: no verdict recorded, no label changed."""
    client, pid = labeling_client
    from app import db

    # cluster payload pattern, all occurrences: u1+u2 (942460) + u3 (942431)
    r = client.post(f"/p/{pid}/cluster/942460/label-value",
                    data={"value": VALUE, "label": "false-positive",
                          "apply_matches": "true", "preview": "true"},
                    headers={"HX-Request": "true"},
                    follow_redirects=False)
    assert r.status_code == 200
    assert "Would label" in r.text
    assert "<b>3 alerts</b>" in r.text
    assert "<b>3 requests</b>" in r.text
    assert "<b>2 rules</b>" in r.text

    # the no-JS path: a plain POST gets a full page inside the app shell
    # with a way back — never a bare fragment dead end
    r = client.post(f"/p/{pid}/cluster/942460/label-value",
                    data={"value": VALUE, "label": "false-positive",
                          "apply_matches": "true", "preview": "true"},
                    follow_redirects=False)
    assert r.status_code == 200
    assert "Would label 3 alerts" in r.text
    assert "<topnav" in r.text or 'class="topnav"' in r.text
    assert "Back to the form" in r.text

    # same form without all-occurrences: this rule's carriers only (u1+u2)
    r = client.post(f"/p/{pid}/cluster/942460/label-value",
                    data={"value": VALUE, "label": "false-positive",
                          "preview": "true"},
                    headers={"HX-Request": "true"},
                    follow_redirects=False)
    assert "<b>2 alerts</b>" in r.text
    assert "<b>1 rule</b>" in r.text

    # combo row preview (one literal URI -> the explicit selection)
    r = client.post(f"/p/{pid}/cluster/942460/label-combo",
                    data={"uri": URI_ONE, "target": TARGET,
                          "label": "false-positive", "preview": "true"},
                    headers={"HX-Request": "true"},
                    follow_redirects=False)
    assert r.status_code == 200
    assert "<b>2 alerts</b>" in r.text

    # signature propagation preview: the anchor u1 + sibling u2
    r = client.post(f"/p/{pid}/req/u1/label",
                    data={"label": "false-positive",
                          "sig_rule": "942460", "sig_target": TARGET,
                          "sig_value": VALUE, "preview": "true"},
                    headers={"HX-Request": "true"},
                    follow_redirects=False)
    assert r.status_code == 200
    assert "<b>2 alerts</b>" in r.text
    assert "<b>2 requests</b>" in r.text

    # project-scoped value verdict preview (the pivot-card flow)
    r = client.post(f"/p/{pid}/label-value",
                    data={"value": VALUE, "label": "false-positive",
                          "preview": "true"},
                    headers={"HX-Request": "true"},
                    follow_redirects=False)
    assert r.status_code == 200
    assert "<b>3 alerts</b>" in r.text

    # nothing was mutated by any of the previews
    assert db.verdicts(pid) == []
    assert all(a["label"] is None for a in db.alerts_iter(pid))


def test_preview_count_matches_what_the_apply_path_labels(labeling_client):
    """The preview reuses the apply path's selection, so its count is
    exactly what a real apply then labels — no drift between the promise
    and the action."""
    client, pid = labeling_client
    from app import db

    data = {"value": VALUE, "label": "false-positive",
            "apply_matches": "true", "note": "structural"}
    r = client.post(f"/p/{pid}/cluster/942460/label-value",
                    data={**data, "preview": "true"},
                    headers={"HX-Request": "true"}, follow_redirects=False)
    assert "<b>3 alerts</b>" in r.text

    r = client.post(f"/p/{pid}/cluster/942460/label-value",
                    data=data, follow_redirects=False)
    assert r.status_code == 303
    labeled = [a for a in db.alerts_iter(pid) if a["label"] == "false-positive"]
    assert len(labeled) == 3


def test_precise_labels_stay_note_optional(labeling_client):
    """Documented policy (UX plan 0.3): the precise judgment unit — one match
    group on one request — remains note-optional. Pattern/broad actions
    (including signature propagation) require the justification."""
    client, pid = labeling_client

    r = client.post(f"/p/{pid}/req/u1/label-group",
                    data={"rule_id": "942460", "target": TARGET,
                          "matched_value": "a", "full_value": VALUE,
                          "label": "false-positive"},
                    follow_redirects=False)
    assert r.status_code == 303


def test_pattern_verdict_with_note_still_works(labeling_client):
    client, pid = labeling_client
    from app import db

    r = client.post(f"/p/{pid}/cluster/942460/label-combo",
                    data={"uri": URI_ONE, "target": TARGET,
                          "label": "false-positive",
                          "note": "structural bracket syntax"},
                    follow_redirects=False)
    assert r.status_code == 303
    vs = db.verdicts(pid)
    assert len(vs) == 1 and vs[0]["note"] == "structural bracket syntax"


def test_legacy_suspicious_labels_stay_readable_and_clearable(labeling_client):
    """Legacy 'suspicious' labels (a removed verdict value) display as stored,
    count as unreviewed in derived verdicts, and can be cleared or re-judged —
    never silently rewritten (README: 'Legacy labels')."""
    client, pid = labeling_client
    from app import analysis, db

    # simulate a row labeled by an older version of the tool
    db.bulk_set_alert_label(pid, [_alert(pid, "u1")["id"]],
                            "suspicious", "legacy note", None)

    # derived verdicts: legacy values count as unreviewed, not as TP
    assert analysis.request_stats(pid)["u1"]["verdict"] == "unreviewed"

    # display: the stored value passes through readable
    r = client.get(f"/p/{pid}/req/u1")
    assert r.status_code == 200
    assert "suspicious" in r.text

    # clearing works like any open alert (no justification needed to clear)
    r = client.post(f"/p/{pid}/req/u1/label-group",
                    data={"rule_id": "942460", "target": TARGET,
                          "matched_value": "a", "full_value": VALUE,
                          "label": "unreviewed"},
                    follow_redirects=False)
    assert r.status_code == 303
    assert _alert(pid, "u1")["label"] is None
