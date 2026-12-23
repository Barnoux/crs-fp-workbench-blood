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


def test_combo_propagation_preserves_tp_and_suspicious(labeling_client):
    client, pid = labeling_client
    _judge(pid, "u1", "true-positive", "confirmed attack")
    _judge(pid, "u2", "suspicious", "needs review")

    response = _combo(client, pid, "false-positive")

    assert response.status_code == 303
    assert _alert(pid, "u1")["label"] == "true-positive"
    assert _alert(pid, "u1")["label_note"] == "confirmed attack"
    assert _alert(pid, "u2")["label"] == "suspicious"
    assert _alert(pid, "u2")["label_note"] == "needs review"
    assert _alert(pid, "u3")["label"] == "false-positive"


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
    _judge(pid, "u1", "suspicious", "separate suspicion")

    response = _payload(client, pid, "none")

    assert response.status_code == 303
    assert _alert(pid, "u1")["label"] == "suspicious"
    assert _alert(pid, "u2")["label"] is None
    assert _alert(pid, "u3")["label"] is None

    from app import db
    assert not [v for v in db.verdicts(pid) if v["kind"] == "payload"]
    assert len([v for v in db.deleted_verdicts(pid) if v["kind"] == "payload"]) == 1


def test_literal_combo_remains_an_explicit_rejudgment(labeling_client):
    client, pid = labeling_client
    _judge(pid, "u1", "true-positive")
    _judge(pid, "u2", "suspicious")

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
        data={"label": "false-positive", "note": "anchor judgment", "propagate": "true",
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
    data = {"label": "false-positive", "note": "anchor", "propagate": "true",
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
    data = {"label": "false-positive", "note": "anchor", "propagate": "true",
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


def test_request_routes_derive_tp_and_suspicious(labeling_client):
    client, pid = labeling_client
    from app import analysis

    tp = client.post(f"/p/{pid}/req/u1/label",
                     data={"label": "true-positive", "note": "attack"},
                     follow_redirects=False)
    suspicious = client.post(f"/p/{pid}/req/u2/label",
                             data={"label": "suspicious", "note": "review"},
                             follow_redirects=False)

    assert tp.status_code == 303 and suspicious.status_code == 303
    stats = analysis.request_stats(pid)
    assert stats["u1"]["verdict"] == "true-positive"
    assert stats["u2"]["verdict"] == "suspicious"


def test_request_label_normalizes_an_empty_note(labeling_client):
    client, pid = labeling_client

    response = client.post(f"/p/{pid}/req/u1/label",
                           data={"label": "false-positive", "note": ""},
                           follow_redirects=False)

    assert response.status_code == 303
    assert _alert(pid, "u1")["label_note"] is None


def test_signature_context_without_propagate_does_not_label_siblings(labeling_client):
    client, pid = labeling_client

    response = client.post(
        f"/p/{pid}/req/u1/label",
        data={"label": "false-positive", "note": "anchor only",
              "sig_rule": "942460", "sig_target": TARGET, "sig_value": VALUE},
        follow_redirects=False)

    assert response.status_code == 303
    assert _alert(pid, "u1")["label"] == "false-positive"
    assert _alert(pid, "u2")["label"] is None


def test_incomplete_signature_target_returns_400_without_mutation(labeling_client):
    client, pid = labeling_client
    from app import db

    _, anchor_empty = _record("u1", target="", value="")
    _, sibling_empty = _record("u2", target="", value="")
    db.insert_dataset(pid, [], [anchor_empty, sibling_empty])

    response = client.post(
        f"/p/{pid}/req/u1/label",
        data={"label": "false-positive", "note": "anchor only", "propagate": "true",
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
        data={"label": "false-positive", "note": "benign", "propagate": "true",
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
        data={"label": "false-positive", "note": "signature", "propagate": "true",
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
    data = {"label": "false-positive", "note": "signature", "propagate": "true",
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
    broad = {"label": "false-positive", "note": "broad", "propagate": "true",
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
        data={"label": "false-positive", "note": "bad signature", "propagate": "true",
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
        data={"label": "false-positive", "note": "matched evidence", "propagate": "true",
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
