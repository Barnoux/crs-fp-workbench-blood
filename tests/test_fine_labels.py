"""Fine-grained labeling: by (URI, target) sub-split and by payload value.

Alert-level semantics (the core improvement): labeling a combo or a payload
labels ONLY the matching alerts. Other alerts on the same requests — even of
other rules — stay unreviewed. A request becomes 'confirmed clean' only when
ALL its alerts are confirmed; partial confirmations show as 'partial'.
"""
import pytest


def test_label_by_combo(client_with_demo):
    client, pid = client_with_demo
    # label ONLY the contextual/render combo alerts of cluster 942431 as FP
    r = client.post(f"/p/{pid}/cluster/942431/label-combo",
                    data={"uri": "/drupal/index.php/contextual/render",
                          "target": "ARGS:ids[]", "label": "false-positive",
                          "note": "contextual ids"},
                   follow_redirects=False)
    assert r.status_code == 303

    from app import analysis
    d = analysis.cluster_detail(pid, 942431)
    by_combo = {(c["uri"], c["target"]): c["labels"] for c in d["combos"]}
    ctx = by_combo[("/drupal/index.php/contextual/render", "ARGS:ids[]")]
    att = by_combo[("/drupal/index.php/quickedit/attachments", "ARGS:ajax_page_state[libraries]")]
    assert ctx.get("false-positive") == 85          # all combo ALERTS now FP
    assert ctx.get("unreviewed", 0) == 0
    assert att.get("unreviewed") == 388             # other combo untouched
    assert att.get("false-positive", 0) == 0

    # alert-precision: OTHER rules' alerts on the same requests stay unreviewed
    # (the old request-level semantics would have confirmed them silently)
    uids = analysis.combo_uids(pid, 942431, "/drupal/index.php/contextual/render",
                               "ARGS:ids[]")
    other = [a for a in analysis.db.alerts_iter(pid, 920273)
             if a["unique_id"] in set(uids)]
    assert other and all(a["label"] is None for a in other)


def test_label_by_value(client_with_demo):
    client, pid = client_with_demo
    # label ONLY the requests carrying the 'union select from users' payload
    r = client.post(f"/p/{pid}/cluster/942100/label-value",
                    data={"value": "union select from users",
                          "label": "false-positive",
                          "note": "site owner's own search"},
                   follow_redirects=False)
    assert r.status_code == 303

    from app import analysis
    d = analysis.cluster_detail(pid, 942100)
    by_val = {p["value"]: p for p in d["payloads"]}
    assert by_val["union select from users"]["labels"].get("false-positive") == 152
    assert by_val["union select from users"]["labels"].get("unreviewed", 0) == 0
    assert by_val["union select from users"]["reqs"] == 152




def test_label_by_value_is_selective(client_with_demo):
    """Payload labeling labels ONLY the payload's alerts — the star variant's
    alerts (including the ones on the SAME HPP requests) stay unreviewed."""
    client, pid = client_with_demo
    r = client.post(f"/p/{pid}/cluster/942190/label-value",
                    data={"value": "union select from users",
                          "label": "false-positive", "note": "x"},
                   follow_redirects=False)
    assert r.status_code == 303
    from app import analysis
    d = analysis.cluster_detail(pid, 942190)
    by_val = {p["value"]: p for p in d["payloads"]}
    assert by_val["union select from users"]["labels"].get("false-positive") == 152
    # the star value's alerts — even on the SHARED requests — stay unreviewed
    assert by_val["union select * from users"]["labels"].get("unreviewed") == 152
    assert by_val["union select * from users"]["labels"].get("false-positive", 0) == 0
    c190 = next(c for c in analysis.clusters(pid) if c["rule_id"] == 942190)
    assert c190["n_fp"] == 152 and c190["n_unreviewed"] == 152
    # derived verdicts: the 152 pattern-carrying requests are 'partial',
    # the 76 star-only requests remain fully unreviewed
    derived = analysis.request_stats(pid)
    partial = sum(1 for st in derived.values() if st["verdict"] == "partial")
    assert partial == 152


def test_clear_label_by_combo(client_with_demo):
    client, pid = client_with_demo
    client.post(f"/p/{pid}/cluster/942431/label-combo",
                data={"uri": "/drupal/index.php/contextual/render",
                      "target": "ARGS:ids[]", "label": "false-positive", "note": ""},
                follow_redirects=False)
    r = client.post(f"/p/{pid}/cluster/942431/label-combo",
                    data={"uri": "/drupal/index.php/contextual/render",
                          "target": "ARGS:ids[]", "label": "none", "note": ""},
                    follow_redirects=False)
    assert r.status_code == 303
    from app import analysis
    d = analysis.cluster_detail(pid, 942431)
    by_combo = {(c["uri"], c["target"]): c["labels"] for c in d["combos"]}
    assert by_combo[("/drupal/index.php/contextual/render", "ARGS:ids[]")].get("false-positive", 0) == 0
    assert by_combo[("/drupal/index.php/contextual/render", "ARGS:ids[]")].get("unreviewed") == 85
