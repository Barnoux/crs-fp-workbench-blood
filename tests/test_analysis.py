"""Analysis acceptance tests, run against a demo-seeded temp DB.
All expected numbers were verified independently."""
import collections

from app import analysis, db


def test_distribution(pid):
    dist = analysis.distribution(list(db.requests_iter(pid)))
    assert dist["total"] == 10000
    assert dist["freq"][171] == 6 and dist["freq"][144] == 1
    assert dist["freq"][93] == 701 and dist["freq"][74] == 388
    assert round(dist["avg"], 4) == 12.6065
    assert dist["sum"] == 126065


def test_blocked_at_threshold(pid):
    rows = list(db.requests_iter(pid))
    assert analysis.blocked_count(rows, 5) == 4986
    # >=100: the 144 (x1) and 171 (x6) outliers
    assert analysis.blocked_count(rows, 100) == 7
    # >=50: 74(388) + 78(76) + 79(1) + 93(701) + 144(1) + 171(6)
    assert analysis.blocked_count(rows, 50) == 1173


def test_clusters(pid):
    cs = analysis.clusters(pid)
    by_id = {c["rule_id"]: c for c in cs}
    assert by_id[920273]["n"] == 12961 and by_id[920273]["mass"] == 64805
    assert by_id[920273]["n_uris"] == 7 and by_id[920273]["n_targets"] == 36
    assert by_id[942450]["n"] == 4646 and by_id[942450]["mass"] == 23230
    assert by_id[942431]["n"] == 473 and by_id[942431]["reqs"] == 445
    # unreviewed before labeling
    assert by_id[942431]["mass_unreviewed"] == 1419


def test_cluster_detail_942431(pid):
    d = analysis.cluster_detail(pid, 942431)
    assert d["n"] == 473
    combos = {(c["uri"], c["target"]): c["count"] for c in d["combos"]}
    assert combos[("/drupal/index.php/quickedit/attachments", "ARGS:ajax_page_state[libraries]")] == 388
    assert combos[("/drupal/index.php/contextual/render", "ARGS:ids[]")] == 85
    assert d["pl"] == 3
    # residual evidence: other rules fire on the same requests
    resid = dict(d["residual_rules"])
    assert resid.get(942432, 0) > 0 and resid.get(920273, 0) > 0


def test_payload_hunt_search_cluster(pid):
    d = analysis.cluster_detail(pid, 942100)
    payloads = {p["value"]: p for p in d["payloads"]}
    assert payloads["union select from users"]["count"] == 152
    assert payloads["union select from users"]["reqs"] == 152
    # outliers exist (rare targets)
    outs = analysis.outliers(pid)
    keys = {(o["rule_id"], o["target"]) for o in outs}
    assert (920273, "ARGS:date") in keys


def test_param_reconstruction(pid):
    # an install.php POST wizard request has full body evidence
    alerts = list(db.alerts_iter(pid, 920273))
    body_alert = next(a for a in alerts if a["data"].startswith("REQUEST_BODY=langcode=en"))
    ev = analysis.request_evidence(pid, body_alert["unique_id"])
    names = [p["name"] for p in ev["params"]]
    assert "langcode" in names and "form_id" in names and "op" in names
    op = next(p for p in ev["params"] if p["name"] == "op")
    assert op["values"] == ["Save and continue"]


def test_pivot(pid):
    result = analysis.pivot(pid, "value", q="union select")
    rows = result["rows"]
    keys = {r["key"]: r for r in rows}
    # 6 SQLi rules x152 + 920273 ARGS:keys evidence (152)
    assert keys["union select from users"]["n"] == 1064
    # 5 SQLi rules x152 (no libinjection on the * variant) + 920273 (152)
    assert keys["union select * from users"]["n"] == 912
    # totals count DISTINCT requests, never the sum of per-group counts
    assert result["alerts"] == sum(r["n"] for r in rows)
    assert result["requests"] <= sum(r["reqs"] for r in rows)


def test_value_uids(pid):
    # every request carrying the SQLi probe in rule 942100's cluster
    uids = analysis.value_uids(pid, 942100, "union select from users")
    assert len(uids) == 152
    # a value that occurs nowhere labels nothing
    assert analysis.value_uids(pid, 942100, "no such payload") == []


def test_signature_siblings(pid):
    # the search/node SQLi probe: 152 requests share the exact
    # (rule, uri, target, value) signature — the anchor's siblings are the rest
    alerts = list(db.crs_alerts_iter(pid, 942100))
    anchor = next(a for a in alerts
                  if a["uri"] == "/drupal/index.php/search/node"
                  and a["target"] == "ARGS:keys"
                  and a["full_value"] == "union select from users")
    sib = analysis.signature_siblings(pid, anchor["unique_id"], 942100,
                                      "ARGS:keys", "union select from users")
    assert len(sib) == 151
    assert all(s["unique_id"] != anchor["unique_id"] for s in sib)
    # every sibling carries its derived verdict and stats
    assert all(s["label"] and "verdict" in s["stats"] for s in sib)
    # a value filter no sibling matches leaves none
    assert analysis.signature_siblings(pid, anchor["unique_id"], 942100,
                                       "ARGS:keys", "a different value") == []
