"""Duplicate / multiplicity handling tests.

The tutorial-8 data exhibits two distinct phenomena:
1. identical alerts — one per parameter instance (ids[] x9 in contextual/render)
2. parameter pollution — keys submitted in query string AND body with different
   values on 76 search requests (the reason rule 921180 fires there)

All alerts must be preserved for scoring; the analysis annotates and collapses
them for display only.
"""


def test_duplicates_report_identical(pid):
    from app import analysis
    rep = analysis.duplicates_report(pid)
    id_by_key = {(d["rule_id"], d["target"]): d for d in rep["identical"]}
    # multi-instance array params produce identical ARGS_NAMES alerts
    key = (920273, "ARGS_NAMES:ids[]")
    assert key in id_by_key
    d = id_by_key[key]
    assert d["max_instances"] >= 5          # ids[] submitted up to 9 times
    assert d["alerts"] > d["groups"]        # several groups, several requests
    # only the bracket-name rules exhibit identical alerts in this dataset
    assert {r for r, t in id_by_key} <= {920273, 942432}
    # total extra rows vs unique matches must be consistent with alert totals
    extra = sum(d["alerts"] - d["groups"] for d in rep["identical"])
    assert extra > 0


def test_duplicates_report_hpp(pid):
    from app import analysis
    rep = analysis.duplicates_report(pid)
    hpp = {d["param"]: d for d in rep["hpp"]}
    # keys was submitted twice (query + body) with DIFFERENT values on 76 requests
    assert "keys" in hpp
    d = hpp["keys"]
    assert d["requests"] >= 76
    assert len(d["values"]) >= 2
    # and rule 921180 fired on those very requests (cross-link)
    assert d["hpp_rule_requests"] >= 76
    # array params also register as HPP-able targets with repeated instances,
    # but with the SAME value for ARGS_NAMES — the report only lists params
    # with distinct VALUES on the same request


def test_cluster_unique_matches(pid):
    from app import analysis, db
    d = analysis.cluster_detail(pid, 920273)
    alerts = list(db.alerts_iter(pid, 920273))
    expected_unique = len({(a["unique_id"], a["target"]) for a in alerts})
    assert d["n"] == len(alerts) == 12961
    # independent raw-alert count: identical alerts collapse by request + target
    assert d["n_unique_matches"] == expected_unique < d["n"]
    assert d["n_duplicate_alerts"] == len(alerts) - expected_unique
    # clusters list exposes the same metric
    c = next(x for x in analysis.clusters(pid) if x["rule_id"] == 920273)
    assert c["n_unique"] == expected_unique


def test_request_breakdown_grouping(pid):
    """The inspector collapses identical alerts and keeps the math intact."""
    from app import analysis, db
    # find a contextual/render request with 9 identical ARGS_NAMES:ids[] alerts
    target_uid = None
    for a in db.alerts_iter(pid, 920273):
        if a["target"] == "ARGS_NAMES:ids[]":
            target_uid = a["unique_id"]
            break
    ev = analysis.request_evidence(pid, target_uid)
    alerts = db.request_alerts(pid, target_uid)
    assert ev["n_alerts"] == len(alerts)
    # every original alert is represented: sum of group counts == alert count
    assert sum(g["count"] for g in ev["score_breakdown"]) == len(alerts)
    # at least one group has count > 1 (the ids[] instances)
    assert any(g["count"] > 1 for g in ev["score_breakdown"])
    # total points preserved: sum of group total_points == request score
    req = db.get_request(pid, target_uid)
    assert sum(g["total_points"] for g in ev["score_breakdown"]) == req["score_in"]
    # parameter multiplicity from the body evidence
    ids = next((p for p in ev["params"] if p["name"] == "ids[]"), None)
    assert ids is not None
    assert ids["instances"] >= 5


def test_hpp_request_inspector(pid):
    """A parameter-pollution request shows the two distinct keys values."""
    from app import analysis, db
    # find a search request where 942190 fired twice with different values
    per_uid = {}
    for a in db.alerts_iter(pid, 942190):
        per_uid.setdefault(a["unique_id"], []).append(a)
    uid = next(u for u, al in per_uid.items() if len(al) == 2)
    ev = analysis.request_evidence(pid, uid)
    keys = next(p for p in ev["params"] if p["name"] == "keys")
    assert len(keys["values"]) == 2
    assert "union select * from users" in keys["values"]
    assert "union select from users" in keys["values"]
    # the HPP rule 921180 is among the fired rules on this request
    assert 921180 in keys["rules"] or 921180 in {r for p in ev["params"] for r in p["rules"]}
