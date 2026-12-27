"""Evidence visibility, per the analyst's asks after the column fix:

- the request inspector shows the RAW alert lines — one reconstructed
  ModSecurity-syntax line per match group, honestly labelled as built from
  the stored fields (the ingest keeps parsed fields, not the original log
  bytes), with a ×N badge collapsing identical per-instance lines;
- the pivot explorer carries sample requests per group (up to three links
  plus a "+N more" hint) so a pivot can be inspected, not just counted —
  and the cluster page's payload hunt does the same per payload value:
  each row links requests where THIS rule fired with THIS payload;
- the cluster page dropped its two low-signal tables (the ≤5-hit outliers
  and the residual-rule table). The summary keeps the residual safety-net
  sentence — the one place it feeds a decision — and cluster_detail stops
  computing the now-dead outliers key.
"""
import html
import re

from app import analysis


def test_request_view_shows_raw_alert_lines(client_with_shared_demo):
    """One reconstructed line per match group, in ModSecurity log order,
    with exactly the fields the ingest retains — the untruncated [msg] and
    [data] included — plus the honest caveat about the dropped fields.

    The lines are attacker-controlled payload content, so they render
    autoescaped (a WAF payload can never inject markup); the assertions
    run against the unescaped text the analyst actually sees."""
    from app import db
    client, pid = client_with_shared_demo
    a = next(db.crs_alerts_iter(pid, 942190))
    uid = a["unique_id"]
    r = client.get(f"/p/{pid}/req/{uid}")
    assert r.status_code == 200
    body = html.unescape(r.text)
    assert "Raw alert lines" in body
    assert "reconstructed from the stored alert fields" in body
    assert "not the original log bytes" in body   # the honest caveat
    # log order and the retained fields, byte-exact from the stored alert
    assert f'ModSecurity: Warning. [id "942190"]' in body
    assert f'[msg "{a["msg"]}"]' in body
    if a["data"]:
        assert f'[data "{a["data"]}"]' in body
    assert f'[unique_id "{uid}"]' in body


def test_raw_lines_collapse_identical_alerts(client_with_shared_demo):
    """The ×N ids[] request renders ONE line per match group — the same
    collapse as the score breakdown — never one line per per-instance
    alert."""
    from app import db
    client, pid = client_with_shared_demo
    uid = next(a["unique_id"] for a in db.alerts_iter(pid, 920273)
               if a["target"] == "ARGS_NAMES:ids[]")
    r = client.get(f"/p/{pid}/req/{uid}")
    assert r.status_code == 200
    ev = analysis.request_evidence(pid, uid)
    groups = ev["score_breakdown"]
    assert any(g["count"] > 1 for g in groups)      # the ids[] instances exist
    # one raw line per group, ×N badge for the repeated ones
    assert r.text.count("ModSecurity: Warning.") == len(groups)
    assert "identical lines" in r.text
    # the raw lines mirror the breakdown groups 1:1, counts included
    assert [i["count"] for i in ev["raw_lines"]] == [g["count"] for g in groups]


def test_pivot_rows_carry_sample_requests(client_with_shared_demo):
    """Each pivot group links its sample requests to the inspector and
    advertises the remainder; every linked request resolves."""
    client, pid = client_with_shared_demo
    r = client.get(f"/p/{pid}/explore", params={"view": "pivot", "dim": "target"})
    assert r.status_code == 200
    assert ">inspect</a>" not in r.text          # the single-link cell is gone
    links = re.findall(rf'href="/p/{pid}/req/([A-Za-z0-9_-]+)"', r.text)
    assert links                                 # sample links render
    assert client.get(f"/p/{pid}/req/{links[0]}").status_code == 200
    assert re.search(r"\+[\d,]+ more", r.text)    # busy groups show the remainder


def test_pivot_samples_capped_distinct_and_stable(pid):
    """Data contract: at most SAMPLE_REQUESTS samples, distinct, in
    first-seen order, sample[0] == the historical single sample."""
    p = analysis.pivot(pid, "target")
    assert p["rows"]
    for row in p["rows"]:
        assert 1 <= len(row["samples"]) <= analysis.SAMPLE_REQUESTS
        assert len(set(row["samples"])) == len(row["samples"])
        assert row["sample"] == row["samples"][0]
        assert row["reqs"] >= len(row["samples"])


def test_cluster_page_dropped_low_signal_tables(client_with_shared_demo):
    """The outliers and residual-rule tables are gone from the cluster page;
    the summary still states the residual safety net (942431 shares requests
    with 942432 and 920273 in the demo)."""
    client, pid = client_with_shared_demo
    r = client.get(f"/p/{pid}/cluster/942431")
    assert r.status_code == 200
    assert "Outliers in this cluster" not in r.text
    assert "Other rules on the same requests" not in r.text
    assert "residual detection stays on" in r.text   # the summary keeps it


def test_cluster_detail_residual_stays_outliers_key_gone(pid):
    """The dead outliers key went with its table; residual_rules stays —
    the summary and the exclusion cost model still consume it."""
    d = analysis.cluster_detail(pid, 942431)
    assert "outliers" not in d
    resid = dict(d["residual_rules"])
    assert resid.get(942432, 0) > 0 and resid.get(920273, 0) > 0


def test_payload_hunt_carries_sample_requests(client_with_shared_demo):
    """Each payload hunt row links sample requests where THIS rule fired
    with THIS payload — the cluster page pivots into evidence, not just
    counts it. Samples are capped, distinct, and really carry the value."""
    from app import db
    client, pid = client_with_shared_demo
    d = analysis.cluster_detail(pid, 942190)
    row = next(p for p in d["payloads"] if p["value"] == "union select from users")
    assert row["reqs"] > 0
    assert 1 <= len(row["samples"]) <= analysis.SAMPLE_REQUESTS
    assert len(set(row["samples"])) == len(row["samples"])
    # every sample is a request where this rule really fired with this value
    hits = {a["unique_id"] for a in db.alerts_iter(pid, 942190)
            if a["full_value"] == "union select from users"
            or (a["full_value"] is None
                and a["matched_value"] == "union select from users")}
    assert set(row["samples"]) <= hits
    # the page renders the links and the first one resolves
    r = client.get(f"/p/{pid}/cluster/942190")
    assert r.status_code == 200
    for s in row["samples"]:
        assert f'href="/p/{pid}/req/{s}"' in r.text
    assert client.get(f"/p/{pid}/req/{row['samples'][0]}").status_code == 200
