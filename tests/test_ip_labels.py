"""Labeling by source IP — the known-good-IP fast path.

Alert-level semantics: labeling an IP labels the ALERTS of its requests;
requests without alerts show as 'no-alerts' (demo: 4,986 with alerts,
5,014 without)."""
import pytest


def test_ip_overview_demo(client_with_demo):
    """The tutorial demo traffic all comes from 127.0.0.1."""
    client, pid = client_with_demo
    from app import analysis
    ips = analysis.ip_overview(pid, threshold=5)
    assert len(ips) == 1
    s = ips[0]
    assert s["ip"] == "127.0.0.1"
    assert s["requests"] == 10000
    assert s["alerts"] == 28313
    assert s["score_mass"] == 126065
    assert s["blocked"] == 4986
    assert s["labels"] == {"unreviewed": 4986, "no-alerts": 5014}


def test_label_by_ip(client_with_demo):
    client, pid = client_with_demo
    # label all alerts from 127.0.0.1 as FP
    r = client.post(f"/p/{pid}/label-ip",
                    data={"ip": "127.0.0.1", "label": "false-positive",
                          "note": "local test host"},
                    follow_redirects=False)
    assert r.status_code == 303
    from app import analysis
    s = analysis.ip_overview(pid, threshold=5)[0]
    assert s["labels"] == {"false-positive": 4986, "no-alerts": 5014}
    # all clusters are now fully confirmed (alert-level)
    c = next(x for x in analysis.clusters(pid) if x["rule_id"] == 942431)
    assert c["n_unreviewed"] == 0 and c["n_fp"] == 473
    # derived verdicts: the 4,986 alert-carrying requests are fully clean
    derived = analysis.request_stats(pid)
    assert all(st["verdict"] == "false-positive" for st in derived.values())


def test_label_by_ip_only_unreviewed_preserves_verdicts(client_with_demo):
    """The 'only unreviewed' safety option must not overwrite existing labels."""
    client, pid = client_with_demo
    from app import analysis, db

    # the analyst first marks one request's alerts as true positive
    tp_uid = analysis.ip_uids(pid, "127.0.0.1")[0]
    db.set_request_label(pid, tp_uid, "true-positive", "verified attack probe")
    # ... and a second one's alerts as suspicious
    susp_uid = analysis.ip_uids(pid, "127.0.0.1")[1]
    db.set_request_label(pid, susp_uid, "suspicious", "to review")

    # now the IP gets declared known-good, with only_unreviewed
    r = client.post(f"/p/{pid}/label-ip",
                    data={"ip": "127.0.0.1", "label": "false-positive",
                          "note": "office NAT", "only_unreviewed": "true"},
                    follow_redirects=False)
    assert r.status_code == 303

    derived = analysis.request_stats(pid)
    assert derived[tp_uid]["verdict"] == "true-positive"      # preserved
    assert derived[susp_uid]["verdict"] == "suspicious"        # preserved
    s = analysis.ip_overview(pid, threshold=5)[0]
    assert s["labels"].get("false-positive") == 4984
    assert s["labels"].get("true-positive") == 1
    assert s["labels"].get("suspicious") == 1
    assert s["labels"].get("unreviewed", 0) == 0


def test_ip_label_shown_in_inspector(client_with_demo):
    client, pid = client_with_demo
    r = client.get(f"/p/{pid}/requests", params={"score": "ge:171"})
    import re
    m = re.search(r'href="/p/%d/req/([A-Za-z0-9_-]+)"' % pid, r.text)
    r = client.get(f"/p/{pid}/req/{m.group(1)}")
    assert "Known-good IP?" in r.text
    assert "Label all from 127.0.0.1" in r.text
    # the hunt IPs view renders with its labeling form
    r = client.get(f"/p/{pid}/hunt", params={"view": "ips"})
    assert "Source IPs" in r.text
    assert "only unreviewed" in r.text
