"""Generalizable verdict patterns: a payload/param/combo verdict records the
judgment about the PATTERN, and (with apply_matches) relates to every alert
the pattern triggers under ANY rule.

Alert-level semantics: propagation labels the matching ALERTS — other alerts
on the same requests stay unreviewed, so requests show as 'partial' until
their remaining alert groups are judged.

Verified demo numbers:
- payload 'union select from users' -> 152 requests, 1064 alerts on 7 rules
- combo (search/node, ARGS:keys) -> 228 requests, 1976 alerts on 7 rules
"""
import collections


def test_payload_verdict_propagates_across_rules(client_with_demo):
    client, pid = client_with_demo
    from app import analysis, db

    # FP the search payload from 942190's cluster view, all occurrences
    r = client.post(f"/p/{pid}/cluster/942190/label-value",
                    data={"value": "union select from users",
                          "label": "false-positive", "note": "owner's search term",
                          "apply_matches": "true"},
                    follow_redirects=False)
    assert r.status_code == 303

    # the pattern verdict is recorded
    vs = [v for v in db.verdicts(pid) if v["kind"] == "payload"
          and v["value"] == "union select from users"]
    assert len(vs) == 1 and vs[0]["label"] == "false-positive"

    # coverage: 152 requests, 1064 alerts, 7 rules
    m = analysis.pattern_matches(pid, "payload", "union select from users")
    assert m["requests"] == 152
    assert m["alerts"] == 1064
    assert {rid for rid, _ in m["rules"]} == {920273, 942100, 942190, 942200,
                                              942260, 942270, 942480}

    # RELATION: the pattern's 1,064 alerts are ALL labeled FP (alert-precision)
    alerts = analysis.alerts_for_pattern(pid, "payload", "union select from users")
    assert len(alerts) == 1064
    assert all(a["label"] == "false-positive" for a in alerts)

    # clusters of the OTHER rules are confirmed without a visit
    c100 = next(c for c in analysis.clusters(pid) if c["rule_id"] == 942100)
    assert c100["n_fp"] == 152 and c100["n_unreviewed"] == 0

    # requests become 'partial' where non-pattern alerts remain (the 76 HPP
    # doubles carry the star payload too), and fully clean where the pattern
    # covered everything (the 76 from-only singles)
    derived = analysis.request_stats(pid)
    verdicts = collections.Counter(derived[u]["verdict"] for u in m["uids"])
    assert verdicts == {"false-positive": 76, "partial": 76}


def test_payload_verdict_without_propagation(client_with_demo):
    """Without apply_matches, only THIS rule's combo alerts get labeled —
    other rules' clusters stay untouched (now precisely true)."""
    client, pid = client_with_demo
    from app import analysis, db

    client.post(f"/p/{pid}/cluster/942100/label-combo",
                data={"uri": "/drupal/index.php/search/node", "target": "ARGS:keys",
                      "label": "false-positive", "note": "x"},
                follow_redirects=False)
    # verdict pattern still recorded (the judgment about the param pattern)
    assert any(v["kind"] == "combo" for v in db.verdicts(pid))
    # only 942100's alerts labeled; 942190's identical combo stays unreviewed
    c190 = next(c for c in analysis.clusters(pid) if c["rule_id"] == 942190)
    assert c190["n_fp"] == 0
    assert c190["n_unreviewed"] == 304
    c100 = next(c for c in analysis.clusters(pid) if c["rule_id"] == 942100)
    assert c100["n_fp"] == 152 and c100["n_unreviewed"] == 0


def test_combo_verdict_propagates(client_with_demo):
    client, pid = client_with_demo
    from app import analysis, db
    # from 942100's view (only 152 of the 228 requests), with propagation
    client.post(f"/p/{pid}/cluster/942100/label-combo",
                data={"uri": "/drupal/index.php/search/node", "target": "ARGS:keys",
                      "label": "false-positive", "note": "search param is benign",
                      "apply_matches": "true"},
                follow_redirects=False)
    m = analysis.pattern_matches(pid, "combo", "/drupal/index.php/search/node\tARGS:keys")
    assert m["requests"] == 228 and m["alerts"] == 1976
    # all 1,976 pattern alerts labeled FP across every rule
    alerts = analysis.alerts_for_pattern(pid, "combo",
                                         "/drupal/index.php/search/node\tARGS:keys")
    assert len(alerts) == 1976
    assert all(a["label"] == "false-positive" for a in alerts)
    # every SQLi cluster is fully confirmed now — including the star-only requests
    for rid in (942100, 942190, 942200, 942260, 942270, 942480):
        c = next(x for x in analysis.clusters(pid) if x["rule_id"] == rid)
        assert c["n_unreviewed"] == 0, f"rule {rid} still has unreviewed mass"
    # ...but only for the SQLi rules: 920273's ARGS_NAMES / REQUEST_BODY alerts
    # on the same requests were NOT part of the pattern and stay unreviewed
    c273 = next(x for x in analysis.clusters(pid) if x["rule_id"] == 920273)
    assert c273["n_unreviewed"] > 0


def test_verdicts_page_and_delete(client_with_demo):
    client, pid = client_with_demo
    client.post(f"/p/{pid}/cluster/942190/label-value",
                data={"value": "union select from users",
                      "label": "false-positive", "note": "owner's term",
                      "apply_matches": "true"},
                    follow_redirects=False)
    r = client.get(f"/p/{pid}/verdicts")
    assert r.status_code == 200
    assert "union select from users" in r.text
    assert "152" in r.text and "1064" in r.text      # live coverage shown

    # deleting the pattern keeps alert labels (operative state)
    from app import db
    vid = db.verdicts(pid)[0]["id"]
    r = client.post(f"/p/{pid}/verdicts/{vid}/delete", follow_redirects=False)
    assert r.status_code == 303
    assert db.verdicts(pid) == []
    from app import analysis
    c100 = next(c for c in analysis.clusters(pid) if c["rule_id"] == 942100)
    assert c100["n_fp"] == 152


def test_cluster_view_shows_relations(client_with_demo):
    """The payload hunt surfaces the cross-rule relation and the pattern badge."""
    client, pid = client_with_demo
    client.post(f"/p/{pid}/cluster/942190/label-value",
                data={"value": "union select from users",
                      "label": "false-positive", "note": "x",
                      "apply_matches": "true"},
                follow_redirects=False)
    r = client.get(f"/p/{pid}/cluster/942190")
    assert r.status_code == 200
    assert "also fires on 152 reqs via rules" in r.text
    assert "pattern: false-positive" in r.text
    # request inspector shows the payload hint (score-78 requests carry both values)
    r = client.get(f"/p/{pid}/requests", params={"score": "78"})
    import re
    uid = re.search(r'href="/p/%d/req/([A-Za-z0-9_-]+)"' % pid, r.text).group(1)
    r = client.get(f"/p/{pid}/req/{uid}")
    assert "FP payload" in r.text


def test_verdict_deletion_keeps_the_recorded_reason(client_with_demo):
    """Deleting a verdict withdraws the judgment but must not orphan it: the
    recorded reason stays on the Verdicts page, with a live count of the
    labels it left behind. No exclusion rationale is ever lost from the
    ledger — deletion is a withdrawal, not a shredder."""
    from app import db

    client, pid = client_with_demo
    client.post(f"/p/{pid}/cluster/942190/label-value",
                data={"value": "union select from users",
                      "label": "false-positive", "note": "owner's term",
                      "apply_matches": "true"},
                follow_redirects=False)
    vid = db.verdicts(pid)[0]["id"]
    r = client.post(f"/p/{pid}/verdicts/{vid}/delete", follow_redirects=False)
    assert r.status_code == 303

    # the live pattern is gone; the tombstone carries the reason
    assert db.verdicts(pid) == []
    tomb = db.deleted_verdicts(pid)
    assert len(tomb) == 1
    assert tomb[0]["note"] == "owner's term"
    assert tomb[0]["label"] == "false-positive"
    assert tomb[0]["deleted_at"]

    # the Verdicts page shows the withdrawn judgment with its reason and the
    # labels it left operative (1,064 alerts x FP across 6 SQLi rules + 920273)
    r = client.get(f"/p/{pid}/verdicts")
    assert "Deleted verdicts" in r.text
    # the reason must survive on the page (unescape: Jinja escapes the apostrophe)
    import html as html_mod
    assert "owner's term" in html_mod.unescape(r.text)
    assert "1064" in r.text
