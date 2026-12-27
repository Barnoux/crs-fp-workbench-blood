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
    r = client.get(f"/p/{pid}/judgments")
    assert r.status_code == 200
    assert "union select from users" in r.text
    assert "152" in r.text and "1,064" in r.text      # live coverage shown (separators)

    # deleting the pattern keeps alert labels (operative state)
    from app import db
    vid = db.verdicts(pid)[0]["id"]
    r = client.post(f"/p/{pid}/judgments/{vid}/delete", follow_redirects=False)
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
    assert "Also under rules" in r.text     # the split cross-rule column header
    assert "152 requests: " in r.text       # compact cell: request count + rule list
    assert "pattern: FP" in r.text          # stored value renders as short text
    assert "pattern: false-positive" not in r.text
    # request inspector shows the payload hint (score-78 requests carry both values)
    r = client.get(f"/p/{pid}/explore", params={"view": "requests", "score": "78"})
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
    r = client.post(f"/p/{pid}/judgments/{vid}/delete", follow_redirects=False)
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
    r = client.get(f"/p/{pid}/judgments")
    assert "Deleted verdicts" in r.text
    # the reason must survive on the page (unescape: Jinja escapes the apostrophe)
    import html as html_mod
    assert "owner's term" in html_mod.unescape(r.text)
    assert "1,064" in r.text


def test_pivot_card_greets_verdict_on_both_destinations(client_with_demo):
    """Every value pivot renders the card: the empty state with its label
    form when the value carries no verdict, the verdict + live coverage once
    it does. Non-value pivots render no card."""
    client, pid = client_with_demo
    value = "union select from users"
    destinations = ((f"/p/{pid}/explore",
                     {"view": "pivot", "dim": "value", "q": value}),
                    (f"/p/{pid}/correlate", {"kind": "value", "value": value}))

    # no verdict yet: the empty state with its label form, on both destinations
    for url, params in destinations:
        r = client.get(url, params=params)
        assert r.status_code == 200
        assert "Payload verdict" in r.text
        assert "no judgment on this exact value yet" in r.text
        assert f'value="{value}"' in r.text          # the form carries the value

    # non-value pivots render no card
    r = client.get(f"/p/{pid}/explore",
                   params={"view": "pivot", "dim": "target", "q": "ARGS"})
    assert "Payload verdict" not in r.text

    # record the payload verdict (the cluster form's broad action)
    client.post(f"/p/{pid}/cluster/942190/label-value",
                data={"value": value, "label": "false-positive",
                      "note": "owner search term", "apply_matches": "true"},
                follow_redirects=False)

    # both destinations now show the verdict state: verdict, note, coverage
    for url, params in destinations:
        r = client.get(url, params=params)
        assert r.status_code == 200
        assert "this exact value already carries a judgment" in r.text
        assert "owner search term" in r.text
        assert "1,064" in r.text          # live coverage: alerts (num filter)
        assert "152" in r.text            # requests
        assert "pattern" in r.text


def test_pivot_card_rejudge_and_withdraw(client_with_demo):
    """The card's re-judge posts to the project-scoped route: last judgment
    wins, owned alerts are re-labeled, explicit judgments are preserved, and
    the response returns to the pivot page (the Referer). Withdraw tombstones
    the pattern while its labels stay operative."""
    from urllib.parse import urlencode

    from app import analysis, db

    client, pid = client_with_demo
    value = "union select from users"
    client.post(f"/p/{pid}/cluster/942190/label-value",
                data={"value": value, "label": "false-positive", "note": "first",
                      "apply_matches": "true"}, follow_redirects=False)
    old_id = db.verdicts(pid)[0]["id"]

    # one explicit judgment on a matching alert — must survive any re-judge
    explicit = next(a for a in analysis.alerts_for_pattern(pid, "payload", value))
    db.bulk_set_alert_label(pid, [explicit["id"]], "true-positive", "my call")

    pivot_query = urlencode({"view": "pivot", "dim": "value", "q": value})
    referer = f"http://testserver/p/{pid}/explore?{pivot_query}"

    # re-judge from the card: same label (FP), new note — the explicit TP
    # alert carries the opposite label, so any overwrite would be visible
    r = client.post(f"/p/{pid}/label-value",
                    data={"value": value, "label": "false-positive", "note": "second"},
                    headers={"Referer": referer}, follow_redirects=False)
    assert r.status_code == 303
    assert r.headers["location"] == referer       # back to the pivot page

    # last judgment wins: one live pattern, new id, new note
    vs = db.verdicts(pid)
    assert len(vs) == 1 and vs[0]["id"] != old_id
    assert vs[0]["label"] == "false-positive" and vs[0]["note"] == "second"

    # owned alerts re-labeled with the new note; the explicit judgment preserved
    matched = analysis.alerts_for_pattern(pid, "payload", value)
    assert sum(1 for a in matched if a["label"] == "false-positive") == len(matched) - 1
    still = next(a for a in matched if a["id"] == explicit["id"])
    assert still["label"] == "true-positive" and still["label_note"] == "my call"
    assert still["label_source"] is None          # still explicit, not pattern-owned

    # unknown verdicts are refused on the project route too
    r = client.post(f"/p/{pid}/label-value",
                    data={"value": value, "label": "suspicious"},
                    follow_redirects=False)
    assert r.status_code == 400

    # withdraw from the card: tombstone + labels stay operative + back to pivot
    vid = db.verdicts(pid)[0]["id"]
    r = client.post(f"/p/{pid}/judgments/{vid}/delete",
                    headers={"Referer": referer}, follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == referer
    assert db.verdicts(pid) == []
    tomb = db.deleted_verdicts(pid)
    assert len(tomb) == 1 and tomb[0]["note"] == "second"
    assert any(a["label"] == "true-positive" for a in db.crs_alerts_iter(pid))


def test_pivot_card_empty_state_labels_from_the_pivot(client_with_demo):
    """The empty-state form creates the verdict from the pivot flow itself:
    project-scoped and broad by construction — then the card switches to the
    verdict state. Parameter names get the as-parameter scope."""
    from app import analysis, db

    client, pid = client_with_demo
    value = "union select from users"

    r = client.post(f"/p/{pid}/label-value",
                    data={"value": value, "label": "false-positive",
                          "note": "from pivot"},
                    follow_redirects=False)
    assert r.status_code == 303
    vs = [v for v in db.verdicts(pid)
          if v["kind"] == "payload" and v["value"] == value]
    assert len(vs) == 1 and vs[0]["note"] == "from pivot"

    # broad by construction: every matching alert project-wide is labeled
    matched = analysis.alerts_for_pattern(pid, "payload", value)
    assert len(matched) == 1064
    assert all(a["label"] == "false-positive" for a in matched)

    # the card switches to the verdict state
    r = client.get(f"/p/{pid}/explore",
                   params={"view": "pivot", "dim": "value", "q": value})
    assert "this exact value already carries a judgment" in r.text

    # parameter scope: 'keys' is a parameter name in the demo (ARGS:keys)
    assert analysis.is_param_name(pid, "keys")
    assert not analysis.is_param_name(pid, value)
    r = client.post(f"/p/{pid}/label-value",
                    data={"value": "keys", "label": "false-positive",
                          "note": "param scope", "as_param": "true"},
                    follow_redirects=False)
    assert r.status_code == 303
    vs = [v for v in db.verdicts(pid)
          if v["kind"] == "param" and v["value"] == "keys"]
    assert len(vs) == 1 and vs[0]["note"] == "param scope"
    # parameter scope covers the name echo AND its value alerts
    assert analysis.alerts_for_pattern(pid, "param", "keys")


def test_judgments_page_renders_combo_uri_and_target(client_with_demo):
    """Behavior pin: a combo verdict's uri and target render on the
    Judgments page (from the row's structured columns)."""
    client, pid = client_with_demo
    client.post(f"/p/{pid}/cluster/942100/label-combo",
                data={"uri": "/drupal/index.php/search/node", "target": "ARGS:keys",
                      "label": "false-positive", "note": "search param is benign"},
                follow_redirects=False)
    r = client.get(f"/p/{pid}/judgments")
    assert r.status_code == 200
    assert "/drupal/index.php/search/node" in r.text
    assert "ARGS:keys" in r.text


def test_judgments_template_does_not_parse_storage_encoding():
    """Structural invariant: no storage-encoding decoding in Jinja. The combo
    'uri<TAB>target' join belongs to db._row_to_verdict (pattern matching);
    the template reads the structured uri/target columns directly."""
    from pathlib import Path
    tpl = (Path(__file__).resolve().parents[1] / "app" / "templates"
           / "judgments.html").read_text(encoding="utf-8")
    assert "split(" not in tpl
