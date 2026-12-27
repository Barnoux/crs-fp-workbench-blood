"""The narrow-label flow's follow-up: a cluster-scoped payload/combo verdict
shows its open remainder inline (next to the pattern badge and on the
Judgments ledger), and a one-click fill confirms the pattern's remaining
open occurrences under ANY rule.

Semantics of the fill (the same selection and ownership as the broad
checkbox path, so the two can never drift apart):
- fills unreviewed matches + alerts the pattern already owns;
- explicit judgments are NEVER touched, even when they carry a different
  label;
- idempotent: only open matches are ever touched, so a re-run changes
  nothing;
- safe by construction, so it acts directly (no preview step).

Verified demo numbers (tutorial-8):
- payload 'union select from users' -> 1,064 alerts on 7 rules, 152 requests
- combo (/drupal/index.php/search/node, ARGS:keys) -> 228 requests, 7 rules
"""


def _narrow_label_payload(client, pid):
    """Label the payload FP from 942190's cluster WITHOUT 'all occurrences':
    this rule's alerts turn FP, the other six rules' stay open."""
    from app import db

    r = client.post(f"/p/{pid}/cluster/942190/label-value",
                    data={"value": "union select from users",
                          "label": "false-positive",
                          "note": "owner's search term"},
                    follow_redirects=False)
    assert r.status_code == 303
    return next(v["id"] for v in db.verdicts(pid)
                if v["kind"] == "payload")


def test_cluster_row_shows_the_open_remainder(client_with_demo):
    """The flow fix itself: after a narrow label the row no longer hides the
    other rules' open alerts — the remainder and the fill action sit right
    under the pattern badge, with the preview."""
    client, pid = client_with_demo
    from app import analysis

    vid = _narrow_label_payload(client, pid)
    body = client.get(f"/p/{pid}/cluster/942190").text
    assert f"/p/{pid}/judgments/{vid}/fill" in body
    assert "open alerts remain across all rules" in body
    # the layout contract: long values wrap in a bounded column, and the
    # verdict cell stacks badges / note / fill actions / Label… as lines
    assert 'class="mono value-cell"' in body
    assert 'class="fill-actions"' in body

    # the count is honest: every open match of the pattern, this rule's
    # labels excluded (they are all labeled now)
    m = analysis.pattern_matches(pid, "payload", "union select from users")
    labeled_here = len(analysis.alerts_for_value(
        pid, 942190, "union select from users"))
    assert m["open"] == 1064 - labeled_here
    assert f"{m['open']:,} open alerts remain across all rules" in body


def test_fill_confirms_open_matches_and_preserves_explicit(client_with_demo):
    client, pid = client_with_demo
    from app import analysis

    vid = _narrow_label_payload(client, pid)
    alerts = analysis.alerts_for_pattern(pid, "payload",
                                        "union select from users")

    # an explicit hand judgment on ANOTHER rule's match must survive
    a100 = next(a for a in alerts if a["rule_id"] == 942100)
    r = client.post(f"/p/{pid}/req/{a100['unique_id']}/label-group",
                    data={"rule_id": 942100, "target": a100["target"],
                          "matched_value": a100["matched_value"] or "",
                          "full_value": a100["full_value"] or "",
                          "label": "true-positive"},
                    follow_redirects=False)
    assert r.status_code == 303

    assert client.post(f"/p/{pid}/judgments/{vid}/fill",
                       follow_redirects=False).status_code == 303

    after = analysis.alerts_for_pattern(pid, "payload",
                                        "union select from users")
    # every open match got filled — none left behind
    assert not [a for a in after if a["label"] is None]
    # the explicit TP survived the FP fill (never overwritten)
    kept = [a for a in after if a["label"] == "true-positive"]
    assert kept and all(a["label_source"] is None for a in kept)
    # the filled labels carry the pattern ownership (undo/clear scope)
    filled = [a for a in after
              if a["label"] == "false-positive"
              and a["label_source"] == f"verdict:{vid}"]
    assert filled

    # idempotent: filling again changes nothing (no open matches left)
    assert client.post(f"/p/{pid}/judgments/{vid}/fill",
                       follow_redirects=False).status_code == 303
    again = analysis.alerts_for_pattern(pid, "payload",
                                        "union select from users")
    assert len(again) == len(after)


def test_combo_flow_fill(client_with_demo):
    """Same flow on the sub-split rows: narrow combo label from one rule's
    cluster, remainder shown, fill confirms the pattern across all rules."""
    client, pid = client_with_demo
    from app import analysis, db

    r = client.post(f"/p/{pid}/cluster/942100/label-combo",
                    data={"uri": "/drupal/index.php/search/node",
                          "target": "ARGS:keys", "label": "false-positive",
                          "note": "benign search combo"},
                    follow_redirects=False)
    assert r.status_code == 303
    vid = next(v["id"] for v in db.verdicts(pid) if v["kind"] == "combo")

    body = client.get(f"/p/{pid}/cluster/942100").text
    assert f"/p/{pid}/judgments/{vid}/fill" in body

    assert client.post(f"/p/{pid}/judgments/{vid}/fill",
                       follow_redirects=False).status_code == 303
    pattern = "/drupal/index.php/search/node\tARGS:keys"
    alerts = analysis.alerts_for_pattern(pid, "combo", pattern)
    assert alerts
    assert not [a for a in alerts if a["label"] is None]


def test_judgments_ledger_shows_open_and_fill(client_with_demo):
    client, pid = client_with_demo
    vid = _narrow_label_payload(client, pid)

    body = client.get(f"/p/{pid}/judgments").text
    assert f"/p/{pid}/judgments/{vid}/fill" in body      # the fill button
    assert " open</span>" in body                        # the open badge

    # after the fill the affordance disappears — nothing left to confirm
    assert client.post(f"/p/{pid}/judgments/{vid}/fill",
                       follow_redirects=False).status_code == 303
    body2 = client.get(f"/p/{pid}/judgments").text
    assert f"/p/{pid}/judgments/{vid}/fill" not in body2


def test_fill_unknown_verdict(client_with_demo):
    client, pid = client_with_demo
    r = client.post(f"/p/{pid}/judgments/999999/fill", follow_redirects=False)
    assert r.status_code == 404
