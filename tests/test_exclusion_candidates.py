"""Exclusion candidates: each live false-positive verdict pattern as the
ModSecurity exclusion it implies, costed LIVE from the analyst's own labels
before a single conf line is written.

Cost grammar (the Coverage page's red/amber/green, applied prospectively),
costed the way CRS decides — the exclusion removes every scope alert's
points from its request, labels notwithstanding:
- red    a blocked attack request would slip below the threshold once the
         scope's points come off — writing it would let a judged attack
         through;
- amber  unreviewed alerts also match — judge first or keep narrow lines;
- green  no attack slips: everything in scope is confirmed benign, or the
         silenced TP alerts all sit on requests that stay blocked (the
         reason and the exported conf say so).

Consolidations: verdict patterns whose whole scope is one parameter fold
into a single parameter-scoped candidate costed on the BROADER scope's
traffic — broadening is proposed only when it is earned.

Verified demo numbers (tutorial-8):
- payload 'union select from users' -> 1,064 alerts on 7 rules, 152 requests
"""


def _synthetic_carrier(pid):
    """A blocked request whose ONLY points are the payload scope's: one
    critical 942100 alert on the search parameter — blocked at 5, and an
    exclusion of the scope leaves it at 0. Deterministic slip."""
    from app import db
    from app.parsers import AccessRecord, AlertRecord

    req = AccessRecord(unique_id="u-red-attack", client_ip="9.9.9.9",
                       ts="2026-01-01 00:00:00", method="POST",
                       uri="/drupal/index.php/search/node", protocol="HTTP/2.0",
                       status=200, score_in=5)
    alert = AlertRecord(unique_id="u-red-attack", rule_id=942100, msg="m",
                        severity="critical",
                        uri="/drupal/index.php/search/node",
                        target="ARGS:keys", matched_value="union sel",
                        full_value="union select from users", data="d",
                        pl=3, attack_class="attack-sqli")
    db.insert_dataset(pid, [req], [alert])


def _label_carrier_tp(client, pid):
    assert client.post(f"/p/{pid}/req/u-red-attack/label-group",
                       data={"rule_id": "942100", "target": "ARGS:keys",
                             "matched_value": "union sel",
                             "full_value": "union select from users",
                             "label": "true-positive", "note": "real probe"},
                       follow_redirects=False).status_code == 303


def _fp_payload(client, pid, value, note, rid=942190, apply=True):
    data = {"value": value, "label": "false-positive", "note": note}
    if apply:
        data["apply_matches"] = "true"
    return client.post(f"/p/{pid}/cluster/{rid}/label-value", data=data,
                       follow_redirects=False)


def test_green_payload_candidate_costed_from_labels(client_with_demo):
    client, pid = client_with_demo
    from app import analysis

    assert _fp_payload(client, pid, "union select from users",
                       "owner's search term").status_code == 303

    cands = analysis.exclusion_candidates(pid)
    assert cands["patterns"] == 1 and cands["candidates"] == 1
    assert (cands["red"], cands["amber"], cands["green"]) == (0, 0, 1)

    row = cands["rows"][0]
    assert row["kind"] == "payload" and row["verdict"] == "green"
    cost = row["cost"]
    # the whole scope is confirmed benign: 1,064 alerts, 7 rules (demo facts)
    assert cost["n_fp"] == 1064 and cost["n_tp"] == 0 and cost["n_unrev"] == 0
    assert row["rules"] == sorted([920273, 942100, 942190, 942200,
                                   942260, 942270, 942480])
    # writing it would really unblock traffic at the default threshold
    assert 0 < cost["unblocks"] <= 152
    # the one-sentence why, in the fixed grammar
    assert "removes 1,064 alerts" in row["reason"]
    assert "0 TPs touched" in row["reason"]
    assert "unblocks" in row["reason"]

    # the directive: content-conditioned, every covered rule disarmed
    d = row["directive"]
    assert 'SecRule ARGS' in d and '"@streq union select from users"' in d
    assert "phase:2" in d and "pass,nolog" in d
    for r in row["rules"]:
        assert f"ctl:ruleRemoveById={r}," in d or d.endswith(
            f"ctl:ruleRemoveById={r}\"")
    # stable conf id, resolved into the directive text
    assert row["conf_id"] == 10001 and "id:10001" in d


def test_red_candidate_lets_a_judged_attack_through(client_with_demo):
    """The cost model's whole point, costed the way CRS decides: the
    exclusion removes every scope point from the request — a blocked attack
    request that would then fall below the threshold turns the candidate
    red. The conf must never let a judged attack through."""
    client, pid = client_with_demo
    from app import analysis

    # label the payload FP from one cluster, WITHOUT propagation: this
    # rule's alerts turn FP, the other rules' stay unreviewed
    assert _fp_payload(client, pid, "union select from users", "x",
                       rid=942190, apply=False).status_code == 303
    # a carrier whose only points are the scope's: blocked at 5, the
    # exclusion would leave it at 0 -> the attack would slip through
    _synthetic_carrier(pid)
    _label_carrier_tp(client, pid)

    cands = analysis.exclusion_candidates(pid)
    assert cands["red"] == 1
    row = cands["rows"][0]
    assert row["verdict"] == "red"
    assert row["cost"]["n_tp"] == 1
    assert row["cost"]["tp_slips"] == ["u-red-attack"]
    assert "would let 1 blocked attack request through" in row["reason"]
    assert "drops below 5" in row["reason"]
    assert "do not write" in row["reason"]


def test_tp_silenced_on_still_blocked_request_stays_green_with_note(client_with_demo):
    """The exact criterion cuts both ways: silencing a TP alert on a request
    that STAYS blocked (its other alerts carry it) does not let the attack
    through — the candidate stays green, and the reason plus the exported
    conf both say so explicitly instead of hiding the silenced TP."""
    client, pid = client_with_demo
    from app import analysis, db

    # whole scope confirmed benign -> the candidate starts green
    assert _fp_payload(client, pid, "union select from users",
                       "owner's search term").status_code == 303
    # pick a carrier whose score stays at/above the threshold even with
    # every scope point removed — the demo's high-score carriers
    alerts = analysis.alerts_for_pattern(pid, "payload",
                                         "union select from users")
    scores = {r["unique_id"]: (r["score_in"] or 0)
              for r in db.requests_iter(pid)}
    pts: dict = {}
    for a in alerts:
        pts[a["unique_id"]] = pts.get(a["unique_id"], 0) + a["points"]
    victim = next(a for a in alerts
                  if scores.get(a["unique_id"], 0) >= 5
                  and scores.get(a["unique_id"], 0)
                  - pts[a["unique_id"]] >= 5)
    # explicit re-judgment: this carrier's match group is a real attack
    assert client.post(f"/p/{pid}/req/{victim['unique_id']}/label-group",
                       data={"rule_id": str(victim["rule_id"]),
                             "target": victim["target"],
                             "matched_value": victim["matched_value"] or "",
                             "full_value": victim["full_value"] or "",
                             "label": "true-positive", "note": "real probe"},
                       follow_redirects=False).status_code == 303

    cands = analysis.exclusion_candidates(pid)
    assert cands["green"] == 1 and cands["red"] == 0
    row = cands["rows"][0]
    assert row["verdict"] == "green"
    assert row["cost"]["n_tp"] >= 1
    assert row["cost"]["tp_slips"] == []
    assert "silences" in row["reason"]
    assert "all stay above 5" in row["reason"]
    assert "0 TPs touched" not in row["reason"]

    # the export writes it — with the honest NOTE line
    r = client.get(f"/p/{pid}/judgments/export")
    assert r.status_code == 200
    assert '"@streq union select from users"' in r.text
    assert "# NOTE: silences" in r.text
    assert "all stay blocked" in r.text
    assert "# HELD BACK" not in r.text


def test_selection_recosts_others_in_the_margin(client_with_demo):
    """Selecting a candidate changes every other candidate's cost: the
    selected scope's alerts are already silenced, so the others are re-costed
    on the remaining margin. The parameter candidate covers the payload
    candidate's whole scope — selecting it leaves the payload line nothing
    to add."""
    client, pid = client_with_demo
    from app import analysis

    # two separate rows: the payload verdict and the live param verdict
    assert _fp_payload(client, pid, "union select from users",
                       "v1").status_code == 303
    assert client.post(f"/p/{pid}/label-value",
                       data={"value": "keys", "label": "false-positive",
                             "note": "whole parameter is benign",
                             "as_param": "true"},
                       follow_redirects=False).status_code == 303

    base = analysis.exclusion_candidates(pid)
    keys = {c["key"]: c for c in base["rows"]}
    pkey = next(k for k in keys if k.startswith("param:"))
    payload_key = "payload:union select from users"
    assert keys[payload_key]["cost"]["mass"] > 0

    sel = analysis.exclusion_candidates(pid, selected={pkey})
    rows = {c["key"]: c for c in sel["rows"]}
    assert rows[pkey]["selected"] is True
    # the payload candidate's whole scope is already silenced by the
    # selection: its marginal cost is zero — writing it adds nothing
    assert rows[payload_key]["selected"] is False
    assert rows[payload_key]["cost"]["mass"] == 0
    assert rows[payload_key]["cost"]["unblocks"] == 0
    assert "adds nothing" in rows[payload_key]["reason"]
    # the joint line: the selection costed as ONE exclusion, deduped
    assert sel["selection"]["n"] == 1
    assert sel["selection"]["silenced"] >= base["rows"][0]["cost"]["n_fp"]
    assert sel["selection"]["unblocks"] >= 1
    assert sel["selection"]["tp_slips"] == []


def test_selection_joint_slip_two_greens_let_an_attack_through(client_with_demo):
    """The composition hole: two individually-green candidates can let a
    judged attack through together. A 10-point attack request (one alert in
    each scope) stays blocked with either exclusion alone (10-5=5), but the
    composed selection leaves it at 0. The joint line names it — the
    per-candidate verdicts cannot."""
    client, pid = client_with_demo
    from app import analysis, db
    from app.parsers import AccessRecord, AlertRecord

    # the attack request: its ONLY two alerts are one in each scope
    req = AccessRecord(unique_id="u-joint", client_ip="9.9.9.9",
                       ts="2026-01-01 00:00:00", method="POST",
                       uri="/drupal/index.php/search/node", protocol="HTTP/2.0",
                       status=200, score_in=10)
    a1 = AlertRecord(unique_id="u-joint", rule_id=942100, msg="m",
                     severity="critical",
                     uri="/drupal/index.php/search/node",
                     target="ARGS:keys", matched_value="union sel",
                     full_value="union select from users", data="d",
                     pl=3, attack_class="attack-sqli")
    a2 = AlertRecord(unique_id="u-joint", rule_id=942190, msg="m",
                     severity="critical",
                     uri="/drupal/index.php/search/node",
                     target="ARGS:q", matched_value="zz",
                     full_value="zz-probe", data="d",
                     pl=3, attack_class="attack-sqli")
    db.insert_dataset(pid, [req], [a1, a2])
    # two benign-looking payload patterns, both fully confirmed
    assert _fp_payload(client, pid, "union select from users",
                       "v1").status_code == 303
    assert _fp_payload(client, pid, "zz-probe", "v2",
                       rid=942190).status_code == 303
    # the analyst judges the second alert an attack — the request is one
    assert client.post(f"/p/{pid}/req/u-joint/label-group",
                       data={"rule_id": "942190", "target": "ARGS:q",
                             "matched_value": "zz", "full_value": "zz-probe",
                             "label": "true-positive", "note": "attack"},
                       follow_redirects=False).status_code == 303

    # each candidate ALONE keeps the attack blocked at the threshold
    solo = analysis.exclusion_candidates(pid)
    rows = {c["key"]: c for c in solo["rows"]}
    assert rows["payload:union select from users"]["verdict"] == "green"
    assert rows["payload:zz-probe"]["verdict"] == "green"
    assert rows["payload:union select from users"]["cost"]["tp_slips"] == []
    assert rows["payload:zz-probe"]["cost"]["tp_slips"] == []

    # together they leave it at 0 — the joint line says so
    both = analysis.exclusion_candidates(
        pid, selected={"payload:union select from users", "payload:zz-probe"})
    assert both["selection"]["n"] == 2
    assert both["selection"]["tp_slips"] == ["u-joint"]


def test_candidates_lens_selection_roundtrip(client_with_demo):
    """The what-if selection lives in the URL: the lens renders the joint
    line, the selected badge, and the unselect/clear affordances."""
    client, pid = client_with_demo

    assert _fp_payload(client, pid, "union select from users",
                       "v1").status_code == 303
    key = "payload:union select from users"
    r = client.get(f"/p/{pid}/judgments",
                   params={"lens": "candidates", "sel": key})
    assert r.status_code == 200
    assert "Selection — 1 candidate" in r.text
    assert "unselect" in r.text
    assert "clear the selection" in r.text
    assert "no observed attack would slip through" in r.text
    # clearing returns to the unselected lens
    r2 = client.get(f"/p/{pid}/judgments", params={"lens": "candidates"})
    assert "Selection —" not in r2.text
    assert "+ select" in r2.text


def test_next_pick_marks_the_best_marginal_green(client_with_demo):
    """The greedy marker: exactly one unselected green candidate carries
    'next pick' — the argmax by marginal unblocked requests, then FP mass —
    and selecting it passes the marker on to the next best."""
    client, pid = client_with_demo
    from app import analysis

    assert _fp_payload(client, pid, "union select from users",
                       "v1").status_code == 303
    assert _fp_payload(client, pid, "0x034", "v2",
                       rid=942450).status_code == 303

    cands = analysis.exclusion_candidates(pid)
    greens = [r for r in cands["rows"]
              if r["verdict"] == "green" and not r["selected"]]
    picks = [r for r in cands["rows"] if r.get("next_pick")]
    assert len(greens) >= 2
    assert len(picks) == 1
    best = max(greens, key=lambda r: (r["cost"]["unblocks"], r["cost"]["mass"]))
    assert picks[0]["key"] == best["key"]

    # the marker follows the loop: the best one selected, it moves on
    sel = analysis.exclusion_candidates(pid, selected={best["key"]})
    remaining = [r for r in sel["rows"]
                 if r["verdict"] == "green" and not r["selected"]]
    picks2 = [r for r in sel["rows"] if r.get("next_pick")]
    assert len(picks2) == 1
    best2 = max(remaining,
                key=lambda r: (r["cost"]["unblocks"], r["cost"]["mass"]))
    assert picks2[0]["key"] == best2["key"]
    assert picks2[0]["key"] != best["key"]


def test_dependency_flags_on_candidates(client_with_demo):
    """Candidates carry the verified feeder-chain knowledge (kb.FEEDERS):
    covering only the dependent (921180, the HPP detector) is contained —
    its feeder 921170 (pass,nolog — never logs) stays armed; covering a
    feeder names the dependents it would silently disarm, and the joint
    line extends that warning to the composed selection. Both alerts are
    synthetic: a real ingest can never produce a 921170 alert (the rule
    never logs), so the wiring is proven here."""
    client, pid = client_with_demo
    from app import analysis, db
    from app.parsers import AccessRecord, AlertRecord

    def carrier(uid, rule_id, value, target):
        req = AccessRecord(unique_id=uid, client_ip="9.9.9.9",
                           ts="2026-01-01 00:00:00", method="POST",
                           uri="/drupal/index.php/search/node",
                           protocol="HTTP/2.0", status=200, score_in=5)
        alert = AlertRecord(unique_id=uid, rule_id=rule_id, msg="m",
                            severity="critical",
                            uri="/drupal/index.php/search/node",
                            target=target, matched_value="zz",
                            full_value=value, data="d",
                            pl=3, attack_class="attack-sqli")
        db.insert_dataset(pid, [req], [alert])

    # the dependent: a candidate covering only 921180 is contained
    # (distinct parameters, so no parameter consolidation folds the two
    # payload verdicts into one row)
    carrier("u-dep", 921180, "zz-dep", "ARGS:q")
    assert _fp_payload(client, pid, "zz-dep", "v1",
                       rid=921180).status_code == 303
    # the feeder: covering 921170 would silently disarm 921180
    carrier("u-feed", 921170, "zz-feed", "ARGS:r")
    assert _fp_payload(client, pid, "zz-feed", "v2",
                       rid=921170).status_code == 303

    cands = analysis.exclusion_candidates(pid)
    rows = {c["key"]: c for c in cands["rows"]}
    assert rows["payload:zz-dep"]["feeders_armed"] == [921170]
    assert rows["payload:zz-dep"]["feeds"] == []
    assert rows["payload:zz-feed"]["feeds"] == [921180]
    assert rows["payload:zz-feed"]["feeders_armed"] == []

    # the lens renders both flags, and the joint line extends the warning
    r = client.get(f"/p/{pid}/judgments", params={"lens": "candidates"})
    assert "disarms 921180 too" in r.text
    assert "feeder 921170 stays armed" in r.text
    sel = analysis.exclusion_candidates(pid, selected={"payload:zz-feed"})
    assert sel["selection"]["feeds"] == [921180]
    r2 = client.get(f"/p/{pid}/judgments",
                    params={"lens": "candidates", "sel": "payload:zz-feed"})
    assert "also silences 921180" in r2.text


def test_amber_candidate_names_the_unreviewed_exposure(client_with_demo):
    client, pid = client_with_demo
    from app import analysis

    assert _fp_payload(client, pid, "union select from users", "x",
                       rid=942100, apply=False).status_code == 303

    cands = analysis.exclusion_candidates(pid)
    assert cands["amber"] == 1
    row = cands["rows"][0]
    cost = row["cost"]
    # exactly this rule's alerts for the value are confirmed; the rest of
    # the pattern's 1,064-alert scope is the exposure the sentence names
    labeled = len(analysis.alerts_for_value(pid, 942100,
                                            "union select from users"))
    assert cost["n_fp"] == labeled
    assert cost["n_unrev"] == 1064 - labeled
    assert "unreviewed alert" in row["reason"]
    assert "judge them first" in row["reason"]


def test_param_candidate_directive_covers_name_and_values(client_with_demo):
    client, pid = client_with_demo

    # the project-scoped route is broad by construction: every matching
    # unreviewed alert (ARGS:keys + ARGS_NAMES:keys, all rules) is labeled
    assert client.post(f"/p/{pid}/label-value",
                       data={"value": "keys", "label": "false-positive",
                             "note": "the search parameter",
                             "as_param": "true"},
                       follow_redirects=False).status_code == 303

    from app import analysis
    cands = analysis.exclusion_candidates(pid)
    row = cands["rows"][0]
    assert row["kind"] == "param" and row["verdict"] == "green"
    d = row["directive"]
    # presence-conditioned, both the values and the name echo disarmed
    assert d.startswith('SecRule &ARGS:keys "@ge 1"')
    assert "phase:2" in d
    for r in row["rules"]:
        assert f"ctl:ruleRemoveTargetById={r};ARGS:keys," in d
        assert f"ctl:ruleRemoveTargetById={r};ARGS_NAMES:keys" in d


def test_combo_candidate_endpoint_scoped_directive(client_with_demo):
    client, pid = client_with_demo

    assert client.post(f"/p/{pid}/cluster/942100/label-combo",
                       data={"uri": "/drupal/index.php/search/node",
                             "target": "ARGS:keys", "label": "false-positive",
                             "note": "benign search combo",
                             "apply_matches": "true"},
                       follow_redirects=False).status_code == 303

    from app import analysis
    cands = analysis.exclusion_candidates(pid)
    row = cands["rows"][0]
    assert row["kind"] == "combo" and row["verdict"] == "green"
    d = row["directive"]
    assert ('SecRule REQUEST_URI "@beginsWith /drupal/index.php/search/node"'
            in d)
    assert "phase:1" in d
    for r in row["rules"]:
        assert f"ctl:ruleRemoveTargetById={r};ARGS:keys" in d


def test_consolidation_folds_same_parameter_verdicts(client_with_demo):
    """Two payload verdicts whose whole scope is one parameter become ONE
    parameter-scoped candidate — costed on the broader scope's traffic,
    not the union of the narrow verdicts."""
    client, pid = client_with_demo
    from app import analysis

    assert _fp_payload(client, pid, "union select from users", "v1").status_code == 303
    assert _fp_payload(client, pid, "union select * from users", "v2").status_code == 303

    cands = analysis.exclusion_candidates(pid)
    assert cands["consolidations"] == 1 and cands["lines_saved"] == 1
    # the narrow candidates are folded: the consolidation is the only row
    assert cands["candidates"] == 1
    row = cands["rows"][0]
    assert row["value"] == "keys" and row["replaces"] == 2
    # components follow the ledger's newest-first order
    assert sorted(c["identity"] for c in row["components"]) == [
        "union select * from users", "union select from users"]

    # the cost is the BROADER scope's: every keys alert project-wide
    broader = analysis.alerts_for_pattern(pid, "param", "keys")
    cost = row["cost"]
    assert (cost["n_fp"] + cost["n_tp"] + cost["n_unrev"]) == len(broader)
    assert cost["n_fp"] >= 1064          # contains both payloads' alerts…
    assert len(broader) >= cost["n_fp"]  # …but the scope is the parameter
    assert row["directive"].startswith('SecRule &ARGS:keys "@ge 1"')
    assert "replaces 2 conf lines" in row["reason"]


def test_live_param_verdict_beats_consolidation(client_with_demo):
    """When the analyst already made the parameter call, the payload
    verdicts stay their own narrow candidates — no duplicate proposal."""
    client, pid = client_with_demo
    from app import analysis

    assert _fp_payload(client, pid, "union select from users", "v1").status_code == 303
    assert client.post(f"/p/{pid}/label-value",
                       data={"value": "keys", "label": "false-positive",
                             "note": "whole parameter is benign",
                             "as_param": "true"},
                       follow_redirects=False).status_code == 303

    cands = analysis.exclusion_candidates(pid)
    assert cands["consolidations"] == 0
    kinds = sorted(c["kind"] for c in cands["rows"])
    assert kinds == ["param", "payload"]


def test_candidates_lens_renders_and_default_unchanged(client_with_demo):
    client, pid = client_with_demo

    assert _fp_payload(client, pid, "union select from users",
                       "owner's search term").status_code == 303

    r = client.get(f"/p/{pid}/judgments?lens=candidates")
    assert r.status_code == 200
    assert "Exclusion candidates" in r.text
    assert "safe to write" in r.text
    assert 'data-copy="cand-conf-10001"' in r.text
    assert "Export conf" in r.text
    assert "1,064 alerts" in r.text

    # the default lens is the patterns ledger, unchanged
    r2 = client.get(f"/p/{pid}/judgments")
    assert "union select from users" in r2.text
    assert "safe to write" not in r2.text


def test_export_writes_green_with_audit_comments(client_with_demo):
    client, pid = client_with_demo

    assert _fp_payload(client, pid, "union select from users",
                       "owner's search term").status_code == 303

    r = client.get(f"/p/{pid}/judgments/export")
    assert r.status_code == 200
    assert r.headers["content-type"].startswith("text/plain")
    assert "attachment" in r.headers.get("content-disposition", "")
    text = r.text
    assert "SecRule ARGS" in text
    assert '"@streq union select from users"' in text
    assert "id:10001" in text
    assert "# justification: owner's search term" in text
    assert "# Runtime exclusions: include this file BEFORE the CRS include" in text
    assert "# HELD BACK" not in text       # nothing was held back
    assert "ctl:ruleRemoveById=942190" in text


def test_export_holds_back_red_and_amber(client_with_demo):
    """The conf never silently drops a held-back judgment: reds and ambers
    are counted in the header and their directives are never written."""
    client, pid = client_with_demo
    from app import analysis

    # amber: labeled from one cluster without propagation
    assert _fp_payload(client, pid, "union select from users", "partial",
                       rid=942100, apply=False).status_code == 303
    # red: a judged attack the exclusion would let through — its only
    # points are the scope's, so the exclusion drops it below the threshold
    _synthetic_carrier(pid)
    _label_carrier_tp(client, pid)

    r = client.get(f"/p/{pid}/judgments/export")
    assert r.status_code == 200
    text = r.text
    assert "# HELD BACK" in text
    assert "union select from users" in text        # named in the header…
    assert "would let 1 blocked attack request through" in text
    assert '"@streq union select from users"' not in text  # …never written


def test_cookie_payload_candidate_targets_the_cookie_collection(client_with_demo):
    """A payload that only ever fired on REQUEST_COOKIES gets the honest
    cookie exclusion — scoped by the observed cookie NAME at phase 1,
    removing each covered rule's target for that cookie — not an ARGS
    @streq line that can never match. This is the live triage's 0x034
    session-cookie collision: the old line wrote a non-functional
    exclusion and waved at it with a TODO."""
    client, pid = client_with_demo
    from app import analysis

    assert _fp_payload(client, pid, "0x034",
                       "session cookie hex collision",
                       rid=942450).status_code == 303

    row = next(c for c in analysis.exclusion_candidates(pid)["rows"]
               if c["identity"] == "0x034")
    d = row["directive"]
    assert "SecRule REQUEST_COOKIES_NAMES" in d
    assert '"@streq SESS' in d                # the observed cookie name
    assert "phase:1" in d                      # cookies exist before the body
    assert "ruleRemoveTargetById=942450;REQUEST_COOKIES:SESS" in d
    assert "TODO" not in d                     # no hand-wave left
    assert '"@streq 0x034"' not in d           # the old wrong-target line
