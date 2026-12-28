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

Every green candidate also carries a greedy_rank: the sequence the
greedy loop would write the green candidates in (marginal unblocked
requests first, then FP mass).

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


def test_greedy_rank_badge_per_green(client_with_demo):
    """The greedy order as a rank badge per candidate, not one 'next pick':
    every green carries a unique greedy_rank — #1 is the argmax by
    marginal unblocked requests, then FP mass."""
    client, pid = client_with_demo
    from app import analysis

    assert _fp_payload(client, pid, "union select from users",
                       "v1").status_code == 303
    assert _fp_payload(client, pid, "0x034", "v2",
                       rid=942450).status_code == 303

    cands = analysis.exclusion_candidates(pid)
    greens = [r for r in cands["rows"] if r["verdict"] == "green"]
    assert len(greens) >= 2
    # every green carries one badge, and the badges are 1..k
    ranks = sorted(r["greedy_rank"] for r in greens)
    assert ranks == list(range(1, len(greens) + 1))
    # rank #1 is what writing next buys the most (the old 'next pick')
    one = next(r for r in greens if r["greedy_rank"] == 1)
    best = max(greens, key=lambda r: (r["cost"]["unblocks"], r["cost"]["mass"]))
    assert one["key"] == best["key"]


def test_dependency_flags_on_candidates(client_with_demo):
    """Candidates carry the verified feeder-chain knowledge (kb.FEEDERS):
    covering only the dependent (921180, the HPP detector) is contained —
    its feeder 921170 (pass,nolog — never logs) stays armed; covering a
    feeder names the dependents it would silently disarm. Both alerts are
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

    # the lens renders both flags
    r = client.get(f"/p/{pid}/judgments", params={"lens": "candidates"})
    assert "disarms 921180 too" in r.text
    assert "feeder 921170 stays armed" in r.text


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


def test_payload_and_param_verdicts_stay_separate_rows(client_with_demo):
    """No folding: a payload verdict and a param verdict on the same
    parameter each stay their own candidate — one narrow line, one broad
    line, the analyst picks."""
    client, pid = client_with_demo
    from app import analysis

    assert _fp_payload(client, pid, "union select from users", "v1").status_code == 303
    assert client.post(f"/p/{pid}/label-value",
                       data={"value": "keys", "label": "false-positive",
                             "note": "whole parameter is benign",
                             "as_param": "true"},
                       follow_redirects=False).status_code == 303

    cands = analysis.exclusion_candidates(pid)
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
    assert "Export conf" in r.text
    assert "1,064 alerts" in r.text
    # the UX layer: a verdict bar per row (secondary cue — the badge text
    # carries the verdict), an sr-only caption, column scopes, the
    # collapsible cost grammar, the colored verdict counts, and the
    # bounded Why cell
    assert 'class="verdict-green"' in r.text
    assert "<caption" in r.text
    assert '<th scope="col">Candidate</th>' in r.text
    assert 'details class="help"' in r.text
    assert "How the cost is decided" in r.text
    assert 'class="cnt-green"' in r.text
    assert 'class="why-bound"' in r.text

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


# ---- phase reachability ------------------------------------------------
#
# A ctl action only disarms rules that execute AFTER it. Placed before the
# CRS include (the export's placement convention), a phase-1 exclusion
# reaches every rule; a phase-2 exclusion can never remove a phase-1 rule —
# those ctl lines are silent no-ops. The candidates are costed on the
# rules the condition can actually silence, and the phase-1 rules it
# cannot reach are named, never written.


def _phase_carrier(pid, uid, rule_id, target, value, uri="/site/login"):
    """One blocked request (score 5) with one critical alert — the alert's
    points are exactly the scope's, so the reachability arithmetic is
    deterministic."""
    from app import db
    from app.parsers import AccessRecord, AlertRecord

    db.insert_dataset(pid, [
        AccessRecord(unique_id=uid, client_ip="9.9.9.9",
                     ts="2026-01-01 00:00:00", method="POST", uri=uri,
                     protocol="HTTP/2.0", status=200, score_in=5)],
        [AlertRecord(unique_id=uid, rule_id=rule_id, msg="m",
                     severity="critical", uri=uri, target=target,
                     matched_value="a", full_value=value, data="d",
                     pl=3, attack_class="attack-protocol")])


def test_phase1_rule_is_dead_weight_in_a_param_candidate(project_cleanup):
    """The cost must be honest about what the written conf can do: a
    phase-2 parameter exclusion covers 942100 (phase 2) but can never
    remove 920180 (phase 1). The dead rule's ctl line is dropped instead
    of written as a no-op, its points stay out of the benefit arithmetic,
    and the candidate names it."""
    from fastapi.testclient import TestClient
    from app import analysis, db
    from app.main import app

    db.init_db()
    pid = db.create_project("phase-reach-mixed", {})
    project_cleanup.append(pid)
    client = TestClient(app)

    # both alerts sit on the same parameter; one rule is phase 2, one is 1
    _phase_carrier(pid, "u-live", 942100, "ARGS:greeting", "hello")
    _phase_carrier(pid, "u-dead", 920180, "ARGS:greeting", "hello")
    assert client.post(f"/p/{pid}/label-value",
                       data={"value": "greeting", "label": "false-positive",
                             "note": "benign greeting",
                             "as_param": "true"},
                       follow_redirects=False).status_code == 303

    cands = analysis.exclusion_candidates(pid)
    row = cands["rows"][0]
    assert row["kind"] == "param" and row["phase"] == 2
    assert row["rules"] == [920180, 942100]          # the pattern's scope…
    assert row["dead_rules"] == [920180]             # …split by reachability
    assert row["reach_rules"] == [942100]
    # the cost counts only the silencible alert: 5 pts, 1 request unblocked.
    # The dead alert's points never come off — u-dead stays blocked.
    cost = row["cost"]
    assert cost["mass"] == 5 and cost["n_fp"] == 1
    assert cost["unblocks"] == 1 and cost["n_dead_alerts"] == 1
    assert "out of reach from phase 2" in row["reason"]

    d = row["directive"]
    assert "phase:2" in d
    assert "ruleRemoveTargetById=942100;ARGS:greeting" in d
    assert "920180" not in d.replace("phase-1 rule(s) 920180", "")
    assert "TODO: phase-1 rule(s) 920180" in d

    # the export never writes the no-op line — it notes the companion owed
    r = client.get(f"/p/{pid}/judgments/export")
    assert "# NOTE: phase-1 rule(s) 920180" in r.text
    assert "ruleRemoveTargetById=920180" not in r.text
    # and the lens badges it
    r = client.get(f"/p/{pid}/judgments", params={"lens": "candidates"})
    assert "phase-1 920180 out of reach" in r.text


def test_all_dead_candidate_writes_no_rule(project_cleanup):
    """A parameter pattern whose covered rules are ALL phase 1 silences
    nothing from phase 2 — the export writes the honest comment instead of
    a rule with empty actions, and the lens says what is owed."""
    from fastapi.testclient import TestClient
    from app import analysis, db
    from app.main import app

    db.init_db()
    pid = db.create_project("phase-reach-all-dead", {})
    project_cleanup.append(pid)
    client = TestClient(app)

    _phase_carrier(pid, "u-only", 920180, "ARGS:token", "t0ps3cret")
    assert client.post(f"/p/{pid}/label-value",
                       data={"value": "token", "label": "false-positive",
                             "note": "CSRF token", "as_param": "true"},
                       follow_redirects=False).status_code == 303

    row = analysis.exclusion_candidates(pid)["rows"][0]
    assert row["kind"] == "param" and row["n_reach"] == 0
    assert row["dead_rules"] == [920180]
    assert row["cost"]["mass"] == 0 and row["cost"]["unblocks"] == 0
    assert row["directive"].startswith("# ")       # comment, not a dead rule
    assert "silences nothing" in row["directive"]

    r = client.get(f"/p/{pid}/judgments/export")
    assert "# param token:" in r.text
    assert "SecRule" not in r.text.replace("include this file BEFORE", "")
    r = client.get(f"/p/{pid}/judgments", params={"lens": "candidates"})
    assert "no reachable rules" in r.text


def test_phase1_combo_candidate_reaches_phase1_rules(project_cleanup):
    """The other side of the reachability rule: an endpoint condition runs
    in phase 1 — placed before the CRS include it disarms phase-1 rules
    like 920180 just like any other, so no dead split, no TODO."""
    from fastapi.testclient import TestClient
    from app import analysis, db
    from app.main import app

    db.init_db()
    pid = db.create_project("phase-reach-combo", {})
    project_cleanup.append(pid)
    client = TestClient(app)

    _phase_carrier(pid, "u-c", 920180, "ARGS:greeting", "hello")
    assert client.post(f"/p/{pid}/cluster/920180/label-combo",
                       data={"uri": "/site/login", "target": "ARGS:greeting",
                             "label": "false-positive", "note": "login form",
                             "apply_matches": "true"},
                       follow_redirects=False).status_code == 303

    row = analysis.exclusion_candidates(pid)["rows"][0]
    assert row["kind"] == "combo" and row["phase"] == 1
    assert row["dead_rules"] == [] and row["n_reach"] == 1
    d = row["directive"]
    assert "phase:1" in d
    assert "ruleRemoveTargetById=920180;ARGS:greeting" in d
    assert "TODO" not in d


def test_phase1_cookie_candidate_reaches_phase1_rules(project_cleanup):
    """Cookie-name conditions run in phase 1 (cookies exist before the body
    is parsed), so a cookie-scoped payload exclusion also reaches
    phase-1 rules — the exact shape of the WordPress plugin's wp-cron and
    cookie exclusions."""
    from fastapi.testclient import TestClient
    from app import analysis, db
    from app.main import app

    db.init_db()
    pid = db.create_project("phase-reach-cookie", {})
    project_cleanup.append(pid)
    client = TestClient(app)

    _phase_carrier(pid, "u-k", 920180, "REQUEST_COOKIES:sess", "hex-hex")
    assert client.post(f"/p/{pid}/cluster/920180/label-value",
                       data={"value": "hex-hex", "label": "false-positive",
                             "note": "session cookie", "apply_matches": "true"},
                       follow_redirects=False).status_code == 303

    row = analysis.exclusion_candidates(pid)["rows"][0]
    assert row["kind"] == "payload" and row["phase"] == 1
    assert row["dead_rules"] == []
    d = row["directive"]
    assert "SecRule REQUEST_COOKIES_NAMES" in d and "phase:1" in d
    assert "ruleRemoveTargetById=920180;REQUEST_COOKIES:sess" in d
