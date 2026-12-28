"""The condition sandbox: replay a hand-written runtime-exclusion SecRule
against the ingested evidence, with the same cost grammar as the
candidates lens — before a single line is deployed.

v1 contract (deliberately narrow, honest about it):
- conditions on REQUEST_URI / REQUEST_FILENAME / REQUEST_METHOD /
  REQUEST_PROTOCOL only (full-fidelity fields); anything else is a hard
  parse error naming the construct — never a silent mis-evaluation;
- ctl actions: ruleRemoveById (id or range), ruleRemoveTargetById,
  ruleRemoveByTag, ruleRemoveTargetByTag;
- chained stanzas AND together; unknown actions (skipAfter, SecMarker,
  transformations other than t:none) are hard errors;
- the report reuses _candidate_cost: FP mass, unblocks, TP slips (red),
  unreviewed exposure (amber), residual, dead phase-1 ctl lines.
"""

import pytest

from app.condition_eval import ParseError, evaluate, parse_rules


# ------------------------------------------------------------ parser

WP_LOGIN_RULE = '''SecRule REQUEST_FILENAME "@endsWith /wp-login.php" \\
    "id:9507100,phase:1,pass,nolog,t:none,ver:'wp/1.2.0',\\
    ctl:ruleRemoveTargetById=942431;ARGS:redirect_to,\\
    ctl:ruleRemoveTargetById=932236;ARGS:pwd"'''


def test_parse_wp_style_endpoint_rule():
    blocks = parse_rules(WP_LOGIN_RULE)
    assert len(blocks) == 1
    b = blocks[0]
    assert b["id"] == 9507100 and b["phase"] == 1
    assert b["stanzas"] == [("REQUEST_FILENAME", "endsWith",
                             "/wp-login.php", False)]
    assert b["ctls"] == [("target", 942431, "ARGS:redirect_to"),
                         ("target", 932236, "ARGS:pwd")]


def test_parse_chain_stanzas_and_negation():
    """A phase-1 method-guarded chain (the 9507912 shape) parses: both
    stanzas AND, negation carries, ctls from either stanza collect."""
    text = '''SecRule REQUEST_FILENAME "@endsWith /wp-admin/site-health.php" \\
    "id:9507912,phase:1,pass,nolog,chain"
    SecRule REQUEST_METHOD "@streq GET" \\
    "t:none,ctl:ruleRemoveById=951220"'''
    blocks = parse_rules(text)
    assert len(blocks) == 1
    b = blocks[0]
    assert b["stanzas"] == [("REQUEST_FILENAME", "endsWith",
                             "/wp-admin/site-health.php", False),
                            ("REQUEST_METHOD", "streq", "GET", False)]
    assert b["ctls"] == [("byid", 951220, 951220)]


def test_parse_negated_condition():
    blocks = parse_rules(
        'SecRule REQUEST_FILENAME "!@contains /wp-admin/" '
        '"id:1,phase:1,pass,nolog"')
    assert blocks[0]["stanzas"] == [("REQUEST_FILENAME", "contains",
                                     "/wp-admin/", True)]


def test_parse_rule_id_range_ctl():
    blocks = parse_rules(
        'SecRule REQUEST_FILENAME "@endsWith /x.php" '
        '"id:1,phase:1,pass,nolog,ctl:ruleRemoveById=9507100-9507999"')
    assert blocks[0]["ctls"] == [("byid", 9507100, 9507999)]


def test_parse_rejects_args_conditions_with_the_construct_named():
    """v1 is endpoint-conditions only: an ARGS stanza is a hard error that
    names the variable and the line, never a silent skip."""
    with pytest.raises(ParseError) as e:
        parse_rules('SecRule ARGS:action "@streq resetpass" '
                    '"id:1,phase:2,pass,nolog"')
    assert "ARGS:action" in str(e.value)
    assert "line 1" in str(e.value)


def test_parse_rejects_unsupported_actions_and_directives():
    with pytest.raises(ParseError) as skip:
        parse_rules('SecRule REQUEST_FILENAME "!@contains /wp-admin/" '
                    '"id:9507400,phase:1,pass,nolog,'
                    'skipAfter:END-WORDPRESS-ADMIN"')
    assert "skipAfter" in str(skip.value)
    with pytest.raises(ParseError) as marker:
        parse_rules('SecMarker "END-WORDPRESS-ADMIN"')
    assert "SecMarker" in str(marker.value)
    with pytest.raises(ParseError) as transform:
        parse_rules('SecRule REQUEST_URI "@rx /x" '
                    '"id:1,phase:1,pass,nolog,t:lowercase"')
    assert "t:lowercase" in str(transform.value)
    with pytest.raises(ParseError) as nophase:
        parse_rules('SecRule REQUEST_URI "@rx /x" "id:1,pass,nolog"')
    assert "phase" in str(nophase.value)


# ---------------------------------------------------------- evaluator

def _carrier(pid, uid, rule_id, target, value, uri="/wp-login.php",
             score=5, label=None):
    """One blocked request (score 5) with one critical alert (5 pts)."""
    from fastapi.testclient import TestClient  # noqa: F401
    from app import db
    from app.parsers import AccessRecord, AlertRecord

    db.insert_dataset(pid, [
        AccessRecord(unique_id=uid, client_ip="9.9.9.9",
                     ts="2026-01-01 00:00:00", method="POST", uri=uri,
                     protocol="HTTP/2.0", status=200, score_in=score)],
        [AlertRecord(unique_id=uid, rule_id=rule_id, msg="m",
                     severity="critical", uri=uri, target=target,
                     matched_value="a", full_value=value, data="d",
                     pl=3, attack_class="attack-sqli",
                     tags=["OWASP_CRS", "attack-sqli"])])


def _label_fp(client, pid, uid, rule_id, target, value):
    assert client.post(f"/p/{pid}/req/{uid}/label-group",
                       data={"rule_id": str(rule_id), "target": target,
                             "matched_value": "a", "full_value": value,
                             "label": "false-positive", "note": "benign"},
                       follow_redirects=False).status_code == 303


def test_green_rule_costs_its_scope(project_cleanup):
    """A WP-style rule replayed against FP-labeled traffic: the card
    carries the same numbers the candidates lens would — FP mass, real
    unblocks — plus the requests-matched coverage."""
    from app import db
    from app.main import app
    from fastapi.testclient import TestClient

    db.init_db()
    pid = db.create_project("sandbox-green", {})
    project_cleanup.append(pid)
    client = TestClient(app)
    _carrier(pid, "u1", 942431, "ARGS:redirect_to", "https://x.example")
    _carrier(pid, "u2", 942431, "ARGS:redirect_to", "https://y.example")
    _carrier(pid, "u3", 942431, "ARGS:pwd", "hunter2")   # other target
    _label_fp(client, pid, "u1", 942431, "ARGS:redirect_to",
              "https://x.example")
    _label_fp(client, pid, "u2", 942431, "ARGS:redirect_to",
              "https://y.example")

    report = evaluate(pid, parse_rules(WP_LOGIN_RULE))
    assert report["n_rules"] == 1
    card = report["cards"][0]
    assert card["n_matched"] == 3          # condition matches all three
    assert card["n_silenced"] == 2         # ctl target scopes to redirect_to
    assert card["verdict"] == "green"
    assert card["cost"]["n_fp"] == 2 and card["cost"]["mass"] == 10
    assert card["cost"]["unblocks"] == 2   # u1, u2 drop 5 -> 0
    assert "removes 2 alerts" in card["reason"]


def test_red_rule_names_the_attack_that_would_slip(project_cleanup):
    from app import db
    from app.main import app
    from fastapi.testclient import TestClient

    db.init_db()
    pid = db.create_project("sandbox-red", {})
    project_cleanup.append(pid)
    client = TestClient(app)
    _carrier(pid, "u-attack", 942431, "ARGS:redirect_to",
             "javascript:alert(1)")
    assert client.post(f"/p/{pid}/req/u-attack/label-group",
                       data={"rule_id": "942431",
                             "target": "ARGS:redirect_to",
                             "matched_value": "a",
                             "full_value": "javascript:alert(1)",
                             "label": "true-positive",
                             "note": "real XSS probe"},
                       follow_redirects=False).status_code == 303

    report = evaluate(pid, parse_rules(WP_LOGIN_RULE))
    card = report["cards"][0]
    assert card["verdict"] == "red"
    assert card["cost"]["tp_slips"] == ["u-attack"]
    assert "do not write" in card["reason"]


def test_phase2_rule_cannot_silence_phase1_rules(project_cleanup):
    """The sandbox inherits the candidates' phase reachability: a phase-2
    condition with a phase-1 ctl is a dead line — its points stay out of
    the arithmetic and the card says so."""
    from app import db
    from app.main import app
    from fastapi.testclient import TestClient

    db.init_db()
    pid = db.create_project("sandbox-dead", {})
    project_cleanup.append(pid)
    client = TestClient(app)
    _carrier(pid, "u1", 920180, "ARGS:greeting", "hello", score=5)
    _label_fp(client, pid, "u1", 920180, "ARGS:greeting", "hello")

    rule = ('SecRule REQUEST_METHOD "@streq POST" '
            '"id:1,phase:2,pass,nolog,'
            'ctl:ruleRemoveTargetById=920180;ARGS:greeting"')
    report = evaluate(pid, parse_rules(rule))
    card = report["cards"][0]
    assert card["cost"]["n_dead_alerts"] == 1
    assert card["cost"]["dead_rules"] == [920180]
    assert card["cost"]["mass"] == 0 and card["cost"]["unblocks"] == 0
    assert "out of reach from phase 2" in card["reason"]


def test_tag_and_collection_targets_and_ranges(project_cleanup):
    """The other ctl shapes: a tag-based removal with a collection target
    (ARGS = every ARGS:* alert), a tag-only removal, and an id range."""
    from app import db
    from app.main import app
    from fastapi.testclient import TestClient

    db.init_db()
    pid = db.create_project("sandbox-ctls", {})
    project_cleanup.append(pid)
    client = TestClient(app)
    _carrier(pid, "u1", 942431, "ARGS:content", "post text",
             uri="/wp-comments-post.php")
    _carrier(pid, "u2", 942100, "ARGS:content", "more text",
             uri="/wp-comments-post.php")
    _label_fp(client, pid, "u1", 942431, "ARGS:content", "post text")
    _label_fp(client, pid, "u2", 942100, "ARGS:content", "more text")

    rule = ('SecRule REQUEST_FILENAME "@endsWith /wp-comments-post.php" '
            '"id:9507120,phase:1,pass,nolog,'
            'ctl:ruleRemoveTargetByTag=OWASP_CRS;ARGS"')
    report = evaluate(pid, parse_rules(rule))
    card = report["cards"][0]
    # the collection target covers both ARGS:* alerts via the tag
    assert card["n_silenced"] == 2 and card["cost"]["n_fp"] == 2
    assert card["verdict"] == "green"

    rng = ('SecRule REQUEST_FILENAME "@endsWith /wp-comments-post.php" '
           '"id:9507099,phase:1,pass,nolog,'
           'ctl:ruleRemoveById=942000-942999"')
    card = evaluate(pid, parse_rules(rng))["cards"][0]
    assert card["n_silenced"] == 2


def test_never_fires_is_a_warning_not_a_pass(project_cleanup):
    from app import db
    from app.main import app

    db.init_db()
    pid = db.create_project("sandbox-never", {})
    project_cleanup.append(pid)
    _carrier(pid, "u1", 942431, "ARGS:content", "x", uri="/blog/post")

    rule = ('SecRule REQUEST_FILENAME "@endsWith /wp-comments-post.php" '
            '"id:9507120,phase:1,pass,nolog,'
            'ctl:ruleRemoveTargetByTag=OWASP_CRS;ARGS"')
    card = evaluate(pid, parse_rules(rule))["cards"][0]
    assert card["n_matched"] == 0
    assert "never matches" in card["warning"]


# --------------------------------------------------------------- route

def test_sandbox_route_roundtrip(project_cleanup):
    from app import db
    from app.main import app
    from fastapi.testclient import TestClient

    db.init_db()
    pid = db.create_project("sandbox-route", {})
    project_cleanup.append(pid)
    client = TestClient(app)
    _carrier(pid, "u1", 942431, "ARGS:redirect_to", "https://x.example")
    _label_fp(client, pid, "u1", 942431, "ARGS:redirect_to",
              "https://x.example")

    r = client.get(f"/p/{pid}/sandbox")
    assert r.status_code == 200 and "condition sandbox" in r.text.lower()

    r = client.post(f"/p/{pid}/sandbox", data={"conf": WP_LOGIN_RULE})
    assert r.status_code == 200
    assert "removes 1 alert" in r.text
    assert "safe to write" in r.text

    # a construct the parser cannot prove it understands is a hard error
    r = client.post(f"/p/{pid}/sandbox",
                    data={"conf": 'SecRule ARGS:x "@streq 1" '
                                  '"id:1,phase:2,pass,nolog"'})
    assert "ARGS:x" in r.text and "line 1" in r.text
    assert "removes" not in r.text
