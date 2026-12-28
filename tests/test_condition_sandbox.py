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
    assert b["ctls"] == [("target", 942431, 942431, "ARGS:redirect_to"),
                         ("target", 932236, 932236, "ARGS:pwd")]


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


# ------------------------------------------- the SecLang parse layer

def test_truncated_paste_is_a_hard_error():
    """Ply accepts a construct truncated at end-of-input silently; the
    sandbox would then evaluate a partial paste as if it were whole.
    The line-accounting guard in app.seclang makes it a ParseError."""
    with pytest.raises(ParseError) as e:
        parse_rules('SecRule REQUEST_URI "@streq /x" "id:1,phase:1,pass,')
    assert "line 1" in str(e.value)


def test_crlf_paste_parses_like_lf():
    rule = ('SecRule REQUEST_FILENAME "@streq /x.php" '
            '"id:1,phase:1,pass,nolog"\r\n')
    blocks = parse_rules(rule)
    assert len(blocks) == 1 and blocks[0]["id"] == 1
    assert blocks[0]["stanzas"] == [("REQUEST_FILENAME", "streq",
                                     "/x.php", False)]


def test_multiple_variables_name_the_construct():
    with pytest.raises(ParseError) as e:
        parse_rules('SecRule REQUEST_URI|REQUEST_FILENAME "@streq /x" '
                    '"id:1,phase:1,pass,nolog"')
    assert "REQUEST_URI|REQUEST_FILENAME" in str(e.value)


def test_counter_and_negated_variables_are_refused():
    with pytest.raises(ParseError) as c:
        parse_rules('SecRule &REQUEST_URI "@ge 2" "id:1,phase:1,pass,nolog"')
    assert "&REQUEST_URI" in str(c.value)
    with pytest.raises(ParseError) as n:
        parse_rules('SecRule !REQUEST_URI "@streq /x" '
                    '"id:1,phase:1,pass,nolog"')
    assert "!REQUEST_URI" in str(n.value)


def test_ruleremovebytag_with_a_target_is_refused():
    """ruleRemoveByTag takes a tag only — a `;target` belongs to
    ruleRemoveTargetByTag. Refusing beats the old behavior of matching
    a tag that cannot exist."""
    with pytest.raises(ParseError) as e:
        parse_rules('SecRule REQUEST_URI "@streq /x" '
                    '"id:1,phase:1,pass,nolog,'
                    'ctl:ruleRemoveByTag=attack-sqli;ARGS"')
    assert "ruleRemoveByTag=attack-sqli;ARGS" in str(e.value)


def test_directives_the_sandbox_does_not_evaluate_are_named():
    for line in ('SecAction "id:900100,phase:1,pass,nolog"',
                 'Include other.conf',
                 'SecRuleEngine DetectionOnly'):
        with pytest.raises(ParseError) as e:
            parse_rules(line)
        assert line.split()[0] in str(e.value)


def test_parse_rejects_unsupported_actions_and_directives():
    with pytest.raises(ParseError) as transform:
        parse_rules('SecRule REQUEST_URI "@rx /x" '
                    '"id:1,phase:1,pass,nolog,t:lowercase"')
    assert "t:lowercase" in str(transform.value)
    with pytest.raises(ParseError) as nophase:
        parse_rules('SecRule REQUEST_URI "@rx /x" "id:1,pass,nolog"')
    assert "phase" in str(nophase.value)
    with pytest.raises(ParseError) as action:
        parse_rules('SecRule REQUEST_URI "@rx /x" '
                    '"id:1,phase:1,pass,nolog,deny"')
    assert "deny" in str(action.value)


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


# ------------------------------------------- startup-time exclusion directives

# The tutorial-8 runtime exclusions file, runtime section first — the
# app's own reference workflow, mixing SecRule blocks with the startup
# directives the v1 sandbox originally refused.
TUTORIAL_FILE = '''# === ModSec Core Rule Set: Runtime Exclusion Rules (ids: 10000-49999)

SecRule REQUEST_URI "@beginsWith /drupal/index.php/contextual/render" \\
    "phase:1,nolog,pass,id:10000,ctl:ruleRemoveTargetById=942431;ARGS:ids[]"
SecRule REQUEST_URI "@beginsWith /drupal/index.php/quickedit/attachments" \\
    "phase:1,nolog,pass,id:10001,ctl:ruleRemoveTargetById=942431;ARGS:ajax_page_state[libraries]"

SecRule REQUEST_URI "@beginsWith /drupal/index.php/search/node" \\
    "phase:1,nolog,pass,id:10002,ctl:ruleRemoveTargetByTag=attack-sqli;ARGS:keys"


# === ModSec Core Rule Set: Startup Time Rules Exclusions

SecRuleRemoveById 920273

SecRuleRemoveById 942432

SecRuleUpdateTargetById 942450 "!REQUEST_COOKIES"
SecRuleUpdateTargetById 942450 "!REQUEST_COOKIES_NAMES"

SecRuleRemoveById 921180

SecRuleUpdateTargetById 930000-944999 "!ARGS:account[pass][pass1]"
SecRuleUpdateTargetById 930000-944999 "!ARGS:account[pass][pass2]"
SecRuleUpdateTargetById 930000-944999 "!ARGS:pass"'''

TUTORIAL_STARTUP = '''# ModSec Rule Exclusion: 920273 : Invalid character in request
SecRuleRemoveById 920273

# ModSec Rule Exclusion: 942450 : SQL Hex Encoding Identified
SecRuleUpdateTargetById 942450 "!REQUEST_COOKIES"
SecRuleUpdateTargetById 942450 "!REQUEST_COOKIES_NAMES"

# ModSec Rule Exclusion: password parameters, all app rules
SecRuleUpdateTargetById 930000-944999 "!ARGS:account[pass][pass1]"
SecRuleUpdateTargetById 930000-944999 "!ARGS:pass"'''


def test_startup_directives_parse_as_unconditional_blocks():
    """SecRuleRemoveById / SecRuleUpdateTargetById are startup-time
    directives: no condition, they apply to every request, before any
    phase. The sandbox models them as stanza-less (unconditional) blocks
    at phase 1 — no phase-reachability penalty, because a startup removal
    disarms the rule everywhere."""
    blocks = parse_rules(TUTORIAL_STARTUP)
    assert len(blocks) == 5
    assert blocks[0]["stanzas"] == [] and blocks[0]["phase"] == 1
    assert blocks[0]["ctls"] == [("byid", 920273, 920273)]
    assert blocks[1]["ctls"] == [("target", 942450, 942450,
                                  "REQUEST_COOKIES")]
    # the range form keeps its range — 150k rules are never expanded
    assert blocks[3]["ctls"] == [("target", 930000, 944999,
                                  "ARGS:account[pass][pass1]")]


def test_startup_directive_without_negated_target_is_an_error():
    """SecRuleUpdateTargetById ADDS a target when the spec is not negated
    — that is not an exclusion, and the sandbox refuses to guess."""
    with pytest.raises(ParseError) as e:
        parse_rules('SecRuleUpdateTargetById 942450 "ARGS:keys"')
    assert "SecRuleUpdateTargetById" in str(e.value)
    assert "line 1" in str(e.value)


def test_startup_remove_by_id_silences_the_rule_everywhere(project_cleanup):
    """The honest card for a global removal: every alert of the rule, on
    every request — exactly the blast radius the analyst must see before
    deploying a tutorial-style blunt instrument."""
    from app import db
    from app.main import app
    from fastapi.testclient import TestClient

    db.init_db()
    pid = db.create_project("sandbox-startup", {})
    project_cleanup.append(pid)
    client = TestClient(app)
    _carrier(pid, "u1", 920273, "ARGS:keys", "union select from users")
    _carrier(pid, "u2", 920273, "REQUEST_BODY", "body noise",
             uri="/other/page")
    _label_fp(client, pid, "u1", 920273, "ARGS:keys",
              "union select from users")
    _label_fp(client, pid, "u2", 920273, "REQUEST_BODY", "body noise")

    report = evaluate(pid, parse_rules("SecRuleRemoveById 920273"))
    card = report["cards"][0]
    assert card["n_matched"] == 2          # unconditional: every request
    assert card["n_silenced"] == 2         # both alerts, both targets
    assert card["cost"]["n_fp"] == 2 and card["cost"]["unblocks"] == 2


def test_startup_update_target_scopes_to_the_collection(project_cleanup):
    """SecRuleUpdateTargetById 942450 "!REQUEST_COOKIES" removes the whole
    cookie collection from the rule — the card shows the FP mass it would
    silence and nothing else (the ARGS alerts of the same rule stay)."""
    from app import db
    from app.main import app
    from fastapi.testclient import TestClient

    db.init_db()
    pid = db.create_project("sandbox-startup-target", {})
    project_cleanup.append(pid)
    client = TestClient(app)
    _carrier(pid, "u-cookie", 942450, "REQUEST_COOKIES:SESS", "0x034")
    _carrier(pid, "u-arg", 942450, "ARGS:q", "0x034")
    _label_fp(client, pid, "u-cookie", 942450, "REQUEST_COOKIES:SESS",
              "0x034")

    report = evaluate(pid, parse_rules(
        'SecRuleUpdateTargetById 942450 "!REQUEST_COOKIES"'))
    card = report["cards"][0]
    assert card["n_matched"] == 2
    assert card["n_silenced"] == 1         # only the cookie-target alert
    assert card["cost"]["n_fp"] == 1


def test_tutorial_runtime_plus_startup_file_evaluates_end_to_end(
        client_with_demo):
    """The tutorial-8 exclusions file — the app's own reference workflow —
    parses and evaluates whole: runtime SecRules AND the startup section,
    one card per directive, and the aggregate answers what deploying the
    file would change on the demo traffic."""
    client, pid = client_with_demo

    r = client.post(f"/p/{pid}/sandbox", data={"conf": TUTORIAL_FILE})
    assert r.status_code == 200
    assert "Cannot evaluate" not in r.text
    # 3 runtime rules + 8 startup directives = 11 cards
    assert r.text.count('class="verdict-') == 11
    assert "blocked" in r.text


# ------------------------------------------------- skipAfter / SecMarker

WP_SECTIONED = '''# front-end rule: active everywhere
SecRule REQUEST_FILENAME "@endsWith /wp-comments-post.php" \
    "id:9507120,phase:1,pass,nolog,ctl:ruleRemoveTargetById=942431;ARGS:author"

# skip the wp-admin section unless the request is under /wp-admin/
SecRule REQUEST_FILENAME "!@contains /wp-admin/" \
    "id:9507400,phase:1,pass,nolog,skipAfter:END-WORDPRESS-ADMIN"

# wp-admin rule: switched off for front-end requests by the skip above
SecRule REQUEST_FILENAME "@endsWith /wp-admin/setup-config.php" \
    "id:9507410,phase:1,pass,nolog,ctl:ruleRemoveTargetById=920273;REQUEST_BODY"

SecMarker "END-WORDPRESS-ADMIN"'''


def test_secmarker_and_skipafter_parse():
    """SecMarker is an inert label, not a block; skipAfter:LABEL resolves
    to the marker's position and counts the rules it switches off."""
    blocks = parse_rules(WP_SECTIONED)
    assert len(blocks) == 3                       # the marker is not a block
    skip = blocks[1]
    assert skip["skip_after"] == "END-WORDPRESS-ADMIN"
    assert skip["skip_after_line"] > blocks[2]["line"]  # jumps forward
    assert skip["switches_off"] == 1              # one rule until the marker
    assert blocks[2].get("skip_after") is None


def test_skipafter_without_a_marker_is_an_error():
    with pytest.raises(ParseError) as e:
        parse_rules('SecRule REQUEST_FILENAME "!@contains /wp-admin/" '
                    '"id:1,phase:1,pass,nolog,skipAfter:NOWHERE"')
    assert "NOWHERE" in str(e.value)
    assert "line 1" in str(e.value)


def test_skip_rule_switches_off_later_rules_per_request(project_cleanup):
    """The WP file's performance gate is also semantics: for a request
    that matches the skip rule, the rules between it and the marker do
    not apply — even when their own condition would match. The admin
    rule's alert stays scored on the front-end request, silenced on the
    admin one."""
    from app import db
    from app.main import app
    from fastapi.testclient import TestClient

    db.init_db()
    pid = db.create_project("sandbox-skip", {})
    project_cleanup.append(pid)
    _carrier(pid, "u-admin", 920273, "REQUEST_BODY", "noise",
             uri="/wp-admin/setup-config.php")
    # same alert shape on a front-end URI: the skip rule matches this
    # request, so the admin rule is never evaluated for it — switched
    # off is a fact about rule execution, not about what its condition
    # would have said
    _carrier(pid, "u-front", 920273, "REQUEST_BODY", "noise",
             uri="/front/setup-config.php")

    report = evaluate(pid, parse_rules(WP_SECTIONED))
    cards = {c["id"]: c for c in report["cards"]}
    # the admin rule: applies to u-admin, switched off for u-front
    admin = cards[9507410]
    assert admin["n_matched"] == 1          # u-admin only
    assert admin["n_switched_off"] == 1     # u-front skipped past it
    assert admin["n_silenced"] == 1         # only u-admin's alert
    # the skip rule itself: matched u-front, switched off one rule
    skip = cards[9507400]
    assert skip["n_matched"] == 1 and skip["switches_off"] == 1
    # the front-end rule is untouched by the skip (it precedes it)
    assert cards[9507120]["n_switched_off"] == 0


# --------------------------------------------------------- package audit

def test_audit_answers_covered_gaps_and_damage(project_cleanup):
    """The package audit: paste a file, get the three questions answered
    against your own labels — which of your confirmed FPs it covers,
    which it leaves (your residual worklist), and which TPs it would
    silence (the damage)."""
    from app import db
    from app.main import app
    from fastapi.testclient import TestClient

    db.init_db()
    pid = db.create_project("sandbox-audit", {})
    project_cleanup.append(pid)
    client = TestClient(app)
    # covered: FP on the endpoint + parameter the paste silences
    _carrier(pid, "u-cover", 942431, "ARGS:author", "bob <bob@x>",
             uri="/wp-comments-post.php")
    _label_fp(client, pid, "u-cover", 942431, "ARGS:author", "bob <bob@x>")
    # gap: FP the paste does NOT touch (different rule, no ctl for it)
    _carrier(pid, "u-gap", 932236, "ARGS:author", "system('x')",
             uri="/wp-comments-post.php")
    _label_fp(client, pid, "u-gap", 932236, "ARGS:author", "system('x')")
    # damage: a TP the paste would silence on the same endpoint
    _carrier(pid, "u-tp", 942431, "ARGS:author",
             "'; drop table users; --", uri="/wp-comments-post.php")
    assert client.post(f"/p/{pid}/req/u-tp/label-group",
                       data={"rule_id": "942431", "target": "ARGS:author",
                             "matched_value": "a",
                             "full_value": "'; drop table users; --",
                             "label": "true-positive", "note": "real sqli"},
                       follow_redirects=False).status_code == 303

    paste = ('SecRule REQUEST_FILENAME "@endsWith /wp-comments-post.php" '
             '"id:9507120,phase:1,pass,nolog,'
             'ctl:ruleRemoveTargetById=942431;ARGS:author"')
    report = evaluate(pid, parse_rules(paste))
    audit = report["audit"]
    # covered: exactly the 942431 FP
    assert audit["fp_total"] == 2
    assert audit["fp_covered"] == 1
    assert audit["fp_gaps"] == [(932236, 1)]
    # damage: the TP the paste silences
    assert audit["tp_silenced"] == [(942431, 1)]

    # and the route renders the audit section
    r = client.post(f"/p/{pid}/sandbox", data={"conf": paste})
    assert "of your 2 confirmed" in r.text
    assert "residual worklist" in r.text
    assert "disarms" in r.text
