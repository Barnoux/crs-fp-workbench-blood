"""The conf export is validated before it is served, with the CRS
project's own tooling:

- it must parse as SecLang (msc_pyparser) — a parse failure is a
  workbench bug and the route refuses to serve the file;
- crs-linter (the linter the CRS project runs over its own ruleset)
  reports its findings; the generated conf is expected to lint clean,
  and the header records the validation.

The directive builders are exercised directly too: every exclusion
shape the export can emit — payload (ARGS, cookie), parameter echo,
combo, with and without phase-1 companion TODOs — must parse and lint
clean, or the gate would only prove the shapes the demo happens to
produce."""
import pytest


def _conf(*directives) -> str:
    lines = ["# Exclusion candidates — test (CRS FP Workbench)"]
    for i, d in enumerate(directives, 1):
        lines.append(d.replace("{conf_id}", str(10000 + i)))
    return "\n".join(lines) + "\n"


def test_every_directive_shape_parses_and_lints_clean():
    """All builders, all shapes: SecLang parse OK and crs-linter zero
    problems — the CRS house style (action order, no trailing
    comments on rule lines) included."""
    from app import seclang
    from app.analysis import (_payload_directive, _param_directive,
                              _combo_directive, _dead_rules_comment)

    cookie_alerts = [{"target": "REQUEST_COOKIES:SESS"},
                     {"target": "REQUEST_COOKIES:wp"}]
    # the TODO remark is never on the rule line in an export (the route
    # moves it to its own comment line), so the shapes linted here are
    # exactly the shapes the export emits
    conf = _conf(
        _payload_directive("0x1234", [942450, 920350], cookie_alerts, 1),
        _payload_directive("union select from users", [942190], [], 2),
        _param_directive("mail", [931130, 942100]),
        _combo_directive("/wp-login.php", "ARGS:pwd", [942431, 932236]),
        _combo_directive("/node/{id}/edit", "", [920300, 932180]),
    )
    entries = seclang.parse_entries(conf)
    rules = [e for e in entries if e["type"] == "SecRule"]
    assert len(rules) == 5
    assert seclang.lint_problems(conf) == []


def test_todo_remark_moves_to_its_own_comment_line():
    """A directive's trailing TODO remark (the phase-1 companion owed)
    is a comment line in the export, never a trailing comment on the
    rule line — and a TODO-like string INSIDE a quoted argument is
    never split."""
    from app.main import _export_block

    directive = ('SecRule ARGS "@streq value  # TODO: not a remark" '
                 '"id:10001,phase:2,pass,nolog,ctl:ruleRemoveById=942190"'
                 '  # TODO: phase-1 rule(s) 920300 execute before this'
                 ' phase-2 exclusion')
    out = _export_block({"identity": "value", "note": "",
                         "n_rules": 1,
                         "cost": {"n_fp": 1, "mass": 5,
                                  "unblocks": 0, "threshold": 5},
                         "directive": directive})
    text = "\n".join(out)
    assert '@streq value  # TODO: not a remark"' in text  # arg intact
    assert text.count("# TODO: phase-1 rule(s) 920300") == 1
    rule_lines = [l for l in out
                  if l.startswith("SecRule") and not l.startswith("#")]
    assert len(rule_lines) == 1
    assert "920300 execute" not in rule_lines[0]
    # the exported form lints clean too
    from app import seclang
    assert seclang.lint_problems("# header\n" + text + "\n") == []


def test_export_route_serves_a_validated_conf(client_with_demo):
    """The route end-to-end: header records the validation, the served
    conf parses as SecLang and lints with zero problems."""
    from app import seclang

    client, pid = client_with_demo
    assert client.post(f"/p/{pid}/cluster/942190/label-value",
                       data={"value": "union select from users",
                             "label": "false-positive",
                             "note": "owner's search term",
                             "apply_matches": "true"},
                       follow_redirects=False).status_code == 303

    r = client.get(f"/p/{pid}/judgments/export")
    assert r.status_code == 200
    assert "# Validated: SecLang parse OK" in r.text
    assert "crs-linter" in r.text and ": 0 problem(s)" in r.text
    # the served text itself passes the same validation the header claims
    seclang.parse_entries(r.text)
    assert seclang.lint_problems(r.text) == []
