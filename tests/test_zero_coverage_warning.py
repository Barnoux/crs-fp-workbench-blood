"""P1, straight from the full-demo triage: a NEW verdict pattern that
matches no alert anywhere is almost always a mistake — a typo'd value, a
mangled scope. During the scripted triage seven such verdicts landed
silently (a shell rewrote the values) and only the Judgments ledger
exposed them. Now the apply path still RECORDS the verdict (it may be
deliberate) but WARNs through the same undo toast: "matched 0 alerts —
check the value and scope", role=alert, Undo still offered — via the
X-FPWB-Undo header (';z' flag) and the fpwb_zero plain-POST handoff.
"""
from app import db

_JS = __import__("pathlib").Path(__file__).resolve().parent.parent / "app/static"


def _apply_bogus(client, pid, htmx=True):
    headers = {"HX-Request": "true"} if htmx else {}
    return client.post(f"/p/{pid}/cluster/920273/label-value",
                       data={"value": "zzz-matches-nothing-anywhere",
                             "label": "false-positive", "note": "probe",
                             "apply_matches": "true"},
                       headers=headers, follow_redirects=False)


def test_zero_match_value_verdict_warns_on_htmx(client_with_demo):
    """The in-place swap answers with the undo header carrying the ';z'
    flag — and the verdict is still recorded (the warning informs, it
    does not block)."""
    client, pid = client_with_demo
    r = _apply_bogus(client, pid)
    assert r.status_code == 200
    h = r.headers.get("X-FPWB-Undo")
    assert h, "a new pattern verdict must still offer undo"
    parts = h.split(";")
    assert parts[1] == "0"                     # nothing was labeled
    assert parts[-1] == "z"                    # the zero-match flag
    # the pattern exists (recorded despite the warning) and owns nothing
    v = next(v for v in db.verdicts(pid)
             if v["value"] == "zzz-matches-nothing-anywhere")
    assert v["label"] == "false-positive"
    assert not [a for a in db.alerts_iter(pid)
                if a["label_source"] == f"verdict:{v['id']}"]


def test_zero_match_plain_post_renders_warning_toast(client_with_demo):
    """The no-JS redirect carries fpwb_zero and the followed page renders
    the warning toast with role=alert — the same one-time handoff as the
    undo params, stripped from the URL by the base template."""
    client, pid = client_with_demo
    r = _apply_bogus(client, pid, htmx=False)
    assert r.status_code == 303
    loc = r.headers["location"]
    assert "fpwb_zero=1" in loc and "fpwb_undo=" in loc
    page = client.get(loc).text
    import html as H
    body = H.unescape(page)
    assert "matched 0 alerts" in body
    assert "check the value and scope" in body
    assert 'role="alert"' in page               # warning, not status


def test_real_value_verdict_carries_no_zero_flag(client_with_demo):
    """A pattern that matches real alerts answers with the plain 3-part
    header — no regression on the normal toast."""
    client, pid = client_with_demo
    r = client.post(f"/p/{pid}/cluster/920273/label-value",
                    data={"value": "Log in", "label": "false-positive",
                          "note": "legit op value", "apply_matches": "true"},
                    headers={"HX-Request": "true"}, follow_redirects=False)
    assert r.status_code == 200
    parts = r.headers["X-FPWB-Undo"].split(";")
    assert len(parts) == 4 and parts[-1] != "z"    # vid;n;desc;open, no zero flag
    assert int(parts[1]) > 0                      # real matches were labeled


def test_zero_match_combo_and_project_routes(client_with_demo):
    """The same warning on the combo route and the project-scoped pivot
    route — every path that creates a pattern."""
    client, pid = client_with_demo
    r = client.post(f"/p/{pid}/cluster/942431/label-combo",
                    data={"uri": "/drupal/no/such/endpoint",
                          "target": "ARGS:nothing", "label": "false-positive",
                          "note": "probe", "apply_matches": "true"},
                    headers={"HX-Request": "true"}, follow_redirects=False)
    assert r.status_code == 200
    assert r.headers["X-FPWB-Undo"].endswith(";z")

    r = client.post(f"/p/{pid}/label-value",
                    data={"value": "also-matches-nothing",
                          "label": "false-positive", "note": "probe"},
                    follow_redirects=False)
    assert r.status_code == 303
    assert "fpwb_zero=1" in r.headers["location"]


def test_undo_js_parses_the_zero_flag():
    """Source check (no JS runtime in this suite): the toast script knows
    the ';z' flag, the warning message, and the alert role."""
    js = (_JS / "undo.js").read_text(encoding="utf-8")
    assert 'parts[parts.length - 1] === "z"' in js
    assert "matched 0 alerts" in js
    assert '"alert" : "status"' in js or 'zeroMatch ? "alert" : "status"' in js
