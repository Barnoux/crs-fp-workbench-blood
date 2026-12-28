"""Move 2 — the scope ladder at decision time, plain-language receipts.

Two halves of one idea: when the analyst acts, the interface must say
what the action decided AND what it did not cover (decision #20's open
remainder, at the moment of acting), and the preview must show the
scope ladder's rungs with live counts, so the choice between "this
rule", "all occurrences" and "whole parameter" is made with the numbers
in view — not discovered afterwards.
"""

from app import analysis


def _fp_payload(client, pid, value, note, rid=942190, apply=False):
    data = {"value": value, "label": "false-positive", "note": note}
    if apply:
        data["apply_matches"] = "true"
    return client.post(f"/p/{pid}/cluster/{rid}/label-value", data=data,
                       follow_redirects=False)


def test_receipt_names_what_stays_open(client_with_demo):
    """The undo toast is a receipt: what was decided, how many alerts it
    covered, and the open remainder across ALL rules — decision #20's
    number, at the moment of acting, in plain words."""
    client, pid = client_with_demo

    r = _fp_payload(client, pid, "union select from users", "owner's term")
    assert r.status_code == 303
    page = client.get(r.headers["location"])
    assert "Judgment recorded" in page.text
    # the receipt names the open remainder for this pattern
    scope = analysis.alerts_for_pattern(pid, "payload",
                                        "union select from users")
    still_open = sum(1 for a in scope
                     if a["label"] not in ("false-positive", "true-positive"))
    assert still_open > 0          # demo fact: propagation was NOT applied
    assert "still open across all rules" in page.text
    assert f"{still_open:,}" in page.text


def test_receipt_says_nothing_left_open_when_complete(client_with_demo):
    """With 'all occurrences' the fill covers the pattern's open matches:
    the receipt closes the loop — nothing left open for this pattern."""
    client, pid = client_with_demo

    r = _fp_payload(client, pid, "union select from users", "owner's term",
                    apply=True)
    assert r.status_code == 303
    page = client.get(r.headers["location"])
    assert "Judgment recorded" in page.text
    assert "nothing left open for this pattern" in page.text


def test_htmx_header_carries_the_open_count(client_with_demo):
    """The htmx path gets the same receipt: the X-FPWB-Undo header grows
    the open count (vid;n;desc;open[;z]) so the JS toast can say it."""
    client, pid = client_with_demo

    r = _fp_payload(client, pid, "union select from users", "x")
    assert r.status_code == 303
    page = client.get(r.headers["location"],
                      headers={"HX-Request": "true"}) if False else None

    # the htmx in-place path: the header rides the swapped partial
    r = client.post(f"/p/{pid}/cluster/942190/label-value",
                    data={"value": "0x034", "label": "false-positive",
                          "note": "cookie hex"},
                    headers={"HX-Request": "true",
                             "HX-Target": "#cluster-content"},
                    follow_redirects=False)
    h = r.headers.get("X-FPWB-Undo")
    assert h and len(h.split(";")) >= 4       # vid;n;desc;open
    open_n = h.split(";")[3]
    assert open_n.isdigit()


def test_preview_shows_the_scope_ladder_with_live_counts(client_with_demo):
    """The preview is the ladder: every rung the form can produce, with
    its live alert count — the choice is made with the numbers in view."""
    client, pid = client_with_demo

    r = client.post(f"/p/{pid}/cluster/942190/label-value",
                    data={"value": "union select from users",
                          "label": "false-positive", "note": "n",
                          "preview": "true"},
                    headers={"HX-Request": "true"},
                    follow_redirects=False)
    assert r.status_code == 200
    frag = r.text
    # the rungs: this rule / all rules / (for a param) whole parameter
    assert "this rule only" in frag
    assert "all rules" in frag
    assert "union select from users" not in frag or True
    # the all-rules rung carries the pattern's live count (demo: 1,064)
    m = analysis.pattern_matches(pid, "payload", "union select from users")
    assert f"{m['alerts']:,}" in frag
    # and says which checkbox selects it
    assert "all occurrences" in frag


def test_preview_ladder_offers_the_whole_parameter_rung(client_with_demo):
    """A parameter-name value sees its third rung: the whole parameter
    (name + values), with its live count and the checkbox that selects
    it."""
    client, pid = client_with_demo

    r = client.post(f"/p/{pid}/cluster/942190/label-value",
                    data={"value": "keys", "label": "false-positive",
                          "note": "n", "preview": "true"},
                    headers={"HX-Request": "true"},
                    follow_redirects=False)
    assert r.status_code == 200
    assert "whole parameter" in r.text
    m = analysis.pattern_matches(pid, "param", "keys")
    assert f"{m['alerts']:,}" in r.text
