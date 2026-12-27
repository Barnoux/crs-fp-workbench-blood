"""P2, straight from the full-demo triage: REQUEST_BODY evidence was an
orphan. Body-target payload rows answered "no parameter evidence" while
the workbench reconstructs their parameters, and a param verdict (ARGS:/
ARGS_NAMES: scope) never reached the body alerts with no hint about the
move that does cover them. Now:
- payload-hunt body values say "request body — parameters inside: …";
- a (endpoint, REQUEST_BODY) combo row with a live param verdict on a
  parameter inside its body — and open alerts — states that the verdict
  doesn't reach body alerts and points at the combo label.
"""
import html as H

from app import analysis


def _detail_920273(pid):
    return analysis.cluster_detail(pid, 920273)


def test_payload_rows_carry_body_params(pid):
    """A body-string value knows the parameters inside it; an ARGS value
    still reports the parameter that carries it."""
    d = _detail_920273(pid)
    body_row = next(p for p in d["payloads"]
                    if p["value"].startswith("fields[]=node/8/title"))
    assert "fields[]" in body_row["body_params"]
    assert "entities[]" in body_row["body_params"]
    args_row = next(p for p in d["payloads"]
                    if p["value"] == "node/8/title/en/full")
    assert args_row["body_params"] == []            # ARGS target, not body
    assert args_row["params"] == ["fields[]"]


def test_cluster_page_renders_body_params(client_with_shared_demo):
    client, pid = client_with_shared_demo
    body = H.unescape(client.get(f"/p/{pid}/cluster/920273").text)
    assert "request body — parameters inside:" in body
    # never the orphan text on a row that carries body parameters
    assert "no parameter evidence" not in body


def test_combo_body_params_and_coverage(pid):
    """The (quickedit/metadata, REQUEST_BODY) combo lists the parameters
    inside its bodies; with no param verdicts live, none are 'covered'."""
    d = _detail_920273(pid)
    combo = next(c for c in d["combos"]
                 if c["uri"] == "/drupal/index.php/quickedit/metadata"
                 and c["target"] == "REQUEST_BODY")
    assert "fields[]" in combo["body_params"]
    assert "entities[]" in combo["body_params"]
    assert combo["covered_body_params"] == []       # session demo: no verdicts


def test_param_verdict_hint_on_body_combo(client_with_demo):
    """The triage dead end, end to end: FP the fields[] parameter — the
    metadata body combo still shows open alerts, and now says why the
    param verdict doesn't cover them and which action does. Once the
    combo itself is labeled, the hint stands down."""
    client, pid = client_with_demo
    # the Parameter cell's guidance tooltip is always there; the actionable
    # HINT (which names the combo label as the move) appears only with a
    # live param verdict on a parameter inside the body
    r = client.get(f"/p/{pid}/cluster/920273")
    assert "label this combo to cover them" not in H.unescape(r.text)

    r = client.post(f"/p/{pid}/cluster/920273/label-value",
                    data={"value": "fields[]", "label": "false-positive",
                          "note": "Drupal bracket parameter name — structural",
                          "apply_matches": "true", "as_param": "true"},
                    follow_redirects=False)
    assert r.status_code == 303
    body = H.unescape(client.get(f"/p/{pid}/cluster/920273").text)
    assert "your param verdict on" in body
    assert "fields[]" in body
    assert "doesn't reach body alerts — label this combo to cover them" in body

    # label the (endpoint, REQUEST_BODY) combo — the move the hint proposes —
    # and the hint stands down (no open alerts left to point at)
    r = client.post(f"/p/{pid}/cluster/920273/label-combo",
                    data={"uri": "/drupal/index.php/quickedit/metadata",
                          "target": "REQUEST_BODY", "label": "false-positive",
                          "note": "legit quickedit metadata body",
                          "apply_matches": "true"},
                    follow_redirects=False)
    assert r.status_code == 303
    body = H.unescape(client.get(f"/p/{pid}/cluster/920273").text)
    assert "label this combo to cover them" not in body
