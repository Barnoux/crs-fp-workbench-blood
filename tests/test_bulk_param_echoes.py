"""P4, from the full-demo triage: 21 identical parameter-name verdicts on
one cluster, same note, one at a time. The payload hunt now offers a bulk
action — "Label all N parameter-name echoes…" — behind the same rules as
every broad action: no preselected verdict, justification required, the
preview is the whole batch's blast radius (UX 1.4), explicit judgments
preserved per name, and each created verdict stays individually
withdrawable. Also P6: the justification fields carry the KB FP-class
hint so real analysts get consistent vocabulary for free.
"""
import html as H

from app import analysis, db


def test_bulk_form_renders_when_echoes_exist(client_with_shared_demo):
    """920273 has 21 parameter-name echoes — the form appears with the
    count and the KB FP-class hint in the justification placeholder."""
    client, pid = client_with_shared_demo
    body = H.unescape(client.get(f"/p/{pid}/cluster/920273").text)
    assert "Label all 21 parameter-name echoes" in body
    assert "/label-param-echoes" in body
    # P6: the KB hint seeds the justification vocabulary
    assert "this rule's KB FP class: structural" in body


def test_bulk_form_hidden_without_echoes(client_with_shared_demo):
    """A cluster without parameter-name echoes (942450: one cookie value)
    does not offer the bulk action."""
    client, pid = client_with_shared_demo
    body = H.unescape(client.get(f"/p/{pid}/cluster/942450").text)
    assert "parameter-name echoes" not in body


def test_bulk_preview_is_the_batch_blast_radius(client_with_demo):
    client, pid = client_with_demo
    before = len(db.verdicts(pid))
    r = client.post(f"/p/{pid}/cluster/920273/label-param-echoes",
                    data={"label": "false-positive",
                          "note": "Drupal bracket names", "preview": "true"},
                    follow_redirects=False)
    assert r.status_code == 200
    assert "Would label" in r.text
    # preview mutates nothing
    assert len(db.verdicts(pid)) == before
    assert not [a for a in db.crs_alerts_iter(pid) if a["label"]]


def test_bulk_apply_creates_param_verdicts_and_fills(client_with_demo):
    """One action = one parameter-scoped verdict per echo, filling open
    matches under any rule — the triage's 21 POSTs. TP content elsewhere
    in the cluster is NOT touched (no blanket labeling)."""
    client, pid = client_with_demo
    r = client.post(f"/p/{pid}/cluster/920273/label-param-echoes",
                    data={"label": "false-positive",
                          "note": "Drupal bracket parameter name — structural"},
                    follow_redirects=False)
    assert r.status_code == 303

    names = [p["value"] for p in analysis.cluster_detail(pid, 920273)["payloads"]
             if p["is_param"]]
    assert len(names) == 21
    param_verdicts = [v for v in db.verdicts(pid) if v["kind"] == "param"]
    assert {v["value"] for v in param_verdicts} == set(names)

    # every echo's alerts are confirmed; the attack strings stay open
    d = analysis.cluster_detail(pid, 920273)
    for p in d["payloads"]:
        if p["is_param"]:
            assert "unreviewed" not in p["labels"], p["value"]
    attack = next(p for p in d["payloads"]
                  if p["value"] == "union select from users")
    assert attack["labels"].get("unreviewed") == 152


def test_bulk_requires_verdict_and_justification(client_with_demo):
    client, pid = client_with_demo
    r = client.post(f"/p/{pid}/cluster/920273/label-param-echoes",
                    data={"label": "", "note": ""}, follow_redirects=False)
    assert "verdict" in r.text.lower()
    r = client.post(f"/p/{pid}/cluster/920273/label-param-echoes",
                    data={"label": "false-positive", "note": ""},
                    follow_redirects=False)
    assert r.status_code == 400              # the action-error contract
    assert "justification" in r.text.lower()
    assert not [v for v in db.verdicts(pid) if v["kind"] == "param"]


def test_bulk_on_cluster_without_echoes_errors(client_with_demo):
    client, pid = client_with_demo
    r = client.post(f"/p/{pid}/cluster/942450/label-param-echoes",
                    data={"label": "false-positive", "note": "x"},
                    follow_redirects=False)
    assert r.status_code == 400
    assert "No parameter-name echoes" in H.unescape(r.text)
