"""P3, from the full-demo triage: 921180's payload values are
TX:paramcounter_ARGS_NAMES:<name> — repetition counters ABOUT parameters,
rendered as opaque strings with "no parameter evidence". The hunt now
relates a counter to its parameter ("pollution counter for parameter
`fields[]`") and, when the analyst already holds a parameter verdict on
that name, offers it as the counter's obvious judgment with one click —
the counter alert is that parameter's repetition, nothing else.
"""
import html as H

from app import analysis, db


def test_tx_rows_know_their_parameter(pid):
    d = analysis.cluster_detail(pid, 921180)
    tx = next(p for p in d["payloads"]
              if p["value"] == "TX:paramcounter_ARGS_NAMES:fields[]")
    assert tx["tx_param"] == "fields[]"
    plain = next(p for p in d["payloads"]
                 if p["value"] == "TX:paramcounter_ARGS_NAMES:keys")
    assert plain["tx_param"] == "keys"
    # a non-counter value has no tx_param
    other = analysis.cluster_detail(pid, 942431)["payloads"][0]
    assert other["tx_param"] is None


def test_counter_row_relates_and_offers_the_param_verdict(client_with_demo):
    """The Parameter cell names the parameter; once a param verdict on it
    exists, the judgment cell offers 'same as fields[]: FP' — posting it
    applies that judgment to the counter pattern, filling open matches."""
    client, pid = client_with_demo
    body = H.unescape(client.get(f"/p/{pid}/cluster/921180").text)
    assert "pollution counter for parameter" in body
    assert "same as fields[]" not in body          # no param verdict yet

    # the analyst judges fields[] on its own cluster (as in the triage)
    r = client.post(f"/p/{pid}/cluster/920273/label-value",
                    data={"value": "fields[]", "label": "false-positive",
                          "note": "Drupal bracket parameter name — structural",
                          "apply_matches": "true", "as_param": "true"},
                    follow_redirects=False)
    assert r.status_code == 303

    body = H.unescape(client.get(f"/p/{pid}/cluster/921180").text)
    assert "same as fields[]: FP" in body

    # the one-click: apply the param verdict's label + note to the counter
    r = client.post(f"/p/{pid}/cluster/921180/label-value",
                    data={"value": "TX:paramcounter_ARGS_NAMES:fields[]",
                          "label": "false-positive",
                          "note": "Drupal bracket parameter name — structural",
                          "apply_matches": "true"},
                    follow_redirects=False)
    assert r.status_code == 303
    tx = next(p for p in analysis.cluster_detail(pid, 921180)["payloads"]
              if p["value"] == "TX:paramcounter_ARGS_NAMES:fields[]")
    assert tx["labels"].get("false-positive") == 665
    assert tx["verdict"] is not None
    # the one-click's labels are owned by the new pattern, not the param's
    owned = [a for a in db.alerts_iter(pid)
             if a["label_source"] == f"verdict:{tx['verdict']['id']}"]
    assert len(owned) == 665
