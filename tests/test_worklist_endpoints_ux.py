"""The by-endpoint worklist as a decision queue (UX redesign).

The lens answers 'what needs my judgment next?' — so the row leads with
the verb (review N blocked / judge N open / done), the judgment progress
is a shape (a stacked FP/TP/open bar WITH text counts — never
color-only), the queue can be scoped with status chips (server-side,
no JS), and the blind-spot banner counts instead of duplicating the
rows the table already shows first.

The bundled demo is attack traffic: every alerting request was blocked,
so its queue is ALL blind spots — the 'review N blocked' verb is tested
there. The 'judge N open' and 'done' verbs need unblocked or labeled
traffic, so they are tested on small purpose-built projects.
"""

from fastapi.testclient import TestClient

from app import db
from app.main import app
from app.parsers import AccessRecord, AlertRecord


def _seed(project_cleanup, requests_extra=(), alerts_extra=()):
    """A tiny project: u1 blocked+unreviewed (blind spot), u2 unblocked
    +unreviewed (open judgment), on two endpoint tuples."""
    db.init_db()
    pid = db.create_project("wl-verbs", {})
    project_cleanup.append(pid)
    rows = (
        # uid, rule, uri, score_in
        ("u1", 942460, "/api/ciphers/00000000-0000-0000-0000-000000000001", 5),
        ("u2", 942460, "/search/node", 0),
    )
    requests = [AccessRecord(unique_id=uid, client_ip="9.9.9.9",
                             ts="2026-01-01 00:00:00", method="POST", uri=uri,
                             protocol="HTTP/2.0", status=200, score_in=score)
                for uid, _, uri, score in rows]
    alerts = [AlertRecord(unique_id=uid, rule_id=rid, msg="m", severity="critical",
                          uri=uri, target="ARGS:x", matched_value="a",
                          full_value="alpha", data="d", pl=3,
                          attack_class="attack-sqli")
              for uid, rid, uri, _ in rows]
    db.insert_dataset(pid, requests + list(requests_extra),
                      alerts + list(alerts_extra))
    return TestClient(app), pid


def test_rows_lead_with_the_action_verb(client_with_shared_demo):
    """The first column is the decision: blind spots say what to do and
    link to the evidence — the demo queue is all blind spots, so this is
    where the verb-as-link is pinned."""
    client, pid = client_with_shared_demo

    r = client.get(f"/p/{pid}?lens=endpoints")
    assert r.status_code == 200
    assert "review" in r.text
    assert 'class="badge l-blocked"' in r.text
    # the verb cell is the link (an anchor, not just text)
    i = r.text.find('class="badge l-blocked"')
    assert 'href="/p/' in r.text[i - 200:i + 200]


def test_open_row_says_judge_and_links_to_the_labeling(project_cleanup):
    """An unblocked tuple with unreviewed alerts owes a judgment — the
    verb says how much is open and links to where the labeling lives."""
    client, pid = _seed(project_cleanup)

    r = client.get(f"/p/{pid}?lens=endpoints&show=all")
    assert r.status_code == 200
    assert "judge" in r.text
    assert 'class="badge l-unrev"' in r.text
    i = r.text.find('class="badge l-unrev"')
    assert 'href="/p/' in r.text[i - 200:i + 200]

    # once judged, the same row says done, muted, no link owed
    assert client.post(f"/p/{pid}/req/u2/label-group",
                       data={"rule_id": "942460", "target": "ARGS:x",
                             "matched_value": "a", "full_value": "alpha",
                             "label": "false-positive", "note": "noise"},
                       follow_redirects=False).status_code == 303
    r = client.get(f"/p/{pid}?lens=endpoints&show=all")
    assert 'class="badge l-unrev"' not in r.text
    i = r.text.find("done</span>")
    assert i > -1 and 'v-green' in r.text[i - 120:i]


def test_judgment_progress_is_a_shape_with_counts(client_with_shared_demo):
    """Each row carries a stacked FP/TP/open bar — the same grammar as
    the overview chart — with the counts as text beside it, so the
    progress is scannable and never color-only."""
    client, pid = client_with_shared_demo

    r = client.get(f"/p/{pid}?lens=endpoints")
    assert r.status_code == 200
    assert '<div class="jp"' in r.text          # the bar
    assert 'class="jp-seg' in r.text            # its segments
    # the counts ride along as text (and in the bar's label)
    assert "open" in r.text
    assert 'aria-label' in r.text


def test_status_chips_scope_the_queue(client_with_shared_demo):
    """All / Blind spots / Needs judgment / Done — server-side links, so
    the queue answers 'what needs me' directly, without JavaScript."""
    client, pid = client_with_shared_demo

    r = client.get(f"/p/{pid}?lens=endpoints")
    assert 'status=blind' in r.text             # the chips render as links
    assert 'status=open' in r.text
    assert 'status=done' in r.text

    # blind only: no work rows in the queue
    r = client.get(f"/p/{pid}?lens=endpoints&status=blind")
    assert r.status_code == 200
    assert 'class="badge l-unrev"' not in r.text

    # an unknown status falls back to all rows, never an error page
    r = client.get(f"/p/{pid}?lens=endpoints&status=bogus")
    assert r.status_code == 200
    assert 'class="badge l-unrev"' in r.text or 'class="badge l-blocked"' in r.text


def test_banner_counts_instead_of_duplicating_the_queue(
        client_with_shared_demo):
    """The blind-spot banner is a one-line count — the table below is the
    queue, and it already sorts blind spots first. No duplicated URI
    list, no second set of links to maintain."""
    client, pid = client_with_shared_demo

    r = client.get(f"/p/{pid}?lens=endpoints")
    assert r.status_code == 200
    assert "blind-spot tuples" in r.text
    # the banner carries no anchor — the rows carry the links
    i = r.text.find('class="warn"')
    banner = r.text[i:r.text.find("</div>", i)]
    assert "<a " not in banner


def _row_for(page_text, *needles):
    """The row (as text) that contains every needle — several tuples can
    share a target, so identify rows by endpoint AND target."""
    for chunk in page_text.split("<tr>")[1:]:
        row = chunk[:chunk.find("</tr>")]
        if all(n in row for n in needles):
            return row
    raise AssertionError(f"no table row contains {needles}")


def test_fully_judged_tuple_notes_open_alerts_elsewhere(project_cleanup):
    """A tuple's own alerts are all judged, but its blocked requests still
    carry unreviewed alerts from OTHER rules (the row-7 case): the row's
    verb is its own state (done), and a note links to the open evidence —
    the verb no longer claims work this row cannot clear, and the note
    does not let the request-level blind spot vanish either."""
    client, pid = _seed(project_cleanup, (
        AccessRecord(unique_id="u4", client_ip="9.9.9.9",
                     ts="2026-01-01 00:00:00", method="POST",
                     uri="/api/ciphers/00000000-0000-0000-0000-000000000001",
                     protocol="HTTP/2.0", status=200, score_in=5),
    ), (
        # u4 fires BOTH rules: the tuple's own 942460 × ARGS:x alert, and
        # an unreviewed 920273 on another target — so once the tuple is
        # fully judged, u4 is still a blocked request with open alerts
        # from another rule (the row-7 shape)
        AlertRecord(unique_id="u4", rule_id=942460, msg="m", severity="critical",
                    uri="/api/ciphers/00000000-0000-0000-0000-000000000001",
                    target="ARGS:x", matched_value="a", full_value="alpha",
                    data="d", pl=3, attack_class="attack-sqli"),
        AlertRecord(unique_id="u4", rule_id=920273, msg="m", severity="warning",
                    uri="/api/ciphers/00000000-0000-0000-0000-000000000001",
                    target="ARGS:fields[]", matched_value="x", full_value="xx",
                    data="d", pl=3, attack_class="attack-rce"),
    ))

    # judge the 942460 × ARGS:x tuple fully (u1 blocked, u4 blocked too —
    # both carry the tuple's alerts)
    for uid in ("u1", "u4"):
        assert client.post(f"/p/{pid}/req/{uid}/label-group",
                           data={"rule_id": "942460", "target": "ARGS:x",
                                 "matched_value": "a", "full_value": "alpha",
                                 "label": "false-positive", "note": "session noise"},
                           follow_redirects=False).status_code == 303

    r = client.get(f"/p/{pid}?lens=endpoints&show=all")
    assert r.status_code == 200
    row = _row_for(r.text, "ARGS:x", "/api/ciphers/{id}")  # the tuple's row
    # the verb is the tuple's own state: done, not a blind-spot review
    assert "done" in row
    assert 'badge l-blocked' not in row
    # the note keeps the request-level blind spot visible, linked
    assert "open alerts from other rules" in row
    assert f"/p/{pid}/req/u4" in row
    # the other rule's tuple is where that work lives: still owed
    row2 = _row_for(r.text, "ARGS:fields[]", "/api/ciphers/{id}")
    assert "review" in row2 and 'badge l-blocked' in row2


def test_blocked_tp_row_says_the_waf_stopped_real_attacks(
        project_cleanup):
    """A fully-judged tuple whose requests were blocked as true attacks
    is the WAF working — the verb says so, muted, no action owed. All
    three fixture alerts collapse into ONE (endpoint pattern, target)
    tuple, so all of them must be judged for the tuple to be done."""
    client, pid = _seed(project_cleanup, (
        AccessRecord(unique_id="u3", client_ip="9.9.9.9",
                     ts="2026-01-01 00:00:00", method="POST",
                     uri="/api/ciphers/00000000-0000-0000-0000-000000000002",
                     protocol="HTTP/2.0", status=200, score_in=5),
    ), (
        AlertRecord(unique_id="u3", rule_id=942431, msg="m", severity="critical",
                    uri="/api/ciphers/00000000-0000-0000-0000-000000000002",
                    target="ARGS:x", matched_value="a", full_value="alpha",
                    data="d", pl=3, attack_class="attack-sqli"),
    ))

    # label every alert on the blocked tuple true-positive
    for uid, rule in (("u1", 942460), ("u3", 942431)):
        assert client.post(f"/p/{pid}/req/{uid}/label-group",
                           data={"rule_id": str(rule), "target": "ARGS:x",
                                 "matched_value": "a", "full_value": "alpha",
                                 "label": "true-positive", "note": "real probe"},
                           follow_redirects=False).status_code == 303

    r = client.get(f"/p/{pid}?lens=endpoints&show=all")
    assert r.status_code == 200
    assert "WAF stopped real attacks" in r.text
    # the unblocked tuple is still owed its judgment — the queue keeps it
    assert 'class="badge l-unrev"' in r.text
