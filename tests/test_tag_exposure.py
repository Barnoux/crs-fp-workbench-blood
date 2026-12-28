"""#5 — tag-based exclusion scope, costed honestly.

The WordPress file's signature move is the tag removal
(`ctl:ruleRemoveTargetByTag=OWASP_CRS;ARGS:content`): it disarms EVERY
rule carrying the tag on that scope — not just the rules that fired.
The honest decision number is the UNOBSERVED exposure: the rules the tag
covers that never fired on this traffic, which a tag line would also
disarm.

Two surfaces, one helper:
- kb.rules_with_tag — which rules carry a tag, from the KB's existing
  mechanical facts (OWASP_CRS = every generated rule, true for CRS
  rules; an attack-* tag = the rule's attack_class; anything else is
  answered None, never guessed);
- the count attached where a tag scope is evaluated or proposed: the
  sandbox's bytag cards, and the candidates lens's tag alternative for
  candidates covering many rules.
"""

from app import kb


def test_rules_with_tag_from_existing_kb_facts():
    """OWASP_CRS is every generated rule; an attack-* tag matches the
    rule's attack class; other tags are honestly unknown (None), never
    guessed — counting them wrong would understate the exposure."""
    all_crs = kb.rules_with_tag("OWASP_CRS")
    assert all_crs and 942100 in all_crs and 920273 in all_crs
    sqli = kb.rules_with_tag("attack-sqli")
    assert 942100 in sqli
    assert 920273 not in sqli           # attack-protocol, not sqli
    assert kb.rules_with_tag("paranoia-level-1") is None
    assert kb.rules_with_tag("language-php") is None


def test_sandbox_bytag_card_names_the_unobserved_exposure(project_cleanup):
    """Pasting a WP-style tag removal shows the full blast radius: the
    tag covers every CRS rule, one fired here, and the rest would also be
    disarmed on this scope with zero observed alerts."""
    from fastapi.testclient import TestClient
    from app import db, condition_eval
    from app.main import app
    from app.parsers import AccessRecord, AlertRecord

    db.init_db()
    pid = db.create_project("tag-exposure", {})
    project_cleanup.append(pid)
    db.insert_dataset(pid, [
        AccessRecord(unique_id="u1", client_ip="9.9.9.9",
                     ts="2026-01-01 00:00:00", method="POST",
                     uri="/wp-comments-post.php", protocol="HTTP/2.0",
                     status=200, score_in=5)],
        [AlertRecord(unique_id="u1", rule_id=942100, msg="m",
                     severity="critical", uri="/wp-comments-post.php",
                     target="ARGS:content", matched_value="a",
                     full_value="hello", data="d", pl=3,
                     attack_class="attack-sqli")])

    paste = ('SecRule REQUEST_FILENAME "@endsWith /wp-comments-post.php" '
             '"id:9507120,phase:1,pass,nolog,'
             'ctl:ruleRemoveTargetByTag=OWASP_CRS;ARGS:content"')
    report = condition_eval.evaluate(pid, condition_eval.parse_rules(paste))
    card = report["cards"][0]
    expo = card["tag_exposure"]
    assert len(expo) == 1 and expo[0]["tag"] == "OWASP_CRS"
    total = len(kb.rules_with_tag("OWASP_CRS"))
    assert expo[0]["total"] == total
    assert expo[0]["observed"] == 1          # only 942100 fired here
    assert expo[0]["extra"] == total - 1     # the unobserved exposure

    # the route renders the number, not just the card
    r = TestClient(app).post(f"/p/{pid}/sandbox", data={"conf": paste})
    assert f"{total - 1:,} unobserved" in r.text.replace("\n", " ")


def test_candidates_lens_offers_the_tag_alternative(client_with_demo):
    """A candidate covering many rules gets its tag alternative costed:
    the per-rule list disarms what fired; the OWASP_CRS tag line would
    also disarm every other CRS rule on that scope — unobserved, and
    that is the number that decides how narrow to write it."""
    client, pid = client_with_demo
    from app import analysis, kb

    assert client.post(f"/p/{pid}/cluster/942190/label-value",
                       data={"value": "union select from users",
                             "label": "false-positive",
                             "note": "owner's search term",
                             "apply_matches": "true"},
                       follow_redirects=False).status_code == 303

    row = next(c for c in analysis.exclusion_candidates(pid)["rows"]
               if c["identity"] == "union select from users")
    alt = row["tag_alt"]
    assert alt["tag"] == "OWASP_CRS"
    total = len(kb.rules_with_tag("OWASP_CRS"))
    assert alt["observed"] == row["n_rules"] == 7   # the demo facts
    assert alt["extra"] == total - 7
    # the lens renders the number where the decision is made
    r = client.get(f"/p/{pid}/judgments", params={"lens": "candidates"})
    assert f"+{total - 7:,} unobserved" in r.text.replace("\n", " ")


def test_small_candidates_get_no_tag_alternative(client_with_demo):
    """A candidate covering a handful of rules gets no tag nudge — the
    per-rule list is already the right width."""
    client, pid = client_with_demo
    from app import analysis

    assert client.post(f"/p/{pid}/cluster/942450/label-value",
                       data={"value": "0x034", "label": "false-positive",
                             "note": "one rule only",
                             "apply_matches": "true"},
                       follow_redirects=False).status_code == 303

    row = next(c for c in analysis.exclusion_candidates(pid)["rows"]
               if c["identity"] == "0x034")
    assert row["n_rules"] == 1
    assert "tag_alt" not in row or row["tag_alt"] is None
