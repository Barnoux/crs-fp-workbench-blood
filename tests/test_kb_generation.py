"""KB generation: mechanical rule facts come from the CRS source itself.

tools/generate_kb.py parses a CRS rules directory (the format is stable
SecRule directives) and emits app/kb_generated.py: rule id -> name, PL,
attack class, severity, phase, and the derived sibling family (same
attack class + same id prefix: 942430/942431/942432 are the threshold
siblings, 920272/920273/920274 the charset siblings). The curated
judgment knowledge in app/kb.py overlays it; curated facts win over
generated ones, and a curated entry for a rule the CRS no longer
contains is an error, not silence — the KB must not go stale unnoticed.
"""
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from tools.generate_kb import (extract_rules, sibling_families, generate_module,  # noqa: E402
                               main as generator_main)

MINI_RULES = """
# comment line
SecRule REQUEST_URI "@rx /x" \\
    "id:942430,phase:2,block,\\
    msg:'Restricted SQL Character Anomaly Detection (args): # of special characters exceeded (12)',\\
    severity:'CRITICAL',\\
    tag:'attack-sqli',\\
    tag:'paranoia-level/2'"

SecRule ARGS "@rx y" \\
    "id:942432,phase:2,\\
    msg:'Restricted SQL Character Anomaly Detection (args): # of special characters exceeded (2)',\\
    severity:'CRITICAL',\\
    tag:'attack-sqli',\\
    tag:'paranoia-level/4',\\
    ver:'OWASP_CRS/4.19.0'"

SecRule REQUEST_HEADERS "@rx z" \\
    "id:920300,phase:1,\\
    msg:'Request Missing an Accept Header',\\
    severity:'NOTICE',\\
    tag:'attack-protocol',\\
    tag:'paranoia-level/2'"
"""


def test_extract_and_siblings(tmp_path):
    d = tmp_path / "rules"
    d.mkdir()
    (d / "REQUEST-942-TEST.conf").write_text(MINI_RULES)
    (d / "util.py").write_text("ignored: not a .conf\n")
    rules = extract_rules(d)
    assert set(rules) == {942430, 942432, 920300}
    r = rules[942432]
    assert r["name"] == ("Restricted SQL Character Anomaly Detection (args): "
                        "# of special characters exceeded (2)")
    assert r["pl"] == 4 and r["attack_class"] == "attack-sqli"
    assert r["severity"] == "CRITICAL" and r["phase"] == 2

    fams = sibling_families(rules)
    assert 942430 in fams and 942432 in fams and 920300 in fams
    assert fams[942430] == [942432] and fams[942432] == [942430]
    assert fams[920300] == []          # alone in its prefix family


def test_generated_module_contains_the_facts(tmp_path):
    d = tmp_path / "rules"
    d.mkdir()
    (d / "REQUEST-942-TEST.conf").write_text(MINI_RULES)
    out = generate_module(extract_rules(d))
    assert "'Request Missing an Accept Header'" in out
    assert "942430" in out and "942432" in out
    # importable and well-formed
    ns: dict = {}
    exec(out, ns)
    assert ns["RULES"][942430]["pl"] == 2
    assert ns["RULES"][942430]["siblings"] == [942432]


def test_curated_kb_covers_live_crs_rules():
    """Drift check: every curated judgment entry names a rule the generated
    CRS facts contain. A curated entry for a retired CRS rule fails here,
    so the KB cannot silently go stale."""
    from app import kb
    generated = Path(kb.__file__).with_name("kb_generated.py")
    if not generated.exists():
        import pytest
        pytest.skip("kb_generated.py not built yet — run tools/generate_kb.py")
    from app import kb_generated
    live = set(kb_generated.RULES)
    missing = sorted(set(kb.CURATED) - live)
    assert not missing, (
        f"curated KB entries for rules absent from the generated CRS facts: {missing}. "
        "The CRS retired or renumbered them — update the curated knowledge or regenerate "
        "against the ruleset your logs actually ran."
    )


def _strings(value):
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for key, item in value.items():
            yield from _strings(key)
            yield from _strings(item)
    elif isinstance(value, (list, tuple)):
        for item in value:
            yield from _strings(item)


def test_curated_rule_references_are_live():
    """Sibling lists and prose may not send the analyst to retired rules."""
    from app import kb, kb_generated

    mentioned = set()
    for entry in kb.CURATED.values():
        mentioned.update(entry.get("siblings", []))
        for text in _strings(entry):
            mentioned.update(int(rid) for rid in re.findall(r"(?<!\d)(9\d{5})(?!\d)", text))
    missing = sorted(mentioned - set(kb_generated.RULES))
    assert not missing, f"curated knowledge references retired rules: {missing}"


def test_curated_pl_claims_match_generated_facts():
    from app import kb, kb_generated

    patterns = (r"(9\d{5})\s*\(PL(\d)", r"(9\d{5})\s+is the PL(\d)",
                r"(9\d{5})\s+at PL(\d)")
    wrong = []
    for entry in kb.CURATED.values():
        for text in _strings(entry):
            for pattern in patterns:
                for rid, claimed in re.findall(pattern, text):
                    fact = kb_generated.RULES.get(int(rid))
                    if fact is None:
                        continue  # the reference test reports retired ids
                    actual = fact["pl"]
                    if actual != int(claimed):
                        wrong.append((int(rid), int(claimed), actual))
    assert not wrong, f"curated PL claims contradict generated facts: {wrong}"

    # Regression for the multipart entries that once described Range requests.
    for rid in (920120, 920121):
        assert kb_generated.RULES[rid]["name"] in kb.CURATED[rid]["detects"]


def test_extract_includes_response_files_and_later_files_win(tmp_path):
    rules = tmp_path / "rules"
    rules.mkdir()
    (rules / "REQUEST-942-TEST.conf").write_text(MINI_RULES)
    (rules / "RESPONSE-942-TEST.conf").write_text("""
SecRule RESPONSE_BODY "@rx y" \\
    "id:942430,phase:4,msg:'Response wins',severity:'WARNING',\\
    tag:'attack-sqli',tag:'paranoia-level/4'"
SecRule RESPONSE_BODY "@rx z" \\
    "id:942499,phase:4,msg:'It\\'s escaped',severity:'NOTICE'"
""")

    facts = extract_rules(rules)

    assert facts[942430]["name"] == "Response wins"  # RESPONSE sorts after REQUEST
    assert facts[942499]["name"] == "It's escaped"


def test_generator_main_exit_codes_and_stdout(tmp_path, capsys):
    assert generator_main(["generate_kb.py"]) == 2
    capsys.readouterr()
    empty = tmp_path / "empty"
    empty.mkdir()
    assert generator_main(["generate_kb.py", str(empty)]) == 2
    capsys.readouterr()

    rules = tmp_path / "rules"
    rules.mkdir()
    (rules / "REQUEST-942-TEST.conf").write_text(MINI_RULES)
    assert generator_main(["generate_kb.py", "--stdout", str(rules)]) == 0
    assert "RULES: dict[int, dict]" in capsys.readouterr().out


def test_generator_main_write_mode_uses_generated_target(tmp_path, monkeypatch, capsys):
    rules = tmp_path / "rules"
    rules.mkdir()
    (rules / "REQUEST-942-TEST.conf").write_text(MINI_RULES)
    written = {}

    def fake_write_text(path, text, **kwargs):
        written["path"] = path
        written["text"] = text
        return len(text)

    monkeypatch.setattr(Path, "write_text", fake_write_text)
    assert generator_main(["generate_kb.py", str(rules)]) == 0
    assert written["path"] == Path(__file__).resolve().parents[1] / "app" / "kb_generated.py"
    assert "RULES: dict[int, dict]" in written["text"]
    assert "rules ->" in capsys.readouterr().out


def test_feeders_map_names_rules_the_generated_layer_knows():
    """kb.FEEDERS is hand-curated — every feeder and dependent it names
    must exist in the generated facts. A rule the current CRS source
    doesn't contain would be a typo or a chain gone stale (e.g. the
    http:bl family, dropped after CRS 3.3.x, must not be listed)."""
    from app import kb, kb_generated

    for feeder, dependents in kb.FEEDERS.items():
        assert feeder in kb_generated.RULES, feeder
        for d in dependents:
            assert d in kb_generated.RULES, d


# ---------------------------------- the SecLang AST extraction layer

# The constructs the legacy regex extractor got wrong or missed, proven
# fixed by an equivalence run over the entire CRS rules directory: the
# AST reads multi-tag rules, multi-line escaped msgs (the CRS 980170
# correlation report shape), SecAction rules, and unquoted tags.

MULTI_TAG_RULE = """\
SecRule ARGS "@rx x" \
    "id:934100,phase:2,block,\
    msg:'Node.js Injection Attack 1/2',\
    tag:'attack-rce',\
    tag:'attack-injection-generic',\
    tag:'paranoia-level/1',\
    ver:'OWASP_CRS/4.33.0-dev'"
"""

# The CRS 980170 shape: a SecAction whose msg spans lines via escaped
# newlines inside the quotes — the legacy regex silently degraded this
# to "Rule 980170"; the AST extraction reads it whole.
MULTILINE_MSG_SECACTION = """\
SecAction \
    "id:980170,\
    phase:5,\
    pass,\
    t:none,\
    noauditlog,\
    msg:'Anomaly Scores: \
(Inbound Scores: blocking=%{tx.blocking_inbound_anomaly_score}, threshold=%{tx.inbound_anomaly_score_threshold}) - \
(SQLI=%{tx.sql_injection_score}, XSS=%{tx.xss_score})',\
    tag:'reporting',\
    tag:'OWASP_CRS',\
    ver:'OWASP_CRS/4.33.0-dev'"
"""


def _extract(conf_text, tmp_path):
    d = tmp_path / "rules"
    d.mkdir(exist_ok=True)
    (d / "REQUEST-999-TEST.conf").write_text(conf_text)
    return extract_rules(d)


def test_first_attack_tag_wins_over_grouping_tags(tmp_path):
    """CRS lists the specific class (attack-rce) before cross-cutting
    groupings (attack-injection-generic); the KB keeps the specific one —
    sibling families (same prefix + attack class) must not churn."""
    rules = _extract(MULTI_TAG_RULE, tmp_path)
    assert rules[934100]["attack_class"] == "attack-rce"
    assert rules[934100]["pl"] == 1
    assert rules[934100]["name"] == "Node.js Injection Attack 1/2"
    assert rules[934100]["phase"] == 2
    assert rules[934100]["severity"] is None      # this rule has none


def test_multiline_escaped_msg_is_read_not_degraded(tmp_path):
    """The 980170 correlation report's multi-line msg is the legacy
    extractor's silent failure: it shipped as 'Rule 980170'. The AST
    reads the real name, escapes and all."""
    rules = _extract(MULTILINE_MSG_SECACTION, tmp_path)
    name = rules[980170]["name"]
    assert name.startswith("Anomaly Scores:")
    assert "(Inbound Scores" in name
    assert "(SQLI=%{tx.sql_injection_score}" in name
    assert rules[980170]["phase"] == 5
    assert rules[980170]["ver"] == "OWASP_CRS/4.33.0-dev"


def test_unquoted_tags_are_read(tmp_path):
    """Unquoted tag values (tag:paranoia-level/2) are legal SecLang the
    legacy quoted-only regex missed."""
    conf = ('SecRule ARGS "@rx x" "id:1,phase:2,pass,'
            'tag:paranoia-level/2,tag:attack-protocol"')
    rules = _extract(conf, tmp_path)
    assert rules[1]["pl"] == 2
    assert rules[1]["attack_class"] == "attack-protocol"
