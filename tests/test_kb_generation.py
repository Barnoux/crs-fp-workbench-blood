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
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from tools.generate_kb import extract_rules, sibling_families, generate_module  # noqa: E402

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
