"""tools/verify_rule_independence.py — the rule-independence scanner.

The chain-child attribution is the subtle part: ModSecurity chains carry
the id on the parent only, and the chain action can sit anywhere in the
parent's action list ('chain, skipAfter:...'). These tests pin that.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from tools.verify_rule_independence import (classify, scan_dir, is_setup,  # noqa: E402
                                            main as verifier_main)


def _rules(tmp_path, text, name="REQUEST-942-TEST.conf"):
    d = tmp_path / "rules"
    d.mkdir(parents=True, exist_ok=True)
    (d / name).write_text(text)
    return d


def test_chain_child_read_is_a_firing_dependency(tmp_path):
    """921180's shape: rule B reads (via a chain child) a counter rule A sets."""
    conf = """
SecRule ARGS_NAMES "@rx ." \\
    "id:921170,phase:2,pass,nolog,setvar:'TX.paramcounter_%{MATCHED_VAR_NAME}=+1'"

SecRule TX:/paramcounter_.*/ "@gt 1" \\
    "id:921180,phase:2,block,severity:'CRITICAL',\\
    chain,skipAfter:END-REQUEST"
    SecRule MATCHED_VARS_NAMES "@rx TX:paramcounter_(.*)" \\
        "setvar:'tx.anomaly_score_pl3=+%{tx.critical_anomaly_score}'"
"""
    maps = scan_dir(_rules(tmp_path, conf))
    firing, _ = classify(maps)
    assert [(d["var"], d["set_by"], d["read_by"]) for d in firing] == \
        [("paramcounter_", [921170], [921180])]


def test_chain_action_anywhere_in_the_list(tmp_path):
    """'chain, skipAfter:X' — the child still belongs to the parent."""
    conf = """
SecRule ARGS "@rx a" \\
    "id:111111,phase:2,\\
    chain,skipAfter:END-X"
    SecRule TX:foo "@eq 1" \\
        "setvar:'tx.anomaly_score=+1'"

SecRule ARGS "@rx b" \\
    "id:222222,phase:2,setvar:'tx.foo=1'"
"""
    maps = scan_dir(_rules(tmp_path, conf))
    firing, _ = classify(maps)
    assert [(d["var"], d["set_by"], d["read_by"]) for d in firing] == \
        [("foo", [222222], [111111])]


def test_setup_plumbing_and_accumulators_are_not_firing(tmp_path):
    conf = """
SecRule TX:ALLOWED "@rx ." \\
    "id:901160,phase:1,pass,setvar:'tx.allowed_methods=GET'"

SecRule TX:allowed_methods "@rx ." \\
    "id:911100,phase:1,block"

SecRule ARGS "@rx c" \\
    "id:333333,phase:2,setvar:'tx.sql_injection_score=+%{tx.critical_anomaly_score}'"

SecRule TX:sql_injection_score "@ge 100" \\
    "id:949110,phase:2,block"
"""
    maps = scan_dir(_rules(tmp_path, conf))
    firing, notes = classify(maps)
    assert firing == []
    kinds = {n["var"]: n["kind"] for n in notes}
    assert kinds["allowed_methods"] == "setup plumbing"
    assert kinds["sql_injection_score"] == "accumulator"


def test_same_rule_chain_state_is_not_a_dependency(tmp_path):
    """A rule reading what only it sets (capture-then-check) is independent."""
    conf = """
SecRule ARGS "@rx d" \\
    "id:444444,phase:2,setvar:'tx.mine=1',\\
    chain"
    SecRule TX:mine "@eq 1" \\
        "setvar:'tx.anomaly_score=+1'"
"""
    maps = scan_dir(_rules(tmp_path, conf))
    firing, notes = classify(maps)
    assert firing == [] and notes == []


def test_main_exit_codes(tmp_path, capsys):
    assert verifier_main(["verify_rule_independence.py"]) == 2
    capsys.readouterr()

    independent = _rules(tmp_path / "independent", """
SecRule ARGS "@rx a" "id:111111,phase:2,block"
""")
    assert verifier_main(["verify_rule_independence.py", str(independent)]) == 0
    assert "premise holds" in capsys.readouterr().out

    firing = _rules(tmp_path / "firing", """
SecRule ARGS "@rx a" "id:111111,phase:2,setvar:'tx.foo=1'"
SecRule TX:foo "@eq 1" "id:222222,phase:2,block"
""")
    assert verifier_main(["verify_rule_independence.py", str(firing)]) == 1
    assert "FIRING DEPENDENCY" in capsys.readouterr().out


def test_response_files_are_out_of_scope_and_setup_range(tmp_path):
    rules = _rules(tmp_path, """
SecRule ARGS "@rx a" "id:111111,phase:2,setvar:'tx.foo=1'"
SecRule TX:foo "@eq 1" "id:222222,phase:2,block"
""", name="RESPONSE-942-TEST.conf")

    maps = scan_dir(rules)
    assert not maps["sets"] and not maps["reads"]
    assert verifier_main(["verify_rule_independence.py", str(rules)]) == 0
    assert is_setup(901000) and is_setup(9003000)
    assert not is_setup(942100)
