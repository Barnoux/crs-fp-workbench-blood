#!/usr/bin/env python3
"""Generate mechanical CRS rule facts for the workbench KB.

Parses a CRS rules directory (REQUEST-*.conf / RESPONSE-*.conf) and
writes app/kb_generated.py: rule id -> name (msg), paranoia level,
attack class, severity, phase, ver, and the derived sibling family.

Parsing uses the CRS project's own SecLang parser (msc_pyparser, the
engine under crs-linter) via app.seclang — real quoting, continuation
lines, and action grammar — instead of hand-rolled regexes that could
silently mis-read unusual rules.

Sibling family = same attack class + same id prefix (first five digits):
the CRS convention groups threshold/PL variants that detect the same
thing there (942430/942431/942432, 920272/920273/920274, 942420/421/422).
A rule alone in its family has no siblings.

The generated facts are the MECHANICAL layer. Curated analyst knowledge
(detects / known_fp / sibling_note) lives in app/kb.py and overlays it;
tests fail when a curated entry names a rule the CRS no longer contains.

Usage:
    python tools/generate_kb.py /path/to/coreruleset/rules [more dirs...]
    python tools/generate_kb.py --stdout ...   # print instead of write

Regenerate whenever you point the workbench at a new CRS version, so the
judgment support (names, PLs, attack classes, armed siblings) matches
what the WAF actually runs.
"""
from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.seclang import parse_entries  # noqa: E402


def _rules_from_conf(path: Path) -> dict[int, dict]:
    """One .conf file -> {rule_id: facts}, from the SecLang AST.

    Only SecRule/SecAction directives carrying a numeric id action count;
    chains contribute their head rule (a chained stanza has no id of its
    own)."""
    rules: dict[int, dict] = {}
    entries = parse_entries(path.read_text(errors="replace"))
    for e in entries:
        if e["type"] not in ("SecRule", "SecAction"):
            continue
        rid: int | None = None
        name = pl = attack = severity = phase = ver = None
        for a in e.get("actions", []):
            act, arg = a["act_name"], a["act_arg"]
            if act == "id":
                if arg.isdigit():
                    rid = int(arg)
            elif act == "msg":
                name = arg.replace("\\'", "'")
            elif act == "severity":
                severity = arg
            elif act == "phase":
                if arg.isdigit():
                    phase = int(arg)
            elif act == "ver":
                ver = arg
            elif act == "tag":
                # first attack-* tag wins: CRS lists the specific class
                # first and cross-cutting groupings (attack-injection-
                # generic etc.) after it
                if arg.startswith("attack-") and attack is None:
                    attack = arg
                elif arg.startswith("paranoia-level/"):
                    pl = int(arg.rsplit("/", 1)[1])
        if rid is None:
            continue
        rules[rid] = {
            "name": name if name is not None else f"Rule {rid}",
            "pl": pl,
            "attack_class": attack,
            "severity": severity,
            "phase": phase,
            "ver": ver,
        }
    return rules


def extract_rules(rules_dir: Path) -> dict[int, dict]:
    """A CRS rules directory -> {rule_id: facts} over all REQUEST/RESPONSE confs."""
    rules: dict[int, dict] = {}
    paths = sorted(list(rules_dir.glob("REQUEST-9*.conf"))
                   + list(rules_dir.glob("RESPONSE-9*.conf")))
    for path in paths:
        for rid, facts in _rules_from_conf(path).items():
            rules[rid] = facts          # later files win (exclusion pkgs etc.)
    return rules


def sibling_families(rules: dict[int, dict]) -> dict[int, list[int]]:
    """rule id -> sibling rule ids (same attack class + same id prefix, excluding self).

    Sorted; empty list when the rule is alone in its family."""
    families: dict[int, list[int]] = {rid: [] for rid in rules}
    by_prefix: dict[tuple, list[int]] = {}
    for rid, f in rules.items():
        key = (str(rid)[:5], f["attack_class"])
        by_prefix.setdefault(key, []).append(rid)
    for members in by_prefix.values():
        for rid in members:
            families[rid] = sorted(m for m in members if m != rid)
    return families


_HEADER = '''"""GENERATED FILE — do not edit by hand.

Mechanical CRS rule facts, extracted from the CRS rules source by
tools/generate_kb.py. Regenerate with:

    python tools/generate_kb.py /path/to/coreruleset/rules

Curated analyst knowledge lives in app/kb.py and overlays these facts.
"""
RULES: dict[int, dict] = {
'''


def generate_module(rules: dict[int, dict]) -> str:
    fams = sibling_families(rules)
    lines = [_HEADER]
    for rid in sorted(rules):
        f = dict(rules[rid])
        f["siblings"] = fams[rid]
        body = ",\n    ".join(f'"{k}": {v!r}' for k, v in f.items())
        lines.append(f"    {rid}: {{\n    {body},\n    }},\n")
    lines.append("}\n")
    return "".join(lines)


def main(argv: list[str]) -> int:
    args = list(argv[1:])
    to_stdout = "--stdout" in args
    dirs = [Path(a) for a in args if not a.startswith("--")]
    if not dirs:
        print(__doc__)
        return 2
    rules: dict[int, dict] = {}
    for d in dirs:
        rules.update(extract_rules(d))
    if not rules:
        print(f"no REQUEST-9*.conf / RESPONSE-9*.conf under {dirs}")
        return 2
    out = generate_module(rules)
    if to_stdout:
        sys.stdout.write(out)
        return 0
    target = Path(__file__).resolve().parents[1] / "app" / "kb_generated.py"
    target.write_text(out)
    print(f"{len(rules)} rules -> {target}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
