#!/usr/bin/env python3
"""Generate mechanical CRS rule facts for the workbench KB.

Parses a CRS rules directory (REQUEST-*.conf / RESPONSE-*.conf) and
writes app/kb_generated.py: rule id -> name (msg), paranoia level,
attack class, severity, phase, ver, and the derived sibling family.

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

import re
import sys
from pathlib import Path

_ID_RE = re.compile(r"id:(\d+)")
_MSG_RE = re.compile(r"msg:'((?:[^'\\]|\\.)*)'")
_SEVERITY_RE = re.compile(r"severity:'([A-Z]+)'")
_PHASE_RE = re.compile(r"phase:(\d)")
_VER_RE = re.compile(r"ver:'([^']*)'")
_ATTACK_RE = re.compile(r"tag:'(attack-[a-z-]+)'")
_PL_RE = re.compile(r"tag:'paranoia-level/(\d)'")


def _rules_from_conf(path: Path) -> dict[int, dict]:
    """One .conf file -> {rule_id: facts}, joining SecRule continuation lines."""
    rules: dict[int, dict] = {}
    block: list[str] = []
    for line in path.open(errors="replace"):
        block.append(line.rstrip("\n"))
        if line.rstrip().endswith("\\"):
            continue
        text = "\n".join(block)
        block = []
        m = _ID_RE.search(text)
        if m is None:
            continue
        rid = int(m.group(1))
        msg = _MSG_RE.search(text)
        sev = _SEVERITY_RE.search(text)
        ph = _PHASE_RE.search(text)
        ver = _VER_RE.search(text)
        atk = _ATTACK_RE.search(text)
        pl = _PL_RE.search(text)
        rules[rid] = {
            "name": msg.group(1).replace("\\'", "'") if msg else f"Rule {rid}",
            "pl": int(pl.group(1)) if pl else None,
            "attack_class": atk.group(1) if atk else None,
            "severity": sev.group(1) if sev else None,
            "phase": int(ph.group(1)) if ph else None,
            "ver": ver.group(1) if ver else None,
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
