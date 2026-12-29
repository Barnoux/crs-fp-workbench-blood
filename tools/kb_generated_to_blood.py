r"""Convert app/kb_generated.py into src/fpwb/kb_generated.blood.

The generated layer itself stays Python (tools/generate_kb.py reads the
CRS rules source and writes kb_generated.py); this converter is the
second, mechanical half of the pipeline that keeps the Blood port's KB
in sync:

    python tools/generate_kb.py /path/to/coreruleset/rules
    python tools/kb_generated_to_blood.py

Blood string literals: double-quoted with \\ \" $->$$ \\n \\r \\t escapes
(`\$` is not a legal escape in Blood; `$$` is the dollar spelling).
"""
from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app import kb_generated  # noqa: E402

ESCAPES = {
    "\\": "\\\\",
    '"': '\\"',
    "$": "$$",
    "\n": "\\n",
    "\r": "\\r",
    "\t": "\\t",
    "\0": "\\0",
}


def blood_str(value: str) -> str:
    out = ['"']
    for ch in value:
        if ch in ESCAPES:
            out.append(ESCAPES[ch])
        elif ord(ch) < 0x20:
            out.append(f"\\u{{{ord(ch):x}}}")
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)


def blood_opt_str(value) -> str:
    if value is None:
        return "Option.None"
    return f"Option.Some({blood_str(value)})"


def blood_opt_i64(value) -> str:
    if value is None:
        return "Option.None"
    return f"Option.Some({value})"


HEADER = """// GENERATED FILE — do not edit by hand.
//
// Mechanical CRS rule facts, extracted from the CRS rules source by
// tools/generate_kb.py into app/kb_generated.py, then converted to
// Blood by tools/kb_generated_to_blood.py. Regenerate with:
//
//     python tools/generate_kb.py /path/to/coreruleset/rules
//     python tools/kb_generated_to_blood.py
//
// Curated analyst knowledge lives in fpwb.kb and overlays these facts.

namespace fpwb.kb_generated

@derive(Eq, Show)
pub struct GenEntry {
    pub rule_id: i64,
    pub name: str,
    pub pl: Option<i64>,
    pub attack_class: Option<str>,
    pub severity: Option<str>,
    pub phase: i64,
    pub ver: str,
    pub siblings: Vec<i64>,
}

/// Every rule the generated layer knows, ordered by rule_id.
pub const RULES: Vec<GenEntry> = [
"""


def emit() -> str:
    lines = [HEADER]
    for rid in sorted(kb_generated.RULES):
        e = kb_generated.RULES[rid]
        sib = ", ".join(str(s) for s in e["siblings"])
        lines.append(
            f"    GenEntry {{ rule_id: {rid}, name: {blood_str(e['name'])}, "
            f"pl: {blood_opt_i64(e['pl'])}, "
            f"attack_class: {blood_opt_str(e['attack_class'])}, "
            f"severity: {blood_opt_str(e['severity'])}, "
            f"phase: {e['phase']}, ver: {blood_str(e['ver'])}, "
            f"siblings: [{sib}] }},\n"
        )
    lines.append("]\n")
    lines.append(
        """
/// Generated facts for one rule, or Option.None when the KB doesn't
/// know it (custom/local rules). Linear scan over the sorted const
/// table; callers that need many lookups build rules_map() once.
pub fn get(rule_id: i64) -> Option<GenEntry> {
    for e in RULES {
        if e.rule_id == rule_id {
            return .Some(e.clone())
        }
    }
    Option.None
}

/// The whole generated layer as a rule_id -> GenEntry map.
pub fn rules_map() -> Map<i64, GenEntry> {
    let out: Map<i64, GenEntry> = Map.new<i64, GenEntry>()
    for e in RULES {
        out.insert(e.rule_id, e.clone())
    }
    out
}

"""
    )
    return "".join(lines)


def main() -> int:
    root = Path(__file__).resolve().parents[1]
    target = root / "src" / "fpwb" / "kb_generated.blood"
    text = emit()
    target.write_text(text, encoding="utf-8", newline="\n")
    n = len(kb_generated.RULES)
    print(f"wrote {target} ({n} rules, {len(text)} bytes)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
