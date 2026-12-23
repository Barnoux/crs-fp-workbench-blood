#!/usr/bin/env python3
"""Verify rule independence of a CRS ruleset.

Alert-level simulation is a roadmap feature: it would subtract excluded alerts
and recompute the score distribution. That is only honest if the rules are
INDEPENDENT detectors: no DETECTION rule fires (or stops firing)
because a DIFFERENT detection rule computed a transaction variable. This tool
checks that premise for future simulation and for current exclusion analysis.

This tool scans a CRS rules directory and proves (or disproves) that
property. It joins SecRule continuation lines (the id: and the TX access
often live on different physical lines — a naive line scan misses the
real dependencies), then builds two maps:

    sets[r]  = TX variables rule r writes   (setvar:'tx.NAME=...')
    reads[r] = TX variables rule r consults  (SecRule TX:NAME / TX:/prefix/)

and reports every TX variable that one rule sets and a DIFFERENT rule
reads, classified as:

- FIRING DEPENDENCY — a detection rule reads a variable a different
  detection rule sets. Excluding the setter disarms the reader silently.
  These break the simulation premise and exit 1.
- setup plumbing — the CRS initialization rules (901xxx) and exclusion
  packages (9003xxx+) reading crs-setup.conf configuration. Not affected
  by detection-rule exclusions; informational.
- accumulator — scoring variables (anomaly_score, *_score), written by
  every rule and read only by the scoring/correlation rules (949110,
  959100, 980140, 980170), which the workbench already special-cases at
  ingest.

Verified with this tool (request-phase rules):

    CRS 3.3.0   — firing dependencies: 921170 -> 921180 (HPP counting
                  half), 910140 -> 910150/910160/910170/910180 (http:bl)
    CRS 4.18.0  — firing dependencies: 921170 -> 921180
    CRS master  — firing dependencies: 921170 -> 921180

921170 is pass,nolog: it never produces an alert, so excluding it (by id
or tag in a custom conf) is invisible in any log — and silently disarms
921180 wherever the exclusion applies.

Usage:
    python tools/verify_rule_independence.py /path/to/coreruleset/rules [more...]

Exit 0 = no firing dependencies. Exit 1 = firing dependencies (printed).
"""
from __future__ import annotations

import re
import sys
from collections import defaultdict
from pathlib import Path

ACCUMULATORS = {
    "anomaly_score", "inbound_anomaly_score", "outbound_anomaly_score",
    "critical_anomaly_score", "error_anomaly_score",
    "warning_anomaly_score", "notice_anomaly_score",
    "anomaly_score_pl1", "anomaly_score_pl2", "anomaly_score_pl3",
    "anomaly_score_pl4",
    "sql_injection_score", "xss_score", "rce_score", "lfi_score",
    "rfi_score", "php_score", "nodejs_score", "session_fixation_score",
}

_SETVAR_RE = re.compile(r"setvar:['\"]?tx\.([A-Za-z0-9_]+)", re.IGNORECASE)
_READ_RE = re.compile(r"&?TX:([A-Za-z0-9_]+)")
_READ_PREFIX_RE = re.compile(r"&?TX:/\^?([A-Za-z0-9_]+)")
_ID_RE = re.compile(r"id:(\d+)")


def is_setup(rule_id: int) -> bool:
    """CRS initialization (901xxx) and exclusion-package (9003xxx+) rules:
    configuration plumbing, not detection rules the analyst excludes."""
    return 901000 <= rule_id <= 901999 or rule_id >= 9000000


def scan_dir(rules_dir: Path) -> dict[str, dict[int, set[int]]]:
    """rules dir -> {'sets'|'reads': {tx name: {rule ids}}}.

    SecRule blocks are joined across continuation lines. A block without
    an id: is a CHAIN CHILD of the previous rule — its accesses belong to
    the chain head's rule id (ModSecurity chains carry the id on the
    parent only)."""
    out = {"sets": defaultdict(set), "reads": defaultdict(set)}
    paths = sorted(rules_dir.glob("REQUEST-9*.conf"))

    def absorb(text: str, rid: int | None) -> None:
        if rid is None:
            return
        for sv in _SETVAR_RE.finditer(text):
            out["sets"][sv.group(1)].add(rid)
        for rd in _READ_RE.finditer(text):
            out["reads"][rd.group(1)].add(rid)
        for rd in _READ_PREFIX_RE.finditer(text):
            out["reads"][rd.group(1)].add(rid)

    for path in paths:
        block: list[str] = []
        last_id: int | None = None
        prev_chained = False          # previous block ended with a chain child?
        for line in path.open(errors="replace"):
            block.append(line.rstrip("\n"))
            if line.rstrip().endswith("\\"):
                continue
            text = "\n".join(block)
            block = []
            m = _ID_RE.search(text)
            if m is not None:
                last_id = int(m.group(1))
                absorb(text, last_id)
            elif prev_chained and last_id is not None:
                absorb(text, last_id)     # chain child of the last rule
            prev_chained = _ends_with_chain(text)
    return out


def _ends_with_chain(text: str) -> bool:
    """True when the block's action list contains the chain action, i.e. the
    NEXT SecRule (block) is its chain child. The action may sit anywhere in
    the list (e.g. 'chain, skipAfter:...')."""
    return re.search(r"(^|[\s,])'?chain'?(\s*\"|[\s,\\]|$)", text) is not None


def classify(maps: dict) -> tuple[list[dict], list[dict]]:
    """-> (firing dependencies, other (setup/accumulator) notes)."""
    sets, reads = maps["sets"], maps["reads"]
    firing, notes = [], []
    for name in sorted(set(sets) & set(reads)):
        setters, readers = sets[name], reads[name]
        cross = readers - setters
        if not cross:
            continue          # set and read inside one rule (chain state)
        if name.lower() in ACCUMULATORS:
            notes.append({"var": name, "set_by": sorted(setters),
                          "read_by": sorted(readers), "kind": "accumulator"})
            continue
        det_readers = {r for r in cross if not is_setup(r)}
        det_setters = {r for r in setters if not is_setup(r)}
        if det_setters and det_readers:
            firing.append({"var": name, "set_by": sorted(setters),
                           "read_by": sorted(readers)})
        else:
            notes.append({"var": name, "set_by": sorted(setters),
                          "read_by": sorted(readers), "kind": "setup plumbing"})
    return firing, notes


def main(argv: list[str]) -> int:
    dirs = [Path(a) for a in argv[1:] if not a.startswith("--")]
    if not dirs:
        print(__doc__)
        return 2
    sets: dict[str, set[int]] = defaultdict(set)
    reads: dict[str, set[int]] = defaultdict(set)
    for d in dirs:
        maps = scan_dir(d)
        for name, ids in maps["sets"].items():
            sets[name] |= ids
        for name, ids in maps["reads"].items():
            reads[name] |= ids
    firing, notes = classify({"sets": sets, "reads": reads})

    for d in firing:
        print(f"FIRING DEPENDENCY  {d['var']}: set by {d['set_by']}, "
              f"read by {d['read_by']}")
    for n in notes:
        print(f"({n['kind']})  {n['var']}: set by {n['set_by']}, read by {n['read_by']}")

    if firing:
        print(f"\n{len(firing)} cross-rule firing dependencies: excluding a setter "
              "rule disarms the reader rules silently.")
        print("The alert-level simulation premise does NOT hold for this ruleset.")
        return 1
    print("\nNo cross-rule firing dependencies between detection rules: "
          "they are independent detectors.")
    print("The alert-level simulation premise holds for this ruleset.")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
