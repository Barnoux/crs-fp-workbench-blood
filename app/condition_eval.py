"""The condition sandbox: replay a hand-written runtime-exclusion SecRule
against the ingested evidence, before a single line is deployed.

The candidates lens costs the exclusions the app itself generates; this
module costs the ones the engineer writes by hand — chained conditions,
filename operators, tag-based removals, many ctl actions under one
condition, whole package files. The rule is never executed; it is
EVALUATED against the project's evidence, with the same cost grammar as
the candidates lens (FP mass, unblocks, TP slips, unreviewed exposure,
residual, dead phase-1 ctl lines).

Parsing is delegated to the CRS project's own SecLang parser
(msc_pyparser, the engine under crs-linter) via app.seclang — real
quoting, continuation lines, and action grammar instead of hand-rolled
regexes, plus the line-accounting guard against silent truncation. What
the sandbox ACCEPTS is unchanged and deliberately narrow, honest about it:

- conditions on the full-fidelity fields only (REQUEST_URI / THE_URI /
  REQUEST_URI_RAW / REQUEST_FILENAME / REQUEST_METHOD /
  REQUEST_PROTOCOL). Anything else is a hard ParseError naming the
  construct; a wrong number here is worse than no number.
- chained stanzas AND together; each stanza's ctl actions collect.
- ctl actions: ruleRemoveById (id or A-B range), ruleRemoveTargetById,
  ruleRemoveByTag, ruleRemoveTargetByTag.
- STARTUP-time exclusion directives evaluate too (the tutorial-8
  conf mixes them into the same file): SecRuleRemoveById (id or range),
  SecRuleRemoveByTag, SecRuleUpdateTargetById / SecRuleUpdateTargetByTag
  with a NEGATED target — modelled as unconditional blocks at phase 1,
  since a config-load removal hits every request before any phase. A
  non-negated SecRuleUpdateTarget* spec ADDS a target — not an
  exclusion, refused.
- accepted actions: id, phase (required), pass, nolog, t:none, ver,
  chain, ctl, skipAfter. Everything else (transformations, counters,
  deny, ...) is a hard ParseError with the line number.
- SecMarker lines are inert labels; a `skipAfter:LABEL` action resolves
  against them (the label must exist and jump forward) and the evaluator
  applies the skip per request, per phase, in file order: when a skip
  rule matches, the rules between it and the marker are switched off for
  that request — the WP plugin's section gates, replayed faithfully.
  Startup directives are config-load facts: every request, no skip
  switches them off.
- unknown rule ids / tags in ctl actions are not errors — they simply
  silence nothing on this traffic, which the card reports.
- phase reachability (kb.phase) applies exactly as in the candidates:
  a phase-2 condition cannot silence a phase-1 rule.
"""
from __future__ import annotations

import collections
import re

from . import db, kb
from .analysis import (_candidate_cost, _cost_reason, _cost_verdict,
                       _scope_context)
from .seclang import ParseError, logical_lines, parse_entries  # noqa: F401

# ------------------------------------------------------------- parser

_SUPPORTED_VARS = {"REQUEST_URI", "THE_URI", "REQUEST_URI_RAW",
                   "REQUEST_FILENAME", "REQUEST_METHOD", "REQUEST_PROTOCOL"}

_OPS = {"streq", "rx", "beginsWith", "endsWith", "contains",
         "unconditionalMatch"}

_PLAIN_ACTIONS = {"pass", "nolog"}

_RANGE_RE = re.compile(r"^(\d+)(?:-(\d+))?$")


def _err(line: int, construct: str) -> ParseError:
    return ParseError(f"line {line}: unsupported construct {construct!r} — "
                      "v1 evaluates endpoint conditions only "
                      "(REQUEST_URI / REQUEST_FILENAME / REQUEST_METHOD / "
                      "REQUEST_PROTOCOL), actions pass/nolog/t:none/ver/"
                      "chain/ctl, and the ruleRemove* ctl forms")


def _ctl_from_action(a: dict, line: int) -> tuple:
    """One ctl action from the AST -> the sandbox's ctl tuple, or
    ParseError. The AST decomposes `ctl:ruleRemoveTargetById=942431;ARGS:x`
    into kind (act_arg), value (act_arg_val), target collection
    (act_arg_val_param) and target member (act_arg_val_param_val)."""
    kind, value = a["act_arg"], a["act_arg_val"]
    target = a["act_arg_val_param"]
    if a["act_arg_val_param_val"]:
        target += ":" + a["act_arg_val_param_val"]
    if kind == "ruleRemoveById":
        m = _RANGE_RE.match(value)
        if not m:
            raise ParseError(f"line {line}: bad ruleRemoveById {value!r}")
        return ("byid", int(m.group(1)), int(m.group(2) or m.group(1)))
    if kind == "ruleRemoveTargetById":
        m = _RANGE_RE.match(value)
        if not m:
            raise ParseError(
                f"line {line}: bad ruleRemoveTargetById {value!r}")
        return ("target", int(m.group(1)), int(m.group(2) or m.group(1)),
                target)
    if kind == "ruleRemoveByTag":
        if target:
            # ruleRemoveByTag takes a tag only — a `;target` belongs to
            # ruleRemoveTargetByTag. Refuse rather than match a tag that
            # cannot exist.
            raise _err(line, f"ctl:ruleRemoveByTag={value};{target}")
        return ("bytag", value, None)
    if kind == "ruleRemoveTargetByTag":
        return ("bytag", value, target)
    raise _err(line, f"ctl:{kind}")


def _actions_from_entry(e: dict) -> tuple:
    """A SecRule's AST actions -> (phase or None, rule_id or None,
    ctls, is_chain, skipAfter label or None). Unknown actions raise with
    the first offender, keeping the error path one raise per rule."""
    phase, rule_id, ctls, chain, skip_after = None, None, [], False, None
    for a in e.get("actions", []):
        name, arg, line = a["act_name"], a["act_arg"], a["lineno"]
        if name == "id":
            if arg.isdigit():
                rule_id = int(arg)
        elif name == "phase":
            if not arg.isdigit():
                bad = f"phase:{arg}"
                raise ParseError(f"line {line}: bad phase {bad!r}")
            phase = int(arg)
        elif name == "ctl":
            ctls.append(_ctl_from_action(a, line))
        elif name == "t":
            if arg != "none":
                raise _err(line, f"t:{arg}")
        elif name == "chain":
            chain = True
        elif name == "skipAfter":
            skip_after = arg
        elif name in _PLAIN_ACTIONS or name == "ver":
            continue
        else:
            raise _err(line, name)
    return phase, rule_id, ctls, chain, skip_after


def _stanza_from_entry(e: dict) -> tuple:
    """A SecRule's AST variables + operator -> the sandbox's
    (var, op, arg, negate) stanza. v1 evaluates ONE full-fidelity field
    per stanza — multiple variables, counters, and negated or partial
    variables name the construct and stop."""
    line = e["lineno"]
    names = []
    for v in e.get("variables", []):
        name = v["variable"]
        if v.get("counter"):
            name = "&" + name
        if v.get("variable_part"):
            name += ":" + v["variable_part"]
        names.append(("!" if v.get("negated") else "") + name)
    if len(names) != 1:
        raise _err(line, "|".join(names))
    if names[0] not in _SUPPORTED_VARS:
        raise _err(line, names[0])
    op, arg = e["operator"] or "", e["operator_argument"]
    if not op.startswith("@") or op[1:] not in _OPS:
        raise _err(line, f"{op} {arg}".strip())
    return (names[0], op[1:], arg, bool(e["operator_negated"]))


def _startup_block(e: dict, source: str) -> dict:
    """SecRuleRemoveById / SecRuleUpdateTargetById / SecRuleRemoveByTag /
    SecRuleUpdateTargetByTag: STARTUP-time exclusion directives — no
    condition, applied at config load, so they hit every request before
    any phase. Modelled as a stanza-less (unconditional) block at phase 1:
    no phase-reachability penalty, because a startup removal disarms the
    rule everywhere. SecRuleUpdateTarget* without a negated target ADDS
    a target — not an exclusion, refused."""
    kind, n = e["type"], e["lineno"]
    args = [a["argument"] for a in e.get("arguments", [])]
    if kind == "SecRuleRemoveById":
        m = _RANGE_RE.match(args[0]) if args else None
        if not m:
            raise ParseError(f"line {n}: bad SecRuleRemoveById"
                             f" {(args[0] if args else '')!r}")
        ctls = [("byid", int(m.group(1)), int(m.group(2) or m.group(1)))]
    elif kind == "SecRuleRemoveByTag":
        if not args:
            raise ParseError(f"line {n}: bad SecRuleRemoveByTag —"
                             " no tag given")
        ctls = [("bytag", args[0], None)]
    elif kind in ("SecRuleUpdateTargetById", "SecRuleUpdateTargetByTag"):
        if len(args) != 2 or not args[1].startswith("!"):
            raise _err(n, kind + " (a non-negated target ADDS a target —"
                       " the sandbox evaluates exclusions only)")
        target = args[1][1:]
        if kind == "SecRuleUpdateTargetById":
            m = _RANGE_RE.match(args[0])
            if not m:
                raise ParseError(f"line {n}: bad"
                                 f" SecRuleUpdateTargetById {args[0]!r}")
            ctls = [("target", int(m.group(1)),
                     int(m.group(2) or m.group(1)), target)]
        else:
            ctls = [("bytag", args[0], target)]
    else:
        raise _err(n, kind)
    return {"id": None, "line": n, "phase": 1, "stanzas": [], "ctls": ctls,
            "source": source}


def parse_rules(text: str) -> list[dict]:
    """Runtime-exclusion conf text -> rule blocks, or ParseError.

    Parsing is the CRS project's own (msc_pyparser, via app.seclang):
    real SecLang quoting, continuation lines, and action grammar, plus
    the line-accounting guard against silent truncation. What the
    sandbox accepts is the v1 contract — everything outside it is a
    hard error naming the construct and the line. A stanza carrying
    `chain` makes the next SecRule a further stanza of the same
    block.

    SecMarker lines are inert labels (a section boundary, not a rule);
    a `skipAfter:LABEL` action resolves against them — the label must
    exist and jump forward, or the file is not the file ModSecurity
    would load."""
    entries = parse_entries(text)
    source = logical_lines(text)
    markers: dict[str, int] = {}
    for e in entries:
        if e["type"] == "SecMarker":
            args = [a["argument"] for a in e.get("arguments", [])]
            if len(args) != 1 or not args[0]:
                raise ParseError(f"line {e['lineno']}: bad SecMarker —"
                                 " exactly one label is required")
            markers[args[0]] = e["lineno"]
    blocks: list[dict] = []
    open_block: dict | None = None
    for e in entries:
        kind, n = e["type"], e["lineno"]
        if kind == "Comment" or kind == "SecMarker":
            continue
        if kind != "SecRule":
            if open_block is not None:
                raise ParseError(
                    f"line {open_block['line']}: unterminated chain")
            startup = _startup_block(e, source.get(n, ""))
            startup["startup"] = True
            blocks.append(startup)
            continue
        stanza = _stanza_from_entry(e)
        phase, rule_id, ctls, chain, skip_after = _actions_from_entry(e)
        if open_block is None:
            if phase is None:
                raise ParseError(f"line {n}: no phase action — the sandbox"
                                 " needs the rule's phase to check ctl"
                                 " reachability")
            open_block = {"id": rule_id, "line": n, "phase": phase,
                          "stanzas": [stanza], "ctls": list(ctls),
                          "source": source.get(n, ""),
                          "skip_after": skip_after,
                          "skip_after_line": None}
        else:
            # a chained stanza inherits the block's phase; its ctl
            # actions collect (ModSecurity executes them all)
            open_block["stanzas"].append(stanza)
            open_block["ctls"].extend(ctls)
            if skip_after is not None:
                raise ParseError(
                    f"line {n}: skipAfter on a chained stanza — the skip"
                    " belongs to the rule's first stanza")
        if not chain:
            blocks.append(open_block)
            open_block = None
    if open_block is not None:
        raise ParseError(f"line {open_block['line']}: unterminated chain")

    # resolve skipAfter labels against the markers: the jump must name
    # a marker that exists further down the file
    for b in blocks:
        if not b.get("skip_after"):
            continue
        marker_line = markers.get(b["skip_after"])
        if marker_line is None:
            raise ParseError(
                f"line {b['line']}: skipAfter:{b['skip_after']} names no"
                " SecMarker in this file")
        if marker_line <= b["line"]:
            raise ParseError(
                f"line {b['line']}: skipAfter:{b['skip_after']} must jump"
                f" forward (the marker is at line {marker_line})")
        b["skip_after_line"] = marker_line
        b["switches_off"] = sum(
            1 for o in blocks
            if o.get("startup") is None and o["phase"] == b["phase"]
            and b["line"] < o["line"] < marker_line)
    return blocks


# ----------------------------------------------------------- evaluator

def _request_var(request: dict, var: str) -> str:
    uri = request.get("uri") or ""
    if var in ("REQUEST_URI", "THE_URI", "REQUEST_URI_RAW"):
        return uri
    if var == "REQUEST_FILENAME":
        return uri.split("?", 1)[0]
    return request.get("method" if var == "REQUEST_METHOD"
                       else "protocol") or ""


def _op_match(op: str, arg: str, value: str) -> bool:
    if op == "unconditionalMatch":
        return True
    if op == "streq":
        return value == arg
    if op == "rx":
        return re.search(arg, value) is not None
    if op == "beginsWith":
        return value.startswith(arg)
    if op == "endsWith":
        return value.endswith(arg)
    if op == "contains":
        return arg in value
    raise ParseError(f"unsupported operator @{op}")


def _stanza_match(request: dict, stanza: tuple) -> bool:
    var, op, arg, negate = stanza
    result = _op_match(op, arg, _request_var(request, var))
    return not result if negate else result


def _target_matches(spec: str, actual: str) -> bool:
    """The ctl target grammar against the alerts' target column:
    a bare collection name covers the collection and every member
    (ARGS covers ARGS:x); a name:value spec is exact."""
    if not spec:
        return True
    if ":" in spec:
        return actual == spec
    return actual == spec or actual.startswith(spec + ":")


def _ctl_covers(ctl: tuple, alert: dict) -> bool:
    kind = ctl[0]
    if kind == "byid":
        return ctl[1] <= alert["rule_id"] <= ctl[2]
    if kind == "target":
        return (ctl[1] <= alert["rule_id"] <= ctl[2]
                and _target_matches(ctl[3], alert["target"]))
    # bytag: ruleRemoveByTag=T (whole target) / ruleRemoveTargetByTag=T;TGT
    if ctl[1] not in (alert.get("tags_list") or []):
        return False
    return _target_matches(ctl[2], alert["target"])


def evaluate(pid: int, blocks: list[dict], threshold: int = 5) -> dict:
    """Replay parsed rule blocks over the project's evidence.

    Returns one cost card per block in the candidates-lens grammar,
    the aggregate blocked-before/after, and the package audit (which of
    the analyst's confirmed FPs the paste covers, which it leaves, which
    TPs it silences).

    Runtime rules are applied per request, per phase, in file order —
    a matching skipAfter rule switches the rules between it and the
    marker off for that request, exactly as the WP plugin's section
    gates do. Startup directives are config-load facts: they apply to
    every request and no skip switches them off."""
    requests = list(db.requests_iter(pid))
    scores = {r["unique_id"]: (r["score_in"] or 0) for r in requests}
    alerts = list(db.crs_alerts_iter(pid))
    by_uid: dict[str, list[dict]] = {}
    for a in alerts:
        by_uid.setdefault(a["unique_id"], []).append(a)
    rules_per_uid: dict = {}
    for a in alerts:
        rules_per_uid.setdefault(a["unique_id"], set()).add(a["rule_id"])
    tp_uids = {a["unique_id"] for a in db.alerts_iter(pid)
               if a["label"] == "true-positive"}

    startup = [b for b in blocks if b.get("startup")]
    runtime = [b for b in blocks if not b.get("startup")]
    # per-block accumulators, in file order
    stats = {id(b): {"matched": set(), "switched_off": set(),
                    "alerts": []} for b in blocks}
    silenced_ids: set[int] = set()          # the paste's union, per alert
    for r in requests:
        uid = r["unique_id"]
        # startup directives: config-load facts, no condition, no skip
        for b in startup:
            stats[id(b)]["matched"].add(uid)
            for a in by_uid.get(uid, ()):
                if any(_ctl_covers(c, a) for c in b["ctls"]):
                    stats[id(b)]["alerts"].append(a)
                    silenced_ids.add(a["id"])
        # runtime rules: per phase, in file order, with skip semantics
        for phase in (1, 2):
            marker_line: int | None = None
            for b in runtime:
                if b["phase"] != phase:
                    continue
                if marker_line is not None:
                    if b["line"] > marker_line:
                        marker_line = None     # past the marker: back on
                    else:
                        stats[id(b)]["switched_off"].add(uid)
                        continue
                if not all(_stanza_match(r, s) for s in b["stanzas"]):
                    continue
                stats[id(b)]["matched"].add(uid)
                for a in by_uid.get(uid, ()):
                    if any(_ctl_covers(c, a) for c in b["ctls"]):
                        stats[id(b)]["alerts"].append(a)
                        silenced_ids.add(a["id"])
                if b.get("skip_after_line") is not None:
                    marker_line = b["skip_after_line"]

    cards = []
    fired = {a["rule_id"] for a in alerts}
    for b in blocks:
        st = stats[id(b)]
        silenced = st["alerts"]
        # phase reachability, exactly as in the candidates: a phase-2
        # condition cannot silence a phase-1 rule
        dead_ids = sorted({a["rule_id"] for a in silenced
                           if b["phase"] == 2 and kb.phase(a["rule_id"]) == 1})
        reach = [a for a in silenced if a["rule_id"] not in set(dead_ids)]
        covered = {a["rule_id"] for a in reach}
        cost = _candidate_cost(reach, covered, scores, rules_per_uid,
                               threshold, tp_uids, all_alerts=silenced)
        cost["phase"] = b["phase"]
        cost["dead_rules"] = dead_ids
        cost["n_dead_alerts"] = len(silenced) - len(reach)
        _scope_context(reach, silenced, cost)
        warning = _card_warning(b, st, silenced, len(requests))
        cards.append({"id": b["id"], "line": b["line"], "phase": b["phase"],
                      "stanzas": b["stanzas"], "ctls": b["ctls"],
                      "source": b.get("source", ""),
                      "switches_off": b.get("switches_off"),
                      "n_matched": len(st["matched"]),
                      "n_switched_off": len(st["switched_off"]),
                      "n_silenced": len(silenced),
                      "tag_exposure": _tag_exposure(b["ctls"], fired),
                      "dead_rules": dead_ids, "cost": cost,
                      "verdict": _cost_verdict(cost),
                      "reason": _cost_reason(cost), "warning": warning})

    # the aggregate is "the paste as written": every silenced point
    # comes off its request (the WAF does not know the analyst's labels)
    pts_by_uid: dict[str, int] = {}
    for a in alerts:
        if a["id"] in silenced_ids:
            pts_by_uid[a["unique_id"]] = (pts_by_uid.get(a["unique_id"], 0)
                                          + a["points"])
    blocked_before = sum(1 for s in scores.values() if s >= threshold)
    blocked_after = sum(
        1 for uid, s in scores.items()
        if s >= threshold and s - pts_by_uid.get(uid, 0) < threshold)

    # the package audit: the paste judged against the analyst's labels
    fp = [a for a in alerts if a["label"] == "false-positive"]
    tp = [a for a in alerts if a["label"] == "true-positive"]
    fp_gaps = collections.Counter(a["rule_id"] for a in fp
                                 if a["id"] not in silenced_ids)
    tp_silenced = collections.Counter(a["rule_id"] for a in tp
                                     if a["id"] in silenced_ids)
    audit = {"fp_total": len(fp),
             "fp_covered": sum(1 for a in fp if a["id"] in silenced_ids),
             "fp_gaps": sorted(fp_gaps.items(), key=lambda kv: (-kv[1],
                                                                kv[0])),
             "tp_silenced": sorted(tp_silenced.items(),
                                   key=lambda kv: (-kv[1], kv[0]))}
    return {"cards": cards, "n_rules": len(blocks),
            "blocked_before": blocked_before,
            "blocked_after": blocked_after,
            "unblocked": blocked_before - blocked_after,
            "threshold": threshold, "audit": audit}


def _tag_exposure(ctls: list[tuple], fired_rules: set[int]) -> list[dict]:
    """The unobserved exposure of a tag-based removal: the tag covers
    every rule that carries it (kb.rules_with_tag, from the KB's
    mechanical facts), the project observed only the ones that fired —
    the difference is what a tag line would also disarm on this scope,
    with zero observed alerts. Tags the KB cannot answer are skipped
    (never guessed); ctl forms without a tag have no exposure to name."""
    out = []
    for tag in sorted({c[1] for c in ctls if c[0] == "bytag"}):
        with_tag = kb.rules_with_tag(tag)
        if not with_tag:
            continue
        observed = len(with_tag & fired_rules)
        out.append({"tag": tag, "total": len(with_tag),
                    "observed": observed,
                    "extra": len(with_tag) - observed})
    return out


def _card_warning(b: dict, st: dict, silenced: list, n_requests: int) -> str:
    """The honest caption when a rule does nothing — each case its own
    sentence, never a generic 'no effect'."""
    if b.get("switches_off") is not None:
        return (f"skip switch — when it matches, the next"
                f" {b['switches_off']} rule(s) until the marker are"
                " skipped for those requests")
    if not st["matched"]:
        if st["switched_off"]:
            return (f"switched off on {len(st['switched_off']):,}"
                    " request(s) by an earlier skip rule — its condition"
                    " matched none of the others")
        return (f"this condition never matches any of the {n_requests:,}"
                " ingested requests — a typo, or a package written for a"
                " different setup?")
    if not silenced:
        if st["switched_off"]:
            return (f"switched off on {len(st['switched_off']):,}"
                    " request(s) by an earlier skip rule")
        return (f"the condition matches {len(st['matched']):,} request(s)"
                " but the ctl actions silence nothing on this traffic")
    if st["switched_off"]:
        return (f"switched off on {len(st['switched_off']):,} request(s)"
                " by an earlier skip rule")
    return ""
