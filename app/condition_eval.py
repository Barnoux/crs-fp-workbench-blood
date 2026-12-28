"""The condition sandbox: replay a hand-written runtime-exclusion SecRule
against the ingested evidence, before a single line is deployed.

The candidates lens costs the exclusions the app itself generates; this
module costs the ones the engineer writes by hand — chained conditions,
filename operators, tag-based removals, many ctl actions under one
condition, whole package files. The rule is never executed; it is
EVALUATED against the project's evidence, with the same cost grammar as
the candidates lens (FP mass, unblocks, TP slips, unreviewed exposure,
residual, dead phase-1 ctl lines).

v1 contract — deliberately narrow, honest about it:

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
  chain, ctl. Everything else (skipAfter, SecMarker, transformations,
  counters) is a hard ParseError with the line number.
- unknown rule ids / tags in ctl actions are not errors — they simply
  silence nothing on this traffic, which the card reports.
- phase reachability (kb.phase) applies exactly as in the candidates:
  a phase-2 condition cannot silence a phase-1 rule.
"""
from __future__ import annotations

import re

from . import db, kb
from .analysis import (_candidate_cost, _cost_reason, _cost_verdict,
                       _scope_context)

# ------------------------------------------------------------- parser

class ParseError(Exception):
    """A construct the evaluator cannot prove it understands. The message
    names the construct and the line — never a silent mis-evaluation."""


_SUPPORTED_VARS = {"REQUEST_URI", "THE_URI", "REQUEST_URI_RAW",
                   "REQUEST_FILENAME", "REQUEST_METHOD", "REQUEST_PROTOCOL"}

_OPS = {"streq", "rx", "beginsWith", "endsWith", "contains",
         "unconditionalMatch"}

_PLAIN_ACTIONS = {"pass", "nolog"}

_RULE_RE = re.compile(
    r'^SecRule\s+(\S+)\s+"((?:[^"\\]|\\.)*)"(?:\s+"((?:[^"\\]|\\.)*)")?\s*$')

_RANGE_RE = re.compile(r"^(\d+)(?:-(\d+))?$")


def _err(line: int, construct: str) -> ParseError:
    return ParseError(f"line {line}: unsupported construct {construct!r} — "
                      "v1 evaluates endpoint conditions only "
                      "(REQUEST_URI / REQUEST_FILENAME / REQUEST_METHOD / "
                      "REQUEST_PROTOCOL), actions pass/nolog/t:none/ver/"
                      "chain/ctl, and the ruleRemove* ctl forms")


def _parse_ctl(line: int, arg: str) -> tuple:
    kind, _, value = arg.partition("=")
    if kind == "ruleRemoveById":
        m = _RANGE_RE.match(value)
        if not m:
            raise ParseError(f"line {line}: bad ruleRemoveById {value!r}")
        lo = int(m.group(1))
        return ("byid", lo, int(m.group(2) or m.group(1)))
    if kind == "ruleRemoveTargetById":
        rid, _, target = value.partition(";")
        m = _RANGE_RE.match(rid)
        if not m:
            raise ParseError(
                f"line {line}: bad ruleRemoveTargetById {value!r}")
        return ("target", int(m.group(1)), int(m.group(2) or m.group(1)),
                target)
    if kind == "ruleRemoveByTag":
        return ("bytag", value, None)
    if kind == "ruleRemoveTargetByTag":
        tag, _, target = value.partition(";")
        return ("bytag", tag, target)
    raise _err(line, f"ctl:{kind}")


def _parse_actions(line: int, actions: str) -> tuple:
    """-> (phase or None, rule_id or None, ctls, is_chain). Unknown
    actions raise with the first offender, keeping the error path one
    raise per rule."""
    phase, rule_id, ctls, chain = None, None, [], False
    for act in actions.split(","):
        act = act.strip()
        if not act:
            continue
        key, _, value = act.partition(":")
        if key == "id":
            rule_id = int(value) if value.isdigit() else rule_id
        elif key == "phase":
            if not value.isdigit():
                raise ParseError(f"line {line}: bad phase {act!r}")
            phase = int(value)
        elif key == "ctl":
            ctls.append(_parse_ctl(line, value))
        elif key == "t":
            if value != "none":
                raise _err(line, act)
        elif key == "chain":
            chain = True
        elif act in _PLAIN_ACTIONS or key == "ver":
            continue
        else:
            raise _err(line, act)
    return phase, rule_id, ctls, chain


def _parse_stanza(line: int, variables: str, op: str) -> tuple:
    if variables not in _SUPPORTED_VARS:
        raise _err(line, variables)
    negate = op.startswith("!")
    if negate:
        op = op[1:]
    name, _, arg = op.partition(" ")
    if not name.startswith("@") or name[1:] not in _OPS:
        raise _err(line, op.strip())
    return (variables, name[1:], arg, negate)


def parse_rules(text: str) -> list[dict]:
    """Runtime-exclusion conf text -> rule blocks, or ParseError.

    Continuation lines (trailing backslash) join before parsing; comment
    and blank lines are skipped. A stanza carrying `chain` makes the next
    SecRule a further stanza of the same block."""
    raw = enumerate(text.splitlines(), 1)
    # join continuations, keeping the FIRST line number of each logical line
    logical: list[tuple[int, str]] = []
    for n, src in raw:
        line = src.rstrip()
        if logical and logical[-1][1].endswith("\\"):
            prev_n, prev = logical[-1]
            logical[-1] = (prev_n, prev[:-1] + " " + line)
        else:
            logical.append((n, line))

    blocks: list[dict] = []
    open_block: dict | None = None
    for n, line in logical:
        line = line.strip()          # WP packages indent chained stanzas
        if not line or line.startswith("#"):
            continue
        if line.startswith(("SecMarker", "SecAction")):
            raise _err(n, line.split()[0])
        startup = _parse_startup_directive(line, n)
        if startup is not None:
            blocks.append(startup)
            continue
        if not line.startswith("SecRule"):
            raise _err(n, line.split()[0])
        m = _RULE_RE.match(line)
        if m is None:
            raise ParseError(
                f"line {n}: {line.split()[0]} is not a runtime-exclusion"
                ' rule the sandbox evaluates — expected'
                ' SecRule VARS "@op arg" "actions" (endpoint conditions,'
                " chain, ctl) or a SecRuleRemoveById /"
                " SecRuleUpdateTargetById exclusion directive")
        variables, op, actions = m.group(1), m.group(2), m.group(3) or ""
        stanza = _parse_stanza(n, variables, op)
        phase, rule_id, ctls, chain = _parse_actions(n, actions)
        if open_block is None:
            if phase is None:
                raise ParseError(f"line {n}: no phase action — the sandbox"
                                 " needs the rule's phase to check ctl"
                                 " reachability")
            open_block = {"id": rule_id, "line": n, "phase": phase,
                          "stanzas": [stanza], "ctls": list(ctls),
                          "source": line}
        else:
            # a chained stanza inherits the block's phase; its ctl
            # actions collect (ModSecurity executes them all)
            open_block["stanzas"].append(stanza)
            open_block["ctls"].extend(ctls)
        if not chain:
            blocks.append(open_block)
            open_block = None
    if open_block is not None:
        raise ParseError(f"line {open_block['line']}: unterminated chain")
    return blocks


# ----------------------------------------------------------- evaluator

def _parse_startup_directive(line: int, line_no: int) -> dict | None:
    """SecRuleRemoveById / SecRuleUpdateTargetById / SecRuleRemoveByTag /
    SecRuleUpdateTargetByTag: STARTUP-time exclusion directives — no
    condition, applied at config load, so they hit every request before
    any phase. Modelled as a stanza-less (unconditional) block at phase 1:
    no phase-reachability penalty, because a startup removal disarms the
    rule everywhere. SecRuleUpdateTarget* without a negated target ADDS
    a target — not an exclusion, refused."""
    parts = line.split(None, 1)
    head = parts[0]
    rest = parts[1].strip() if len(parts) > 1 else ""
    spec = rest.strip('"').strip()
    if head == "SecRuleRemoveById":
        m = _RANGE_RE.match(spec)
        if not m:
            raise ParseError(f"line {line_no}: bad SecRuleRemoveById"
                             f" {spec!r}")
        ctls = [("byid", int(m.group(1)), int(m.group(2) or m.group(1)))]
    elif head == "SecRuleRemoveByTag":
        ctls = [("bytag", spec, None)]
    elif head in ("SecRuleUpdateTargetById", "SecRuleUpdateTargetByTag"):
        bits = rest.split(None, 1)
        if len(bits) != 2 or not bits[1].strip().startswith('"!'):
            raise _err(line_no, head + " (a non-negated target ADDS a"
                       " target — the sandbox evaluates exclusions only)")
        target = bits[1].strip()[2:-1] if bits[1].strip().endswith('"') \
            else bits[1].strip()[2:]
        if head == "SecRuleUpdateTargetById":
            m = _RANGE_RE.match(bits[0].strip())
            if not m:
                raise ParseError(f"line {line_no}: bad"
                                 f" SecRuleUpdateTargetById {bits[0]!r}")
            ctls = [("target", int(m.group(1)),
                     int(m.group(2) or m.group(1)), target)]
        else:
            ctls = [("bytag", bits[0].strip('"'), target)]
    else:
        return None
    return {"id": None, "line": line_no, "phase": 1, "stanzas": [],
            "ctls": ctls, "source": line}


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

    Returns one cost card per block in the candidates-lens grammar, plus
    the aggregate: the requests the whole paste would unblock at the
    project's threshold (union — ModSecurity applies every matching
    rule's ctl actions)."""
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

    cards, unblocked = [], set()
    for b in blocks:
        matched = [r for r in requests
                   if all(_stanza_match(r, s) for s in b["stanzas"])]
        silenced = [a for r in matched for a in by_uid.get(r["unique_id"], ())
                    if any(_ctl_covers(c, a) for c in b["ctls"])]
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
        # the aggregate is "the paste as written": FP unblocks AND attack
        # slips — the WAF does not know the analyst's labels, so a red
        # rule's slips count too (the card says do-not-write; the number
        # says what deploying the paste as-is would do)
        unblocked.update(cost["unblock_uids"])
        unblocked.update(cost["tp_slips"])
        warning = ""
        if not matched:
            warning = (f"this condition never matches any of the"
                       f" {len(requests):,} ingested requests — a typo, or"
                       " a package written for a different setup?")
        elif not silenced:
            warning = ("the condition matches"
                       f" {len(matched):,} request(s) but the ctl actions"
                       " silence nothing on this traffic")
        cards.append({"id": b["id"], "line": b["line"], "phase": b["phase"],
                      "stanzas": b["stanzas"], "ctls": b["ctls"],
                      "source": b.get("source", ""),
                      "n_matched": len(matched), "n_silenced": len(silenced),
                      "dead_rules": dead_ids, "cost": cost,
                      "verdict": _cost_verdict(cost),
                      "reason": _cost_reason(cost), "warning": warning})
    blocked_before = sum(1 for s in scores.values() if s >= threshold)
    return {"cards": cards, "n_rules": len(blocks),
            "blocked_before": blocked_before,
            "blocked_after": blocked_before - len(unblocked),
            "unblocked": len(unblocked), "threshold": threshold}
