"""Analysis: score distributions, FP clusters, hunting views.

Mirrors the netnea tutorial-8 methodology:
- score distribution (modsec-positive-stats.rb)
- clusters ranked by score mass, with label confirmation status
- payload hunts, outliers, pivots
- request parameter reconstruction from alert evidence
"""
from __future__ import annotations

import collections
import re
from typing import Iterable

from . import db
from .parsers import body_from_data, is_custom_rule, parse_urlencoded

# ---------------------------------------------------------- uri normalization

_UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-"
                     r"[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
_LONG_HEX_RE = re.compile(r"^[0-9a-fA-F]{12,}$")
_LONG_TOKEN_RE = re.compile(r"^[A-Za-z0-9._~+=-]{20,}$")


def uri_pattern(uri: str | None) -> str:
    """Normalize a URI for (URI, target) grouping.

    REST APIs put a unique id in the path and tokens in the query:
    /api/ciphers/2f0daa45-... or /notifications/hub?access_token=<JWT> —
    every request looks like a different endpoint and the sub-splits explode.
    The pattern keeps what identifies the endpoint, collapses the rest:
    query strings are dropped, uuid / long-hex / long-token path segments
    become {id}. Short and numeric segments (like Drupal's /node/8) stay."""
    if not uri:
        return ""
    path = uri.split("?", 1)[0]
    out = []
    for seg in path.split("/"):
        if _UUID_RE.match(seg) or _LONG_HEX_RE.match(seg) or _LONG_TOKEN_RE.match(seg):
            out.append("{id}")
        else:
            out.append(seg)
    return "/".join(out)

FP = "false-positive"
TP = "true-positive"


# ------------------------------------------------------------ distribution

def distribution(rows: Iterable[dict], key_in: str = "score_in") -> dict:
    """Score distribution like modsec-positive-stats.rb."""
    rows = list(rows)
    scores = [r[key_in] for r in rows if r.get(key_in) is not None]
    missing = len(rows) - len(scores)
    total = len(rows)
    freq = collections.Counter(scores)
    stats = {}
    if scores:
        n = len(scores)
        mean = sum(scores) / n
        s = sorted(scores)
        median = (s[(n - 1) // 2] + s[n // 2]) / 2.0
        var = sum((x - mean) ** 2 for x in scores) / n
        stats = {"avg": mean, "median": median, "stddev": var ** 0.5}
    return {
        "total": total, "missing": missing,
        "freq": dict(sorted(freq.items())),
        "sum": sum(scores), **stats,
    }


def blocked_count(rows: list[dict], threshold: int, key_in: str = "score_in") -> int:
    return sum(1 for r in rows if (r.get(key_in) or 0) >= threshold)


# ---------------------------------------------------------------- clusters

def clusters(pid: int) -> list[dict]:
    """One cluster per rule_id, ranked by score mass.

    Label confirmation: how much of the cluster's alert mass sits on
    FP-labeled / TP-labeled / unreviewed requests.
    """
    agg: dict[int, dict] = {}
    for a in db.crs_alerts_iter(pid):
        c = agg.setdefault(a["rule_id"], {
            "rule_id": a["rule_id"], "msg": a["msg"], "pl": a["pl"],
            "attack_class": a["attack_class"], "n": 0, "mass": 0,
            "uids": set(), "uid_targets": set(),
            "uris": collections.Counter(), "targets": collections.Counter(),
            "mass_fp": 0, "mass_tp": 0, "mass_unreviewed": 0,
            "n_fp": 0, "n_tp": 0, "n_unreviewed": 0,
        })
        lab = a["label"]
        c["n"] += 1
        c["mass"] += a["points"]
        c["uids"].add(a["unique_id"])
        c["uid_targets"].add((a["unique_id"], a["target"]))
        c["uris"][a["uri"]] += 1
        c["targets"][a["target"]] += 1
        if lab == FP:
            c["mass_fp"] += a["points"]; c["n_fp"] += 1
        elif lab == TP:
            c["mass_tp"] += a["points"]; c["n_tp"] += 1
        else:
            c["mass_unreviewed"] += a["points"]; c["n_unreviewed"] += 1

    out = []
    for c in agg.values():
        c["reqs"] = len(c["uids"])
        c["n_unique"] = len(c["uid_targets"])
        c["uids"] = None  # not serializable; drop
        c["uid_targets"] = None
        c["n_uris"] = len(c["uris"])
        c["n_targets"] = len(c["targets"])
        out.append(c)
    out.sort(key=lambda c: (-c["mass"], -c["n"]))
    return out


def is_param_name(pid: int, value: str) -> bool:
    """Project-wide: does this value appear as a parameter name — an
    ARGS:<value> or ARGS_NAMES:<value> target on some CRS alert? (The
    cluster page uses the cluster-scoped equivalent for its payload rows.)"""
    if not value:
        return False
    with db.get_db() as conn:
        row = conn.execute(
            "SELECT 1 FROM alerts WHERE project_id=? AND rule_id >= 900000"
            " AND (target=? OR target=?) LIMIT 1",
            (pid, f"ARGS:{value}", f"ARGS_NAMES:{value}")).fetchone()
    return row is not None


def worklist_summary(pid: int, threshold: int = 5) -> dict:
    """Headline counters for the Worklist page: what awaits judgment and
    what is already judged. A blind spot is a blocked request (score >=
    threshold) that still carries an unreviewed CRS alert — traffic the WAF
    stopped that nobody has judged yet (same definition the (endpoint,
    target) worklist uses)."""
    scores = {r["unique_id"]: r["score_in"] or 0 for r in db.requests_iter(pid)}
    unreviewed_alerts = unreviewed_mass = fp_alerts = fp_mass = tp_alerts = 0
    unrev_uids = set()
    for a in db.crs_alerts_iter(pid):
        lab = a["label"]
        if lab is None:
            unreviewed_alerts += 1
            unreviewed_mass += a["points"]
            unrev_uids.add(a["unique_id"])
        elif lab == FP:
            fp_alerts += 1
            fp_mass += a["points"]
        elif lab == TP:
            tp_alerts += 1
    blind = sum(1 for u in unrev_uids if scores.get(u, 0) >= threshold)
    return {"unreviewed_alerts": unreviewed_alerts,
            "unreviewed_mass": unreviewed_mass,
            "fp_alerts": fp_alerts, "fp_mass": fp_mass,
            "tp_alerts": tp_alerts, "blind_spot_requests": blind}


def _cluster_alerts(pid: int, rule_id: int,
                    all_alerts: list[dict] | None) -> list[dict]:
    """The cluster's alerts: filtered from the caller's prefetch, or fetched."""
    if all_alerts is not None:
        return [a for a in all_alerts if a["rule_id"] == rule_id]
    return list(db.crs_alerts_iter(pid, rule_id))


def _project_alerts(pid: int, all_alerts: list[dict] | None) -> list[dict]:
    """The project's full alert list: the caller's prefetch, or one fetch."""
    return all_alerts if all_alerts is not None else list(db.crs_alerts_iter(pid))


def _cluster_scan(alerts: list[dict]) -> dict:
    """One pass over a cluster's alerts: the hunt tables.

    Combos are (uri pattern, target) sub-splits; combo_exact_uris keeps the
    literal URIs each pattern row covers (TPs can hide in there) and
    exact_combos the literal (uri, target) pairs the ladder's per-combo
    exclusions need; payload_params records which parameter names carry
    each value."""
    uris = collections.Counter()
    targets = collections.Counter()
    payloads = collections.Counter()        # distinct full payloads
    payload_labels = collections.defaultdict(collections.Counter)
    payload_uids = collections.defaultdict(set)
    payload_params = collections.defaultdict(set)   # value -> parameter names carrying it
    combos = collections.Counter()           # (uri pattern, target) sub-splits
    combo_labels = collections.defaultdict(collections.Counter)
    combo_uids = collections.defaultdict(set)
    combo_exact_uris = collections.defaultdict(set)
    exact_combos = set()
    uids = set()
    mass = 0
    for a in alerts:
        uris[a["uri"]] += 1
        targets[a["target"]] += 1
        ck = (uri_pattern(a["uri"]), a["target"])
        combos[ck] += 1
        combo_uids[ck].add(a["unique_id"])
        combo_exact_uris[ck].add(a["uri"])
        exact_combos.add((a["uri"], a["target"]))
        lab = a["label"] or "unreviewed"
        combo_labels[ck][lab] += 1
        val = a["full_value"] if a["full_value"] is not None else a["matched_value"]
        if val is not None:
            payloads[val] += 1
            payload_uids[val].add(a["unique_id"])
            payload_labels[val][lab] += 1
            if a["target"].startswith(("ARGS:", "ARGS_NAMES:")):
                payload_params[val].add(a["target"].split(":", 1)[1])
        uids.add(a["unique_id"])
        mass += a["points"]
    return {
        "uris": uris, "targets": targets,
        "payloads": payloads, "payload_labels": payload_labels,
        "payload_uids": payload_uids, "payload_params": payload_params,
        "combos": combos, "combo_labels": combo_labels,
        "combo_uids": combo_uids, "combo_exact_uris": combo_exact_uris,
        "exact_combos": exact_combos, "uids": uids, "mass": mass,
    }


def _residual_rules(project_alerts: list[dict], rule_id: int,
                    affected: set) -> list:
    """Which OTHER rules fire on the affected requests? (residual evidence)"""
    uid_rules = collections.defaultdict(set)
    for a in project_alerts:
        uid_rules[a["unique_id"]].add(a["rule_id"])
    residual = collections.Counter()
    for uid in affected:
        for rid in uid_rules[uid]:
            if rid != rule_id:
                residual[rid] += 1
    return residual.most_common()


def _cross_rule_occurrences(project_alerts: list[dict], rule_id: int,
                            payload_keys: set, combo_keys: set) -> tuple[dict, dict]:
    """Cross-rule occurrences (the "relate" view) for payloads and combos:
    the same payload / (uri, target) under OTHER rules."""
    x_payloads = {v: {"rules": collections.Counter(), "reqs": set()}
                  for v in payload_keys}
    x_combos = {k: {"rules": collections.Counter(), "reqs": set()}
                for k in combo_keys}
    for a in project_alerts:
        val = a["full_value"] if a["full_value"] is not None else a["matched_value"]
        if val in x_payloads:
            x_payloads[val]["rules"][a["rule_id"]] += 1
            x_payloads[val]["reqs"].add(a["unique_id"])
        ck = f"{uri_pattern(a['uri'])}\t{a['target']}"
        if ck in x_combos:
            x_combos[ck]["rules"][a["rule_id"]] += 1
            x_combos[ck]["reqs"].add(a["unique_id"])
    return x_payloads, x_combos


def _payload_rows(s: dict, x_payloads: dict, known: dict,
                  rule_id: int, targets: collections.Counter) -> list[dict]:
    param_names = {t.split(":", 1)[1] for t, _ in targets.most_common()
                   if t.startswith(("ARGS:", "ARGS_NAMES:"))}
    rows = []
    for v, c in s["payloads"].most_common():
        x = x_payloads[v]
        other_rules = [r for r, _ in x["rules"].most_common() if r != rule_id]
        rows.append({
            "value": v, "count": c, "reqs": len(s["payload_uids"][v]),
            "labels": dict(s["payload_labels"][v]),
            "verdict": known.get(("payload", v)),
            "x_reqs": len(x["reqs"]), "x_rules": other_rules,
            # a payload value that IS a parameter name (ARGS_NAMES name echo):
            # the analyst's judgment is about the PARAMETER — offer param scope
            "is_param": v in param_names,
            # which parameter(s) carry this value (e.g. 'node/8' is carried by
            # entities[] — makes parameter-scope confirmations self-explanatory)
            "params": sorted(s["payload_params"].get(v, set())),
        })
    return rows


def _combo_rows(s: dict, x_combos: dict, known: dict, rule_id: int) -> list[dict]:
    rows = []
    for (u, t), c in s["combos"].most_common():
        x = x_combos[f"{u}\t{t}"]
        other_rules = [r for r, _ in x["rules"].most_common() if r != rule_id]
        exact = sorted(s["combo_exact_uris"][(u, t)])
        rows.append({
            "uri": u, "target": t, "count": c,
            "reqs": len(s["combo_uids"][(u, t)]),
            "labels": dict(s["combo_labels"][(u, t)]),
            "verdict": known.get(("combo", f"{u}\t{t}")),
            "x_reqs": len(x["reqs"]), "x_rules": other_rules,
            # a pattern row covers N literal URIs — the dropdown lists them
            "n_uris": len(exact),
            "uri_examples": exact[:3],
            "uri_list": exact[:100],
        })
    return rows


def cluster_detail(pid: int, rule_id: int,
                   all_alerts: list[dict] | None = None) -> dict | None:
    """Cluster facts + payload hunt + sub-splits + residual evidence.

    `all_alerts`: the project's full alert list, prefetched by callers that
    analyze several clusters without re-querying the DB each time. When omitted
    the alerts are fetched here (same behaviour)."""
    alerts = _cluster_alerts(pid, rule_id, all_alerts)
    if not alerts:
        return None
    project_alerts = _project_alerts(pid, all_alerts)
    s = _cluster_scan(alerts)

    # unknown/legacy label values count as unreviewed — the judgment is
    # still owed, and n_fp + n_tp + n_unreviewed always sums to n
    label_counts = collections.Counter(
        a["label"] if a["label"] in (FP, TP) else "unreviewed" for a in alerts)
    mass_fp = sum(a["points"] for a in alerts if a["label"] == FP)
    # unique (request, target) matches: alerts collapse when a request submits
    # the same parameter several times (array params / parameter pollution)
    unique_matches = len({(a["unique_id"], a["target"]) for a in alerts})

    known = {(v["kind"], v["value"]): v for v in db.verdicts(pid)}
    x_payloads, x_combos = _cross_rule_occurrences(
        project_alerts, rule_id, set(s["payloads"]),
        {f"{u}\t{t}" for u, t in s["combos"]})

    return {
        "rule_id": rule_id,
        "msg": alerts[0]["msg"], "pl": alerts[0]["pl"],
        "attack_class": alerts[0]["attack_class"],
        "tags": alerts[0]["tags_list"],
        "severity": alerts[0]["severity"],
        "n": len(alerts), "mass": s["mass"], "reqs": len(s["uids"]),
        "n_fp": label_counts[FP], "n_tp": label_counts[TP],
        "n_unreviewed": label_counts["unreviewed"],
        "mass_fp": mass_fp,
        "n_unique_matches": unique_matches,
        "n_duplicate_alerts": len(alerts) - unique_matches,
        "uids": s["uids"],
        "uris": s["uris"].most_common(),
        "targets": s["targets"].most_common(),
        "payloads": _payload_rows(s, x_payloads, known, rule_id, s["targets"]),
        "combos": _combo_rows(s, x_combos, known, rule_id),
        "combo_keys": set(s["combos"]),          # (pattern, target) tuples
        "n_exact_combos": len(s["exact_combos"]),   # literal URIs: what per-combo
        "exact_combos": sorted(s["exact_combos"]),  # exclusions would really cost
        "residual_rules": _residual_rules(project_alerts, rule_id, s["uids"]),
        "outliers": sorted(((t, c) for t, c in s["targets"].items() if c <= 5),
                           key=lambda kv: kv[1]),
    }


def combo_uids(pid: int, rule_id: int, uri: str, target: str) -> list[str]:
    """Requests of a cluster's (URI, target) sub-split — labeling scope.

    Accepts a pattern (as displayed: query stripped, ids collapsed) or a
    literal URI; patterns label every request of the group."""
    return sorted({a["unique_id"] for a in db.crs_alerts_iter(pid, rule_id)
                   if (a["uri"] == uri or uri_pattern(a["uri"]) == uri)
                   and a["target"] == target})


def value_uids(pid: int, rule_id: int, value: str) -> list[str]:
    """Requests of a cluster carrying a given payload value — labeling scope."""
    out = set()
    for a in db.crs_alerts_iter(pid, rule_id):
        v = a["full_value"] if a["full_value"] is not None else a["matched_value"]
        if v == value:
            out.add(a["unique_id"])
    return sorted(out)


# ------------------------------------------------------------- source IPs

def _pattern_matcher(kind: str, value: str):
    """Alert predicate for a generalizable verdict pattern.

    kind: 'payload' (value = payload string), 'combo' (value = "uri<TAB>target"),
    'param' (value = parameter name: name echo + its values)."""
    if kind == "combo":
        uri, target = value.split("\t", 1)
        return lambda a: (a["uri"] == uri or uri_pattern(a["uri"]) == uri) \
                          and a["target"] == target
    if kind == "param":
        # parameter scope: the whole parameter (name echo + its values),
        # wherever it occurs — a param verdict is about the parameter, not one value
        return lambda a: a["target"] in (f"ARGS:{value}", f"ARGS_NAMES:{value}")
    if kind == "payload":
        def match(a):
            v = a["full_value"] if a["full_value"] is not None else a["matched_value"]
            return v == value
        return match
    raise ValueError(f"unknown verdict kind: {kind}")


def pattern_matches(pid: int, kind: str, value: str) -> dict:
    """All occurrences of a generalizable verdict pattern, across ALL rules.

    This is the "relate" engine: a payload verdict on one rule's cluster view
    also covers the same payload firing under other rules / on other requests.
    kind: 'payload' (value = payload string), 'combo' (value = "uri<TAB>target"),
    'param' (value = parameter name).
    """
    uids: set = set()
    rules: collections.Counter = collections.Counter()
    uris: collections.Counter = collections.Counter()
    targets: collections.Counter = collections.Counter()
    n_alerts = 0

    match = _pattern_matcher(kind, value)
    for a in db.crs_alerts_iter(pid):
        if match(a):
            n_alerts += 1
            uids.add(a["unique_id"])
            rules[a["rule_id"]] += 1
            uris[a["uri"]] += 1
            targets[a["target"]] += 1
    return {"uids": sorted(uids), "rules": rules.most_common(),
            "uris": uris.most_common(), "targets": targets.most_common(),
            "alerts": n_alerts, "requests": len(uids)}


def verdicts_with_coverage(pid: int) -> list[dict]:
    """All recorded verdict patterns with live coverage (for the Verdicts tab)."""
    out = []
    for v in db.verdicts(pid):
        cov = pattern_matches(pid, v["kind"], v["value"])
        out.append({**v, "coverage": cov})
    return out


def _matching_alerts(pid: int, kind: str, value: str) -> list[dict]:
    """Alerts a pattern touches. Withdrawn kinds (the removed IP-verdict
    fast path) match nothing: the ledger shows their history, not live
    coverage they can no longer define."""
    if kind not in ("payload", "combo", "param"):
        return []
    return alerts_for_pattern(pid, kind, value)


def deleted_verdicts_with_coverage(pid: int) -> list[dict]:
    """Withdrawn verdict patterns, each with the labels it left operative.

    Deletion withdraws the judgment but never orphans it: the reason stays,
    next to a live count of the alerts still carrying the labels this
    pattern applied (and that nothing re-judged since)."""
    out = []
    for v in db.deleted_verdicts(pid):
        still = [a for a in _matching_alerts(pid, v["kind"], v["value"])
                 if a["label"] == v["label"]]
        out.append({**v,
                    "live_labels": len(still),
                    "live_requests": len({a["unique_id"] for a in still})})
    return out


def _ip_alert_counts(pid: int, stats: dict) -> None:
    """Attribute each alert to its request's source IP, in place."""
    alerts_per_uid = collections.Counter()
    for a in db.crs_alerts_iter(pid):
        alerts_per_uid[a["unique_id"]] += 1
    uid_ip = {r["unique_id"]: r["client_ip"] or "?" for r in db.requests_iter(pid)}
    for uid, n in alerts_per_uid.items():
        ip = uid_ip.get(uid)
        if ip in stats:
            stats[ip]["alerts"] += n


def ip_overview(pid: int, threshold: int = 5) -> list[dict]:
    """Per-source-IP analytics: request/alert/score mass and label status.

    IPs are not identities and have no labeling shortcut; every alert is
    judged through the same alert/payload/combo workflows as any other traffic.
    """
    stats: dict[str, dict] = {}
    derived = request_stats(pid)
    for r in db.requests_iter(pid):
        ip = r["client_ip"] or "?"
        s = stats.setdefault(ip, {
            "ip": ip, "requests": 0, "score_mass": 0, "alerts": 0,
            "blocked": 0, "labels": collections.Counter(),
        })
        s["requests"] += 1
        s["score_mass"] += r["score_in"] or 0
        if (r["score_in"] or 0) >= threshold:
            s["blocked"] += 1
        s["labels"][derived.get(r["unique_id"], {}).get("verdict", "no-alerts")] += 1
    _ip_alert_counts(pid, stats)
    out = sorted(stats.values(), key=lambda s: (-s["score_mass"], -s["requests"]))
    for s in out:
        s["labels"] = dict(s["labels"])
    return out


def outliers(pid: int, max_count: int = 5) -> list[dict]:
    """(rule, target) pairs with few hits — where unusual FPs or attacks hide."""
    pairs = collections.Counter()
    sample = {}
    for a in db.crs_alerts_iter(pid):
        k = (a["rule_id"], a["target"])
        pairs[k] += 1
        if k not in sample:
            sample[k] = a
    return [
        {"rule_id": rid, "target": t, "count": c,
         "msg": sample[(rid, t)]["msg"], "uri": sample[(rid, t)]["uri"],
         "unique_id": sample[(rid, t)]["unique_id"],
         "full_value": sample[(rid, t)]["full_value"] or sample[(rid, t)]["matched_value"]}
        for (rid, t), c in sorted(pairs.items()) if c <= max_count
    ]


# ------------------------------------------------------------- duplicates

def _identical_groups(per_req: dict) -> dict[tuple, dict]:
    """Byte-identical alert groups (same rule, target, matched and full value)
    with more than one instance — one alert per parameter instance, e.g.
    a request with nine ids[] parameters produces nine identical alerts."""
    identical: dict[tuple, dict] = {}
    for uid, alerts in per_req.items():
        cnt = collections.Counter((a["rule_id"], a["target"], a["matched_value"],
                                   a["full_value"]) for a in alerts)
        for (rule, target, mv, fv), c in cnt.items():
            if c > 1:
                d = identical.setdefault((rule, target),
                                         {"groups": 0, "requests": set(), "max": 0, "alerts": 0})
                d["groups"] += 1
                d["requests"].add(uid)
                d["max"] = max(d["max"], c)
                d["alerts"] += c
    return identical


def _hpp_groups(per_req: dict) -> dict[str, dict]:
    """Parameter pollution: the same ARGS param, distinct values in one request
    (submitted more than once — e.g. in the query string AND the POST body)."""
    hpp: dict[str, dict] = {}
    for uid, alerts in per_req.items():
        per_param = collections.defaultdict(list)
        for a in alerts:
            if a["target"].startswith("ARGS:"):
                per_param[a["target"][5:]].append(a)
        for name, al in per_param.items():
            distinct = sorted({a["full_value"] for a in al
                               if a["full_value"] is not None})
            if len(distinct) > 1:
                d = hpp.setdefault(name, {"requests": set(), "values": set()})
                d["requests"].add(uid)
                d["values"].update(distinct[:5])
    return hpp


def duplicates_report(pid: int) -> dict:
    """Duplicate / multiplicity report over all alerts.

    Two distinct phenomena — both are REAL WAF behaviour and both contribute
    to the anomaly score (never drop alerts for scoring):

    1. *identical* — byte-identical alerts on the same request: one alert per
       parameter instance (array syntax: a request with nine ids[] parameters
       produces nine identical ARGS_NAMES:ids[] alerts). From access+error
       logs alone these are indistinguishable from genuine log duplication;
       the WAF behaviour explanation (one per instance) is the sound default.

    2. *hpp* — the same ARGS:<name> target firing with several DISTINCT values
       within one request: the parameter was submitted more than once with
       different values (e.g. in the query string AND the POST body). This is
       the true HTTP Parameter Pollution signature — and exactly what rule
       921180 detects, so the report cross-links it.
    """
    per_req = collections.defaultdict(list)
    for a in db.crs_alerts_iter(pid):
        per_req[a["unique_id"]].append(a)

    identical = _identical_groups(per_req)
    hpp = _hpp_groups(per_req)

    # cross-link: rule 921180 detections per parameter name
    hpp_rule: dict[str, set] = collections.defaultdict(set)
    for a in db.crs_alerts_iter(pid, 921180):
        if a["target"].startswith("TX:paramcounter_ARGS_NAMES:"):
            hpp_rule[a["target"].split("ARGS_NAMES:", 1)[1]].add(a["unique_id"])

    return {
        "identical": [
            {"rule_id": r, "target": t, "groups": d["groups"],
             "requests": len(d["requests"]), "max_instances": d["max"],
             "alerts": d["alerts"]}
            for (r, t), d in sorted(identical.items(),
                                    key=lambda kv: -kv[1]["alerts"])
        ],
        "hpp": [
            {"param": name, "requests": len(d["requests"]),
             "values": sorted(d["values"])[:4],
             "hpp_rule_requests": len(hpp_rule.get(name, set()))}
            for name, d in sorted(hpp.items(), key=lambda kv: -len(kv[1]["requests"]))
        ],
    }


# ------------------------------------------------------- pivot / hunt

DIMENSIONS = {
    "rule_id": ("Rule ID", lambda a: str(a["rule_id"])),
    "msg": ("Rule message", lambda a: a["msg"]),
    "uri": ("URI", lambda a: a["uri"]),
    "target": ("Target (collection or parameter)", lambda a: a["target"]),
    "param": ("Parameter name", lambda a: a["target"].split(":", 1)[1]
              if ":" in a["target"] else f"(whole {a['target']})"),
    "collection": ("Collection", lambda a: a["target"].split(":", 1)[0]),
    "value": ("Payload value", lambda a: (a["full_value"] if a["full_value"] is not None else a["matched_value"]) or ""),
    "severity": ("Severity", lambda a: a["severity"]),
    "attack_class": ("Attack class", lambda a: a["attack_class"] or "?"),
    "pl": ("Paranoia level", lambda a: str(a["pl"])),
}

# One line of orientation per pivot dimension, shown under the Group-by
# filter — the target hierarchy (collection → parameter → payload) is the
# part analysts consistently find confusing, so say it in plain words.
DIMENSION_HELP = {
    "rule_id": "One row per rule that fired, heaviest score mass first.",
    "msg": "One row per distinct rule message.",
    "uri": "One row per endpoint pattern — query strings stripped, id segments collapse to {id}.",
    "target": "Where the rule looked: a whole collection (REQUEST_BODY, ARGS, "
              "REQUEST_COOKIES…) or one parameter inside it (ARGS:ids[]). This is "
              "the raw target string — use Collection or Parameter name to split "
              "the hierarchy.",
    "param": "The parameter name inside the target (ARGS:ids[] → ids[]). "
             "Collection-level targets like REQUEST_BODY have no parameter inside "
             "them — they show as (whole REQUEST_BODY).",
    "collection": "The collection the target belongs to: REQUEST_BODY, ARGS, "
                  "REQUEST_COOKIES… ARGS:ids[] belongs to ARGS; REQUEST_BODY is its "
                  "own collection.",
    "value": "The payload — the matched content inside the parameter (or inside "
             "the collection itself, for collection-level targets like REQUEST_BODY).",
    "severity": "One row per severity (CRITICAL = 5 points, ERROR = 4, WARNING = 3, "
                "NOTICE = 2).",
    "attack_class": "One row per attack class (attack-sqli, attack-rce…).",
    "pl": "One row per paranoia level.",
}

# The dropdown groups the dimensions so the target hierarchy reads as a
# hierarchy: collection → parameter → payload, with Target as the raw string.
DIM_GROUPS = [
    ("Target hierarchy — where the match lives",
     ["target", "collection", "param", "value"]),
    ("Rule", ["rule_id", "msg", "attack_class", "severity", "pl"]),
    ("Request", ["uri"]),
]


def _pivot_label_fn(dimension: str):
    """Return the grouping key function, falling back to rule id."""
    if dimension not in DIMENSIONS:
        dimension = "rule_id"
    if dimension == "uri":
        return lambda a: uri_pattern(a["uri"])
    return DIMENSIONS[dimension][1]


def _pivot_matches(a: dict, q: str | None) -> bool:
    """Whether an alert carries the optional case-insensitive hunt text."""
    if not q:
        return True
    text = (str(a["rule_id"]) + " " + (a["msg"] or "") + " " + (a["uri"] or "") + " " +
            (a["target"] or "") + " " + (a["full_value"] or "") + " " +
            (a["matched_value"] or ""))
    return q.lower() in text.lower()


def pivot(pid: int, dimension: str, q: str | None = None,
          threshold: int = 5) -> dict:
    """Group alerts by a dimension, optionally filtered by substring.

    Rows carry the same context as the hotspots worklist — label badges, FP
    mass, WAF-blocked request count, the rules involved and a sample request —
    so the hunt table can pivot/correlate exactly like the requests/clusters
    pages. URI groups collapse to the endpoint pattern (ids/query stripped).

    Returns {"rows": [...], "alerts", "mass", "requests", "blocked"} — the
    totals count DISTINCT requests (a request appearing in several groups is
    counted once), never the sum of per-group counts.
    """
    label_fn = _pivot_label_fn(dimension)
    with db.get_db() as conn:
        scores = {r["unique_id"]: r["score_in"] or 0 for r in conn.execute(
            "SELECT unique_id, score_in FROM requests WHERE project_id=?", (pid,))}
    groups: dict[str, dict] = {}
    all_reqs: set = set()
    for a in db.crs_alerts_iter(pid):
        if not _pivot_matches(a, q):
            continue
        all_reqs.add(a["unique_id"])
        key = label_fn(a)
        g = groups.setdefault(key, {
            "n": 0, "mass": 0, "mass_fp": 0, "reqs": set(),
            "labels": collections.Counter(), "rules": collections.Counter(),
            "sample": a["unique_id"]})
        g["n"] += 1
        g["mass"] += a["points"]
        if a["label"] == FP:
            g["mass_fp"] += a["points"]
        g["reqs"].add(a["unique_id"])
        g["labels"][a["label"] or "unreviewed"] += 1
        g["rules"][a["rule_id"]] += 1
    out = []
    for key, g in groups.items():
        blocked = sum(1 for u in g["reqs"] if scores.get(u, 0) >= threshold)
        out.append({
            "key": key, "n": g["n"], "mass": g["mass"], "mass_fp": g["mass_fp"],
            "reqs": len(g["reqs"]), "blocked": blocked,
            "labels": dict(g["labels"]), "rules": g["rules"].most_common(),
            "sample": g["sample"],
        })
    out.sort(key=lambda r: (-r["mass"], -r["n"]))
    return {"rows": out,
            "alerts": sum(r["n"] for r in out),
            "mass": sum(r["mass"] for r in out),
            "requests": len(all_reqs),
            "blocked": sum(1 for u in all_reqs if scores.get(u, 0) >= threshold)}


# ------------------------------------------------------------- correlate

CORRELATE_KINDS = ("ip", "value", "uri", "combo", "target")
CORRELATE_WHY = {
    "ip": "source IP",
    "value": "payload value",
    "uri": "endpoint pattern",
    "combo": "(endpoint, target) combo",
    "target": "target",
}


def _correlation_alert_value(a: dict):
    return a["full_value"] if a["full_value"] is not None else a["matched_value"]


def _correlation_alert_pred(kind: str, value: str, target: str):
    """Select the alert evidence for one correlation kind."""
    if kind == "ip":
        return lambda a: False
    if kind == "value":
        return lambda a: _correlation_alert_value(a) == value
    if kind == "uri":
        return lambda a: uri_pattern(a["uri"]) == value
    if kind == "combo":
        return lambda a: uri_pattern(a["uri"]) == value and a["target"] == target
    return lambda a: a["target"] == value


def _correlation_request_matches(r: dict, kind: str, value: str,
                                 matched_uids: set) -> bool:
    """IP and URI correlations include requests; the rest use alert evidence."""
    if kind == "ip":
        return (r["client_ip"] or "") == value
    if kind == "uri":
        return uri_pattern(r["uri"]) == value
    return r["unique_id"] in matched_uids


def _correlation_request_row(r: dict, alerts: list[dict], derived: dict) -> dict:
    st = derived.get(r["unique_id"], {"verdict": "no-alerts"})
    return {
        "unique_id": r["unique_id"], "method": r["method"], "uri": r["uri"],
        "status": r["status"], "score_in": r["score_in"], "ts": r["ts"],
        "client_ip": r["client_ip"], "verdict": st.get("verdict", "no-alerts"),
        "n_alerts": len(alerts), "mass": sum(a["points"] for a in alerts),
        "rules": sorted({a["rule_id"] for a in alerts}),
    }


def _correlation_requests(pid: int, kind: str, value: str, alerts: list[dict],
                          pred, derived: dict) -> tuple[list[dict], list[dict]]:
    """Build the request rows and retain the alert evidence behind them."""
    by_uid = collections.defaultdict(list)
    for a in alerts:
        by_uid[a["unique_id"]].append(a)
    matched_alerts = [a for a in alerts if pred(a)]
    matched_uids = {a["unique_id"] for a in matched_alerts}
    reqs = []
    for r in db.requests_iter(pid):
        if not _correlation_request_matches(r, kind, value, matched_uids):
            continue
        reqs.append(_correlation_request_row(
            r, by_uid.get(r["unique_id"], []), derived))
    reqs.sort(key=lambda r: -(r["score_in"] or 0))
    return reqs, matched_alerts


def correlate(pid: int, kind: str, value: str, target: str = "",
              threshold: int = 5) -> dict | None:
    """Everything in the project sharing one analyst-chosen value — the
    'Correlate' pivot: start from any datum, see every request connected to it.

    kind=ip     -> all requests from a source IP
    kind=value  -> all requests carrying a payload value (across ALL rules)
    kind=uri    -> all requests hitting an endpoint pattern
    kind=combo  -> all requests with a (uri pattern, target) pair (ALL rules)
    kind=target -> all requests whose alerts touch a target collection:param
    """
    if not value or kind not in CORRELATE_KINDS:
        return None
    alerts = list(db.crs_alerts_iter(pid))
    pred = _correlation_alert_pred(kind, value, target)
    reqs, matched_alerts = _correlation_requests(
        pid, kind, value, alerts, pred, request_stats(pid))
    verdicts = collections.Counter(r["verdict"] for r in reqs)
    rules_on_value = collections.Counter(a["rule_id"] for a in matched_alerts)
    return {
        "kind": kind, "value": value, "target": target,
        "why": CORRELATE_WHY[kind],
        "n_requests": len(reqs), "requests": reqs,
        "n_matched_alerts": len(matched_alerts),
        "n_request_alerts": sum(r["n_alerts"] for r in reqs),
        "matched_alerts": matched_alerts[:200],
        "rules_on_value": rules_on_value.most_common(),
        "mass": sum(r["mass"] for r in reqs),
        "blocked": sum(1 for r in reqs if (r["score_in"] or 0) >= threshold),
        "verdicts": dict(verdicts),
    }


# ------------------------------------------------------- cluster summary

def _summary_judgment(detail: dict) -> list[str]:
    """Summarize the cluster's existing judgments and remaining caution."""
    s = []
    if detail["n_fp"]:
        pct = 100.0 * detail["n_fp"] / detail["n"]
        s.append(f"{detail['n_fp']} of {detail['n']} alerts ({pct:.0f}%) already confirmed "
                 f"false-positive ({detail['mass_fp']} of {detail['mass']} points) — "
                 f"{detail['n_unreviewed']} unreviewed remain.")
    else:
        s.append(f"No FP confirmation yet — {detail['n_unreviewed']} of {detail['n']} "
                 "alerts still await judgment.")
    if detail["n_tp"]:
        s.append(f"Caution: {detail['n_tp']} true-positive "
                 f"alerts in this cluster — do not blanket-label.")
    return s


def _summary_concentration(detail: dict) -> list[str]:
    """Summarize the heaviest sub-split and dominant payload."""
    s = []
    if detail["combos"]:
        c = detail["combos"][0]
        tgt = c["target"] or "(no variable)"
        extra = (f", also fired there by rules {', '.join(str(r) for r in c['x_rules'][:5])}"
                 if c["x_rules"] else "")
        s.append(f"Heaviest sub-split: {c['uri']} → {tgt} — {c['count']} alerts on "
                 f"{c['reqs']} request(s){extra}.")
    if detail["payloads"]:
        p = detail["payloads"][0]
        v = p["value"] if len(p["value"]) <= 60 else p["value"][:57] + "..."
        pct = 100.0 * p["count"] / detail["n"]
        note = " — a parameter-name echo (structural)" if p["is_param"] else \
               (f" — carried by parameter(s) {', '.join(p['params'])}" if p["params"] else "")
        s.append(f"Dominant payload ({pct:.0f}% of the cluster): “{v}”{note}.")
    return s


def cluster_summary(detail: dict, kb_e: dict) -> list[str]:
    """Plain-English summary of a cluster, one bullet per fact — the
    'AI summary' slot, deterministic from the cluster scan + KB (no LLM):
    what fired, how much, what is already judged, where it concentrates,
    what the KB says, and what stays armed if it is excluded."""
    s = [f"Rule {detail['rule_id']} ({detail['attack_class'] or 'unknown class'}, "
         f"PL{detail['pl']}, {detail['severity']}) fired {detail['n']} time(s) for "
         f"{detail['mass']} score points across {detail['reqs']} request(s)."]
    s.extend(_summary_judgment(detail))
    s.extend(_summary_concentration(detail))
    fp_class = kb_e.get("fp_class") or "unknown"
    known = kb_e.get("known_fp") or ""
    s.append(f"KB: FP class {fp_class}. {known}")
    if detail["residual_rules"]:
        s.append("If this cluster is excluded, other rules still fire on the same requests: "
                 + ", ".join(str(r) for r, _ in detail["residual_rules"][:5])
                 + " — residual detection stays on.")
    return s


# ------------------------------------------------ request reconstruction

def _breakdown_groups(alerts: list[dict]) -> list[dict]:
    """Collapse byte-identical alerts (same rule/target/matched/full) into
    one row with a count — one alert per parameter instance, e.g. ids[] x9.

    Every alert still counts toward the anomaly score: points are multiplied
    by the instance count so the breakdown keeps summing to the request score.
    """
    groups: dict[tuple, dict] = {}
    order: list[tuple] = []
    for a in alerts:
        key = (a["rule_id"], a["target"], a["matched_value"], a["full_value"],
               a["msg"], a["severity"], a["points"])
        g = groups.get(key)
        if g is None:
            g = {"rule_id": a["rule_id"], "msg": a["msg"], "severity": a["severity"],
                 "points": a["points"], "target": a["target"],
                 "matched_value": a["matched_value"], "full_value": a["full_value"],
                 "uri": a["uri"], "id": a["id"], "count": 0,
                 "label": a["label"], "label_note": a["label_note"]}
            groups[key] = g
            order.append(key)
        g["count"] += 1
        if a["label"] and not g["label"]:
            g["label"] = a["label"]
            g["label_note"] = a["label_note"]
        g["total_points"] = g["points"] * g["count"]
    return [groups[k] for k in order]


def _param_entry(seen_params: dict, name: str) -> dict:
    return seen_params.setdefault(name, {"name": name, "values": [],
                                         "rules": set(), "instances": 0})


def _param_of_target(tgt: str) -> str | None:
    """Parameter name a target points at (None when not a parameter target)."""
    if tgt.startswith("TX:paramcounter_ARGS_NAMES:"):
        # 921180 HPP detections point at the offending parameter name
        return tgt.split("ARGS_NAMES:", 1)[1]
    if ":" in tgt and not tgt.startswith(("REQUEST_COOKIES", "TX:", "REQUEST_BODY")):
        return tgt.split(":", 1)[1]
    return None


def _body_from_alerts(alerts: list[dict], seen_params: dict) -> str | None:
    """The raw urlencoded body (from a 920273 REQUEST_BODY data field)."""
    body_alert = next((a for a in alerts if (bd := body_from_data(a["data"])) is not None), None)
    if body_alert is None:
        return None
    body = body_from_data(body_alert["data"])
    for name, value in parse_urlencoded(body):
        entry = _param_entry(seen_params, name)
        entry["values"].append(value)
        entry["instances"] += 1
    return body


def _param_alert_evidence(alerts: list[dict], seen_params: dict) -> None:
    """Per-parameter values and rule attribution, from alert evidence."""
    for a in alerts:
        # per-parameter evidence, e.g. "ARGS:op=Save and continue"
        if a["target"].startswith(("ARGS:", "ARGS_NAMES:")) and a["full_value"] is not None \
                and a["data"] and not a["data"].startswith("Matched Data"):
            entry = _param_entry(seen_params, a["target"].split(":", 1)[1])
            if a["full_value"] not in entry["values"]:
                entry["values"].append(a["full_value"])
        # rule attribution per param: rule fired on this param
        name = _param_of_target(a["target"])
        if name:
            _param_entry(seen_params, name)["rules"].add(a["rule_id"])


def request_evidence(pid: int, uid: str) -> dict:
    """Reconstruct as much as possible about a request from alert evidence."""
    alerts = db.crs_request_alerts(pid, uid)
    seen_params: dict[str, dict] = {}
    body = _body_from_alerts(alerts, seen_params)
    _param_alert_evidence(alerts, seen_params)
    params = [{"name": p["name"], "values": p["values"], "rules": sorted(p["rules"]),
               "instances": p["instances"] or len(p["values"])}
              for _, p in sorted(seen_params.items())]
    return {
        "body": body,
        "params": params,
        "score_breakdown": _breakdown_groups(alerts),
        "n_alerts": len(alerts),
    }


def signature_siblings(pid: int, uid: str, rule_id: int, target: str, value: str | None) -> list[dict]:
    """Other requests sharing the same (rule, uri, target, value) signature.

    Anchor and candidate alerts match on rule *and* target. Grouping by request
    keeps genuine duplicate alerts from inflating the sibling count.
    """
    with db.get_db() as conn:
        rows = conn.execute(
            "SELECT r.unique_id, r.score_in, a.full_value, a.matched_value"
            " FROM requests r"
            " JOIN alerts a ON a.project_id=r.project_id AND a.unique_id=r.unique_id"
            " JOIN alerts anchor ON anchor.project_id=r.project_id AND anchor.unique_id=?"
            " WHERE r.project_id=? AND anchor.rule_id=? AND anchor.target=?"
            " AND a.rule_id=anchor.rule_id AND a.target=anchor.target AND a.uri=anchor.uri"
            " ORDER BY r.score_in DESC, r.unique_id",
            (uid, pid, rule_id, target)).fetchall()

    grouped = {}
    for row in rows:
        candidate_uid = row["unique_id"]
        if candidate_uid == uid:
            continue
        candidate_value = (row["full_value"] if row["full_value"] is not None
                           else row["matched_value"])
        if value is not None and candidate_value != value:
            continue
        grouped.setdefault(candidate_uid, {
            "unique_id": candidate_uid, "score_in": row["score_in"]})

    derived = request_stats(pid)
    out = []
    for r in grouped.values():
        st = derived.get(r["unique_id"], {})
        r["label"] = st.get("verdict", "no-alerts")
        r["stats"] = st
        out.append(r)
    return out


# --------------------------------------------------------- derived verdicts

def request_stats(pid: int) -> dict[str, dict]:
    """uid -> derived request verdict, computed from ALERT labels.

    The verdict model: alerts are the judgment unit (a request is legitimate
    or not — but each alert group is confirmed or left open independently).
    Derived request verdict:
      true-positive   — any alert labeled TP
      false-positive  — ALL alerts labeled FP (fully clean, unblocked-safe)
      partial         — some FP alerts, others still unreviewed
      unreviewed     — no labeled alerts at all
    Requests without alerts are absent from the map ('no-alerts').
    Unknown/legacy label values count as unreviewed.
    """
    with db.get_db() as conn:
        rows = conn.execute(
            "SELECT unique_id, COUNT(*) total,"
            " SUM(CASE WHEN label='true-positive' THEN 1 ELSE 0 END) tp,"
            " SUM(CASE WHEN label='false-positive' THEN 1 ELSE 0 END) fp"
            " FROM alerts WHERE project_id=? AND rule_id >= 900000"
            " GROUP BY unique_id", (pid,)).fetchall()
    out = {}
    for r in rows:
        tp, fp, total = r["tp"], r["fp"], r["total"]
        unrev = total - tp - fp
        if tp:
            verdict = TP
        elif total and unrev == 0:
            verdict = FP          # fully clean: every alert confirmed
        elif fp:
            verdict = "partial"
        else:
            verdict = "unreviewed"
        out[r["unique_id"]] = {"verdict": verdict, "total": total, "tp": tp,
                               "fp": fp, "unreviewed": unrev}
    return out


def label_summary(pid: int) -> dict:
    """Derived-verdict counts over all requests (for the nav summary)."""
    derived = request_stats(pid)
    counts = {FP: 0, "partial": 0, TP: 0, "unreviewed": 0, "no-alerts": 0}
    with db.get_db() as conn:
        n = conn.execute("SELECT COUNT(*) c FROM requests WHERE project_id=?", (pid,)).fetchone()["c"]
    for st in derived.values():
        counts[st["verdict"]] += 1
    counts["no-alerts"] += n - len(derived)
    return counts


# ------------------------------------------------------- alert scope helpers

def alerts_for_pattern(pid: int, kind: str, value: str) -> list[dict]:
    """Alert rows matching a generalizable verdict pattern (all rules)."""
    match = _pattern_matcher(kind, value)
    return [a for a in db.crs_alerts_iter(pid) if match(a)]


def alerts_for_value(pid: int, rule_id: int, value: str) -> list[dict]:
    """Alert rows of one cluster carrying a payload value."""
    out = []
    for a in db.crs_alerts_iter(pid, rule_id):
        v = a["full_value"] if a["full_value"] is not None else a["matched_value"]
        if v == value:
            out.append(a)
    return out


def alerts_for_combo(pid: int, rule_id: int, uri: str, target: str) -> list[dict]:
    """Alert rows of one cluster's (URI, target) sub-split.

    Accepts a pattern (as displayed: query stripped, ids collapsed) or a
    literal URI; a pattern selects the whole group."""
    return [a for a in db.crs_alerts_iter(pid, rule_id)
            if (a["uri"] == uri or uri_pattern(a["uri"]) == uri)
            and a["target"] == target]


# -------------------------------------------------------------- hotspots

def _hotspot_row(key: tuple, r: dict, scores: dict, unrev_uids: set,
                 covered: dict, threshold: int) -> dict:
    """Add request-level blind-spot and custom-coverage context to a tuple."""
    blocked = [u for u in r["reqs"] if scores.get(u, 0) >= threshold]
    blocked_unrev = [u for u in blocked if u in unrev_uids]
    n_unrev = r["labels"].get("unreviewed", 0)
    # The blocked request itself must carry the TP; another request's TP does not count.
    blocked_tp = n_unrev == 0 and any(u in r["tp_uids"] for u in blocked)
    return {
        "uri": r["uri"], "target": r["target"], "alerts": r["alerts"],
        "mass": r["mass"], "mass_fp": r["mass_fp"], "reqs": len(r["reqs"]),
        "blocked": len(blocked), "blocked_unrev": len(blocked_unrev),
        "n_unrev": n_unrev, "full": n_unrev == 0, "blocked_tp": blocked_tp,
        "rules": r["rules"].most_common(), "labels": dict(r["labels"]),
        "covered_by": sorted(covered.get(key[0], ())),
        # the payload that actually matched inside this tuple — the judgment
        # unit, surfaced on the line instead of one drill-down away
        "top_values": r["values"].most_common(3),
    }


def hotspots(pid: int, threshold: int = 5) -> list[dict]:
    """(endpoint, target) tuples ranked by the CRS alert mass they generate —
    the tuning worklist. A tuple with heavy FP mass that the analyst's own
    (900-series) rules do not cover is the next thing to fix in the WAF conf;
    a covered tuple that still fires CRS alerts is a rule that monitors but
    does not silence.

    Blind spots sort first: tuples whose requests the WAF actually blocked
    (score_in >= threshold) while some of their CRS alerts are still
    unreviewed — traffic the WAF stopped that nobody has judged yet. Then
    tuples with unreviewed mass (the worklist, heaviest first). Fully labeled
    tuples sort last and are 'ok': the analyst's verdicts already carry the
    judgment, so custom-rule coverage is not needed for them."""
    with db.get_db() as conn:
        scores = {r["unique_id"]: r["score_in"] or 0 for r in conn.execute(
            "SELECT unique_id, score_in FROM requests WHERE project_id=?", (pid,))}
        # requests carrying an unreviewed CRS alert: a blocked request with
        # unreviewed CRS alerts is a blind spot. Custom 1xxx rules are out of
        # scope (they never mix into CRS analysis — request_stats is CRS-only
        # too), so a blocked request whose CRS alerts are all FP is judged,
        # not unreviewed.
        unrev_uids = {r[0] for r in conn.execute(
            "SELECT DISTINCT unique_id FROM alerts"
            " WHERE project_id=? AND label IS NULL AND rule_id >= 900000", (pid,))}
    tuples: dict[tuple, dict] = {}
    for a in db.crs_alerts_iter(pid):
        key = (uri_pattern(a["uri"]), a["target"])
        r = tuples.setdefault(key, {
            "uri": key[0], "target": key[1], "alerts": 0, "mass": 0,
            "mass_fp": 0, "reqs": set(), "tp_uids": set(),
            "rules": collections.Counter(), "labels": collections.Counter(),
            "values": collections.Counter()})
        r["alerts"] += 1
        r["mass"] += a["points"]
        if a["label"] == FP:
            r["mass_fp"] += a["points"]
        if a["label"] == TP:
            r["tp_uids"].add(a["unique_id"])
        v = a["full_value"] if a["full_value"] is not None else a["matched_value"]
        if v:
            r["values"][v] += 1
        r["reqs"].add(a["unique_id"])
        r["rules"][a["rule_id"]] += 1
        r["labels"][a["label"] or "unreviewed"] += 1

    # custom-rule coverage, by endpoint pattern
    covered: dict[str, set] = {}
    for a in db.alerts_iter(pid):
        if is_custom_rule(a["rule_id"]):
            covered.setdefault(uri_pattern(a["uri"]), set()).add(a["rule_id"])

    out = [_hotspot_row(key, r, scores, unrev_uids, covered, threshold)
           for key, r in tuples.items()]
    # blind spots first, then tuples with unreviewed mass (the worklist,
    # heaviest first), then fully labeled tuples (ok, coverage not needed)
    out.sort(key=lambda x: (-x["blocked_unrev"], 0 if x["n_unrev"] else 1,
                            -x["mass"], -x["alerts"]))
    return out


def _custom_rule_endpoints(r: dict, crs_by_endpoint, crs_reqs_by_endpoint) -> list[dict]:
    """Per endpoint: the custom rule's alerts vs the CRS evidence there."""
    return [{"endpoint": ep, "alerts": n,
             "crs_alerts": crs_by_endpoint.get(ep, 0),
             "crs_reqs": len(crs_reqs_by_endpoint.get(ep, ()))}
            for ep, n in r["endpoints"].most_common()]


def _custom_rule_risk(reqs: set, crs_by_uid: dict, scores: dict,
                      threshold: int) -> tuple[int, int, int]:
    """What does the rule fire ON? (tp_alerts, tp_reqs, blocked_reqs)

    Requests carrying TP CRS alerts, or blocked requests with
    unreviewed mass (blind spot not yet measured). Fully FP-confirmed
    requests are fine — judged noise."""
    tp_alerts = tp_reqs = blocked_reqs = 0
    for uid in reqs:
        alerts = crs_by_uid.get(uid, ())
        tp = [a for a in alerts if a["label"] == TP]
        tp_alerts += len(tp)
        if tp:
            tp_reqs += 1
        elif (scores.get(uid, 0) >= threshold
              and any(a["label"] is None for a in alerts)):
            blocked_reqs += 1
    return tp_alerts, tp_reqs, blocked_reqs


def _custom_rule_verdict(tp_reqs: int, blocked_reqs: int) -> str:
    if tp_reqs:
        return "red"      # covering real attacks — the custom rule is wrong
    if blocked_reqs:
        return "amber"    # unmeasured blind spot, review owed
    return "green"         # only FP-confirmed or clean traffic


def custom_rules(pid: int, threshold: int = 5) -> list[dict]:
    """The analyst's own (900-series) rules, judged against the CRS evidence.

    A custom rule is only trustworthy if the requests it matches are benign:
    - red: it fires on requests whose CRS alerts are labeled true-positive —
      if that rule carries an exclusion action, it is covering
      real attacks. The custom rule is wrong.
    - amber: it fires on requests still blocked at the threshold but not yet
      judged — the blind spot is unmeasured, review owed.
    - green: only FP-confirmed or clean traffic.

    Per endpoint, `crs_alerts` is the honest check: if CRS still fires where
    the custom rule does, the rule monitors the traffic but silences nothing
    — or the exclusion it carries is too narrow to cover those parameters."""
    rules: dict[int, dict] = {}
    for a in db.alerts_iter(pid):
        if not is_custom_rule(a["rule_id"]):
            continue
        r = rules.setdefault(a["rule_id"], {
            "rule_id": a["rule_id"], "msg": a["msg"], "severity": a["severity"],
            "alerts": 0, "reqs": set(), "endpoints": collections.Counter()})
        r["alerts"] += 1
        r["reqs"].add(a["unique_id"])
        r["endpoints"][uri_pattern(a["uri"])] += 1

    crs_by_endpoint = collections.Counter()
    crs_reqs_by_endpoint: dict[str, set] = collections.defaultdict(set)
    crs_by_uid: dict[str, list] = collections.defaultdict(list)
    for a in db.crs_alerts_iter(pid):
        ep = uri_pattern(a["uri"])
        crs_by_endpoint[ep] += 1
        crs_reqs_by_endpoint[ep].add(a["unique_id"])
        crs_by_uid[a["unique_id"]].append(a)

    scores = {r["unique_id"]: (r["score_in"] or 0) for r in db.requests_iter(pid)}

    out = []
    for rid, r in sorted(rules.items()):
        eps = _custom_rule_endpoints(r, crs_by_endpoint, crs_reqs_by_endpoint)
        tp_alerts, tp_reqs, blocked_reqs = _custom_rule_risk(
            r["reqs"], crs_by_uid, scores, threshold)
        out.append({**r, "reqs": len(r["reqs"]), "endpoints": eps,
                    "tp_alerts": tp_alerts, "tp_reqs": tp_reqs,
                    "blocked_reqs": blocked_reqs,
                    "verdict": _custom_rule_verdict(tp_reqs, blocked_reqs)})
    out.sort(key=lambda x: -x["alerts"])
    return out


def _covered_endpoints(pid: int) -> dict[str, set]:
    """endpoint pattern -> requests a custom rule fired on."""
    covered_eps: dict[str, set] = collections.defaultdict(set)
    for a in db.alerts_iter(pid):
        if is_custom_rule(a["rule_id"]):
            covered_eps[uri_pattern(a["uri"])].add(a["unique_id"])
    return covered_eps


def _endpoint_stats(pid: int, covered_eps: dict) -> dict[str, dict]:
    """CRS alert stats per endpoint pattern, custom-rule coverage included."""
    ep_stats: dict[str, dict] = {}
    for a in db.crs_alerts_iter(pid):
        ep = uri_pattern(a["uri"])
        s = ep_stats.setdefault(ep, {
            "endpoint": ep, "alerts": 0, "mass": 0, "mass_fp": 0,
            "covered_alerts": 0, "covered_mass": 0,
            "tuples": 0, "covered_tuples": 0,
            "tp_alerts": 0, "reqs": set(), "top_tuples": []})
        s["alerts"] += 1
        s["mass"] += a["points"]
        if a["label"] == FP:
            s["mass_fp"] += a["points"]
        if a["label"] == TP:
            s["tp_alerts"] += 1
        s["reqs"].add(a["unique_id"])
        if a["unique_id"] in covered_eps.get(ep, ()):
            s["covered_alerts"] += 1
            s["covered_mass"] += a["points"]
    return ep_stats


def _tuple_stats(pid: int, covered_eps: dict) -> dict[str, dict]:
    """(endpoint, target) tuples: mass and whether a custom-rule request
    ever touches the endpoint."""
    tuple_stats: dict[str, dict] = collections.defaultdict(
        lambda: {"mass": 0, "covered": False})
    for a in db.crs_alerts_iter(pid):
        ep = uri_pattern(a["uri"])
        t = tuple_stats[f"{ep}\t{a['target']}"]
        t["mass"] += a["points"]
        if a["unique_id"] in covered_eps.get(ep, ()):
            t["covered"] = True
    return tuple_stats


def coverage_gaps(pid: int, threshold: int = 5) -> list[dict]:
    """Endpoints where the analyst's own rules fire, judged tuple by tuple.

    For each such endpoint: the FP mass still scored by CRS, split into the
    tuples on the same endpoint that no custom rule's request ever touches.
    When a covered endpoint keeps scoring, the exclusion it carries is too
    narrow — or it is a monitor that silences nothing. Endpoints where a
    custom rule fires on a TP request come first: that is the
    wrong-custom-rule case, a live blind spot."""
    covered_eps = _covered_endpoints(pid)
    ep_stats = _endpoint_stats(pid, covered_eps)
    tstats = _tuple_stats(pid, covered_eps)

    for ep, s in ep_stats.items():
        for key, t in tstats.items():
            if key.startswith(ep + "\t"):
                s["tuples"] += 1
                if t["covered"]:
                    s["covered_tuples"] += 1
                else:
                    s["top_tuples"].append((key.split("\t", 1)[1] or "(no variable)",
                                            t["mass"]))
        s["top_tuples"].sort(key=lambda kv: -kv[1])

    out = [s for ep, s in ep_stats.items() if ep in covered_eps]
    for s in out:
        s["reqs"] = len(s["reqs"])
    out.sort(key=lambda s: (-(s["tp_alerts"] > 0), -s["mass"]))
    return out
