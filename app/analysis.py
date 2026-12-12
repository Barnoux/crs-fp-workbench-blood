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
SUSP = "suspicious"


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
    FP-labeled / TP- or suspicious-labeled / unreviewed requests.
    """
    agg: dict[int, dict] = {}
    for a in db.crs_alerts_iter(pid):
        c = agg.setdefault(a["rule_id"], {
            "rule_id": a["rule_id"], "msg": a["msg"], "pl": a["pl"],
            "attack_class": a["attack_class"], "n": 0, "mass": 0,
            "uids": set(), "uid_targets": set(),
            "uris": collections.Counter(), "targets": collections.Counter(),
            "mass_fp": 0, "mass_tp": 0, "mass_susp": 0, "mass_unreviewed": 0,
            "n_fp": 0, "n_tp": 0, "n_susp": 0, "n_unreviewed": 0,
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
        elif lab == SUSP:
            c["mass_susp"] += a["points"]; c["n_susp"] += 1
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


def cluster_detail(pid: int, rule_id: int,
                   all_alerts: list[dict] | None = None) -> dict | None:
    """Cluster facts + payload hunt + sub-splits + residual evidence.

    `all_alerts`: the project's full alert list, prefetched by the caller
    (scope_ladder) so one labeling action does not re-query the DB several
    times. When omitted the alerts are fetched here (same behaviour)."""
    if all_alerts is not None:
        alerts = [a for a in all_alerts if a["rule_id"] == rule_id]
        scan = all_alerts
    else:
        alerts = list(db.crs_alerts_iter(pid, rule_id))
        scan = None
    if not alerts:
        return None

    uris = collections.Counter()
    targets = collections.Counter()
    payloads = collections.Counter()        # distinct full payloads
    payload_labels = collections.defaultdict(collections.Counter)
    payload_uids = collections.defaultdict(set)
    payload_params = collections.defaultdict(set)   # value -> parameter names carrying it
    combos = collections.Counter()           # (uri pattern, target) sub-splits
    combo_labels = collections.defaultdict(collections.Counter)
    combo_uids = collections.defaultdict(set)
    combo_exact_uris = collections.defaultdict(set)   # what a pattern row covers:
                                                      # TPs can hide in there
    exact_combos = set()                    # literal (uri, target) — the ladder's
                                            # per-combo exclusions need real URIs
    uids = set()
    mass = 0
    n_fp = n_tp = n_susp = n_unreviewed = 0
    mass_fp = 0
    for a in alerts:
        uris[a["uri"]] += 1
        targets[a["target"]] += 1
        ck = (uri_pattern(a["uri"]), a["target"])
        combos[ck] += 1
        combo_uids[ck].add(a["unique_id"])
        combo_exact_uris[ck].add(a["uri"])
        exact_combos.add((a["uri"], a["target"]))
        lab = a["label"]
        combo_labels[ck][lab or "unreviewed"] += 1
        if lab == FP:
            n_fp += 1
            mass_fp += a["points"]
        elif lab == TP:
            n_tp += 1
        elif lab == SUSP:
            n_susp += 1
        else:
            n_unreviewed += 1
        val = a["full_value"] if a["full_value"] is not None else a["matched_value"]
        if val is not None:
            payloads[val] += 1
            payload_uids[val].add(a["unique_id"])
            payload_labels[val][lab or "unreviewed"] += 1
            if ":" in a["target"] and a["target"].startswith(("ARGS:", "ARGS_NAMES:")):
                payload_params[val].add(a["target"].split(":", 1)[1])
        uids.add(a["unique_id"])
        mass += a["points"]

    # which OTHER rules fire on the affected requests? (residual evidence)
    affected = uids
    residual_rules = collections.Counter()
    uid_rules = collections.defaultdict(set)
    for a in (scan if scan is not None else db.crs_alerts_iter(pid)):
        uid_rules[a["unique_id"]].add(a["rule_id"])
    for uid in affected:
        for rid in uid_rules[uid]:
            if rid != rule_id:
                residual_rules[rid] += 1

    outliers = {t: c for t, c in targets.items() if c <= 5}

    # unique (request, target) matches: alerts collapse when a request submits
    # the same parameter several times (array params / parameter pollution)
    unique_matches = len({(a["unique_id"], a["target"]) for a in alerts})
    dup_alerts = len(alerts) - unique_matches

    # ---- cross-rule occurrences ("relate" view) for payloads and combos:
    # the same payload / (uri, target) under OTHER rules, and existing verdicts
    known = {(v["kind"], v["value"]): v for v in db.verdicts(pid)}
    payload_keys = set(payloads)
    combo_keys = {f"{u}\t{t}" for u, t in combos}
    x_payloads = {v: {"rules": collections.Counter(), "reqs": set()}
                  for v in payload_keys}
    x_combos = {k: {"rules": collections.Counter(), "reqs": set()}
                for k in combo_keys}
    for a in (scan if scan is not None else db.crs_alerts_iter(pid)):
        val = a["full_value"] if a["full_value"] is not None else a["matched_value"]
        if val in x_payloads:
            x_payloads[val]["rules"][a["rule_id"]] += 1
            x_payloads[val]["reqs"].add(a["unique_id"])
        ck = f"{uri_pattern(a['uri'])}\t{a['target']}"
        if ck in x_combos:
            x_combos[ck]["rules"][a["rule_id"]] += 1
            x_combos[ck]["reqs"].add(a["unique_id"])

    payload_rows = []
    param_names = {t.split(":", 1)[1] for t, _ in targets.most_common()
                   if t.startswith(("ARGS:", "ARGS_NAMES:"))}
    for v, c in payloads.most_common():
        x = x_payloads[v]
        other_rules = [r for r, _ in x["rules"].most_common() if r != rule_id]
        payload_rows.append({
            "value": v, "count": c, "reqs": len(payload_uids[v]),
            "labels": dict(payload_labels[v]),
            "verdict": known.get(("payload", v)),
            "x_reqs": len(x["reqs"]), "x_rules": other_rules,
            # a payload value that IS a parameter name (ARGS_NAMES name echo):
            # the analyst's judgment is about the PARAMETER — offer param scope
            "is_param": v in param_names,
            # which parameter(s) carry this value (e.g. 'node/8' is carried by
            # entities[] — makes parameter-scope confirmations self-explanatory)
            "params": sorted(payload_params.get(v, set())),
        })
    combo_rows = []
    for (u, t), c in combos.most_common():
        ck = f"{u}\t{t}"
        x = x_combos[ck]
        other_rules = [r for r, _ in x["rules"].most_common() if r != rule_id]
        exact = sorted(combo_exact_uris[(u, t)])
        combo_rows.append({
            "uri": u, "target": t, "count": c,
            "reqs": len(combo_uids[(u, t)]),
            "labels": dict(combo_labels[(u, t)]),
            "verdict": known.get(("combo", ck)),
            "x_reqs": len(x["reqs"]), "x_rules": other_rules,
            # a pattern row covers N literal URIs — show what is inside
            "n_uris": len(exact),
            "uri_examples": exact[:3],
        })

    return {
        "rule_id": rule_id,
        "msg": alerts[0]["msg"], "pl": alerts[0]["pl"],
        "attack_class": alerts[0]["attack_class"],
        "tags": alerts[0]["tags_list"],
        "severity": alerts[0]["severity"],
        "n": len(alerts), "mass": mass, "reqs": len(uids),
        "n_fp": n_fp, "n_tp": n_tp, "n_susp": n_susp, "n_unreviewed": n_unreviewed,
        "mass_fp": mass_fp,
        "n_unique_matches": unique_matches,
        "n_duplicate_alerts": dup_alerts,
        "uids": affected,
        "uris": uris.most_common(),
        "targets": targets.most_common(),
        "payloads": payload_rows,
        "combos": combo_rows,
        "combo_keys": set(combos),          # (pattern, target) tuples
        "n_exact_combos": len(exact_combos),   # literal URIs: what per-combo
        "exact_combos": sorted(exact_combos),  # exclusions would really cost
        "residual_rules": residual_rules.most_common(),
        "outliers": sorted(outliers.items(), key=lambda kv: kv[1]),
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

def pattern_matches(pid: int, kind: str, value: str) -> dict:
    """All occurrences of a generalizable verdict pattern, across ALL rules.

    This is the "relate" engine: a payload verdict on one rule's cluster view
    also covers the same payload firing under other rules / on other requests.
    kind: 'payload' (value = payload string), 'combo' (value = "uri<TAB>target"),
    'ip' (value = client ip).
    """
    uids: set = set()
    rules: collections.Counter = collections.Counter()
    uris: collections.Counter = collections.Counter()
    targets: collections.Counter = collections.Counter()
    n_alerts = 0

    if kind == "ip":
        ip_uids = set(ip_uids(pid, value))
        uids = ip_uids
        for a in db.crs_alerts_iter(pid):
            if a["unique_id"] in ip_uids:
                n_alerts += 1
                rules[a["rule_id"]] += 1
                uris[a["uri"]] += 1
        return {"uids": sorted(uids), "rules": rules.most_common(),
                "uris": uris.most_common(), "alerts": n_alerts,
                "requests": len(uids)}

    if kind == "combo":
        uri, target = value.split("\t", 1)
        match = lambda a: (a["uri"] == uri or uri_pattern(a["uri"]) == uri) \
                           and a["target"] == target
    elif kind == "param":
        # parameter scope: the whole parameter (name echo + its values),
        # wherever it occurs — a param verdict is about the parameter, not one value
        match = lambda a: a["target"] in (f"ARGS:{value}", f"ARGS_NAMES:{value}")
    elif kind == "payload":
        def match(a):
            v = a["full_value"] if a["full_value"] is not None else a["matched_value"]
            return v == value
    else:
        raise ValueError(f"unknown verdict kind: {kind}")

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


def ip_uids(pid: int, ip: str) -> list[str]:
    """All requests from a source IP — labeling scope."""
    with db.get_db() as conn:
        return [r["unique_id"] for r in conn.execute(
            "SELECT unique_id FROM requests WHERE project_id=? AND client_ip=?"
            " ORDER BY score_in DESC, id", (pid, ip))]


def ip_overview(pid: int, threshold: int = 5) -> list[dict]:
    """Per source IP: request/alert/score mass and label status.

    Known-good IPs (office NAT, uptime monitors, the site owner) can be
    labeled in one action — but note the demo dataset is all 127.0.0.1.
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
    alerts_per_uid = collections.Counter()
    for a in db.crs_alerts_iter(pid):
        alerts_per_uid[a["unique_id"]] += 1
    uid_ip = {}
    for r in db.requests_iter(pid):
        uid_ip[r["unique_id"]] = r["client_ip"] or "?"
    for uid, n in alerts_per_uid.items():
        ip = uid_ip.get(uid)
        if ip in stats:
            stats[ip]["alerts"] += n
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

    identical: dict[tuple, dict] = {}
    hpp: dict[str, dict] = {}
    for uid, alerts in per_req.items():
        # 1. identical alert groups (same rule, target, matched and full value)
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
        # 2. parameter pollution: same ARGS param, distinct values in one request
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
    "target": ("Target (collection:param)", lambda a: a["target"]),
    "param": ("Parameter name", lambda a: a["target"].split(":", 1)[1] if ":" in a["target"] else a["target"]),
    "collection": ("Collection", lambda a: a["target"].split(":", 1)[0]),
    "value": ("Matched / full value", lambda a: (a["full_value"] if a["full_value"] is not None else a["matched_value"]) or ""),
    "severity": ("Severity", lambda a: a["severity"]),
    "attack_class": ("Attack class", lambda a: a["attack_class"] or "?"),
    "pl": ("Paranoia level", lambda a: str(a["pl"])),
}


def pivot(pid: int, dimension: str, q: str | None = None) -> list[dict]:
    """Group alerts by a dimension, optionally filtered by substring."""
    if dimension not in DIMENSIONS:
        dimension = "rule_id"
    label_fn = DIMENSIONS[dimension][1]
    counter = collections.Counter()
    mass = collections.Counter()
    reqs = collections.defaultdict(set)
    n_alerts = 0
    for a in db.crs_alerts_iter(pid):
        if q and q.lower() not in (a["msg"] + " " + a["uri"] + " " + a["target"] + " " +
                                   (a["full_value"] or "") + " " + (a["matched_value"] or "")).lower():
            continue
        key = label_fn(a)
        counter[key] += 1
        mass[key] += a["points"]
        reqs[key].add(a["unique_id"])
        n_alerts += 1
    return [
        {"key": k, "n": c, "mass": mass[k], "reqs": len(reqs[k])}
        for k, c in counter.most_common()
    ]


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


def request_evidence(pid: int, uid: str) -> dict:
    """Reconstruct as much as possible about a request from alert evidence."""
    alerts = db.crs_request_alerts(pid, uid)
    body = None
    params: list[dict] = []
    seen_params: dict[str, dict] = {}
    body_alert = next((a for a in alerts if (bd := body_from_data(a["data"])) is not None), None)
    if body_alert is not None:
        body = body_from_data(body_alert["data"])
        for name, value in parse_urlencoded(body):
            entry = seen_params.setdefault(name, {"name": name, "values": [],
                                                   "rules": set(), "instances": 0})
            entry["values"].append(value)
            entry["instances"] += 1
    for a in alerts:
        # per-parameter evidence, e.g. "ARGS:op=Save and continue"
        if a["target"].startswith(("ARGS:", "ARGS_NAMES:")) and a["full_value"] is not None \
                and a["data"] and not a["data"].startswith("Matched Data"):
            name = a["target"].split(":", 1)[1]
            entry = seen_params.setdefault(name, {"name": name, "values": [],
                                                  "rules": set(), "instances": 0})
            if a["full_value"] not in entry["values"]:
                entry["values"].append(a["full_value"])
        # rule attribution per param: rule fired on this param
        tgt = a["target"]
        name = None
        if tgt.startswith("TX:paramcounter_ARGS_NAMES:"):
            # 921180 HPP detections point at the offending parameter name
            name = tgt.split("ARGS_NAMES:", 1)[1]
        elif ":" in tgt and not tgt.startswith(("REQUEST_COOKIES", "TX:", "REQUEST_BODY")):
            name = tgt.split(":", 1)[1]
        if name:
            entry = seen_params.setdefault(name, {"name": name, "values": [],
                                                  "rules": set(), "instances": 0})
            entry["rules"].add(a["rule_id"])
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
    """Other requests sharing the same (rule, uri, target, value) signature."""
    with db.get_db() as conn:
        q = ("SELECT r.unique_id, r.score_in FROM requests r JOIN alerts a"
             " ON a.project_id=r.project_id AND a.unique_id=r.unique_id"
             " WHERE r.project_id=? AND a.rule_id=? AND a.uri=(SELECT uri FROM alerts WHERE project_id=? AND unique_id=? AND rule_id=? LIMIT 1)"
             " AND a.target=?")
        rows = [dict(x) for x in conn.execute(q, (pid, rule_id, pid, uid, rule_id, target))]
    derived = request_stats(pid)
    out = []
    for r in rows:
        if r["unique_id"] == uid:
            continue
        al = next((a for a in db.request_alerts(pid, r["unique_id"]) if a["rule_id"] == rule_id), None)
        if al is None:
            continue
        v = al["full_value"] if al["full_value"] is not None else al["matched_value"]
        if value is not None and v != value:
            continue
        st = derived.get(r["unique_id"], {})
        r["label"] = st.get("verdict", "no-alerts")
        r["stats"] = st
        out.append(r)
    return out


# --------------------------------------------------------- derived verdicts

VERDICTS = [FP, "partial", TP, SUSP, "unreviewed", "no-alerts"]


def request_stats(pid: int) -> dict[str, dict]:
    """uid -> derived request verdict, computed from ALERT labels.

    The verdict model: alerts are the judgment unit (a request is legitimate
    or not — but each alert group is confirmed or left open independently).
    Derived request verdict:
      true-positive   — any alert labeled TP
      suspicious      — any alert labeled suspicious (none TP)
      false-positive  — ALL alerts labeled FP (fully clean, unblocked-safe)
      partial         — some FP alerts, others still unreviewed
      unreviewed     — no labeled alerts at all
    Requests without alerts are absent from the map ('no-alerts').
    """
    with db.get_db() as conn:
        rows = conn.execute(
            "SELECT unique_id, COUNT(*) total,"
            " SUM(CASE WHEN label='true-positive' THEN 1 ELSE 0 END) tp,"
            " SUM(CASE WHEN label='suspicious' THEN 1 ELSE 0 END) susp,"
            " SUM(CASE WHEN label='false-positive' THEN 1 ELSE 0 END) fp"
            " FROM alerts WHERE project_id=? AND rule_id >= 900000"
            " GROUP BY unique_id", (pid,)).fetchall()
    out = {}
    for r in rows:
        tp, susp, fp, total = r["tp"], r["susp"], r["fp"], r["total"]
        unrev = total - tp - susp - fp
        if tp:
            verdict = TP
        elif susp:
            verdict = SUSP
        elif total and unrev == 0:
            verdict = FP          # fully clean: every alert confirmed
        elif fp:
            verdict = "partial"
        else:
            verdict = "unreviewed"
        out[r["unique_id"]] = {"verdict": verdict, "total": total, "tp": tp,
                               "suspicious": susp, "fp": fp, "unreviewed": unrev}
    return out


def label_summary(pid: int) -> dict:
    """Derived-verdict counts over all requests (for the nav summary)."""
    derived = request_stats(pid)
    counts = {FP: 0, "partial": 0, TP: 0, SUSP: 0, "unreviewed": 0, "no-alerts": 0}
    with db.get_db() as conn:
        n = conn.execute("SELECT COUNT(*) c FROM requests WHERE project_id=?", (pid,)).fetchone()["c"]
    for st in derived.values():
        counts[st["verdict"]] += 1
    counts["no-alerts"] += n - len(derived)
    return counts


# ------------------------------------------------------- alert scope helpers

def alerts_for_pattern(pid: int, kind: str, value: str) -> list[dict]:
    """Alert rows matching a generalizable verdict pattern (all rules)."""
    if kind == "combo":
        uri, target = value.split("\t", 1)
        match = lambda a: (a["uri"] == uri or uri_pattern(a["uri"]) == uri) \
                           and a["target"] == target
    elif kind == "param":
        match = lambda a: a["target"] in (f"ARGS:{value}", f"ARGS_NAMES:{value}")
    elif kind == "payload":
        def match(a):
            v = a["full_value"] if a["full_value"] is not None else a["matched_value"]
            return v == value
    else:
        raise ValueError(f"unknown verdict kind: {kind}")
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


def alerts_for_cluster(pid: int, rule_id: int) -> list[dict]:
    return list(db.crs_alerts_iter(pid, rule_id))


def alerts_for_ip(pid: int, ip: str) -> list[dict]:
    uids = set(ip_uids(pid, ip))
    return [a for a in db.crs_alerts_iter(pid) if a["unique_id"] in uids]


# -------------------------------------------------------------- hotspots

def hotspots(pid: int) -> list[dict]:
    """(endpoint, target) tuples ranked by the CRS alert mass they generate —
    the tuning worklist. A tuple with heavy FP mass that the analyst's own
    (900-series) rules do not cover is the next thing to fix in the WAF conf;
    a covered tuple that still fires CRS alerts is a rule that monitors but
    does not silence."""
    tuples: dict[tuple, dict] = {}
    for a in db.crs_alerts_iter(pid):
        key = (uri_pattern(a["uri"]), a["target"])
        r = tuples.setdefault(key, {
            "uri": key[0], "target": key[1], "alerts": 0, "mass": 0,
            "mass_fp": 0, "reqs": set(), "rules": collections.Counter(),
            "labels": collections.Counter()})
        r["alerts"] += 1
        r["mass"] += a["points"]
        if a["label"] == FP:
            r["mass_fp"] += a["points"]
        r["reqs"].add(a["unique_id"])
        r["rules"][a["rule_id"]] += 1
        r["labels"][a["label"] or "unreviewed"] += 1

    # custom-rule coverage, by endpoint pattern
    covered: dict[str, set] = {}
    for a in db.alerts_iter(pid):
        if is_custom_rule(a["rule_id"]):
            covered.setdefault(uri_pattern(a["uri"]), set()).add(a["rule_id"])

    out = []
    for key, r in tuples.items():
        out.append({
            "uri": r["uri"], "target": r["target"], "alerts": r["alerts"],
            "mass": r["mass"], "mass_fp": r["mass_fp"], "reqs": len(r["reqs"]),
            "rules": r["rules"].most_common(), "labels": dict(r["labels"]),
            "covered_by": sorted(covered.get(key[0], ())),
        })
    out.sort(key=lambda x: (-x["mass"], -x["alerts"]))
    return out


def custom_rules(pid: int, threshold: int = 5) -> list[dict]:
    """The analyst's own (900-series) rules, judged against the CRS evidence.

    A custom rule is only trustworthy if the requests it matches are benign:
    - red: it fires on requests whose CRS alerts are labeled true-positive /
      suspicious — if that rule carries an exclusion action, it is covering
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
        eps = []
        for ep, n in r["endpoints"].most_common():
            eps.append({"endpoint": ep, "alerts": n,
                        "crs_alerts": crs_by_endpoint.get(ep, 0),
                        "crs_reqs": len(crs_reqs_by_endpoint.get(ep, ()))})
        # what does the rule fire ON? requests carrying TP/suspicious CRS
        # alerts, or blocked requests with unreviewed mass (blind spot not
        # yet measured). Fully FP-confirmed requests are fine — judged noise.
        tp_alerts = tp_reqs = susp_reqs = blocked_reqs = 0
        for uid in r["reqs"]:
            alerts = crs_by_uid.get(uid, ())
            tp = [a for a in alerts if a["label"] in (TP, SUSP)]
            tp_alerts += len(tp)
            if any(a["label"] == TP for a in tp):
                tp_reqs += 1
            elif any(a["label"] == SUSP for a in tp):
                susp_reqs += 1
            elif (scores.get(uid, 0) >= threshold
                  and any(a["label"] is None for a in alerts)):
                blocked_reqs += 1
        if tp_reqs or susp_reqs:
            verdict = "red"
        elif blocked_reqs:
            verdict = "amber"
        else:
            verdict = "green"
        out.append({**r, "reqs": len(r["reqs"]), "endpoints": eps,
                    "tp_alerts": tp_alerts, "tp_reqs": tp_reqs,
                    "susp_reqs": susp_reqs, "blocked_reqs": blocked_reqs,
                    "verdict": verdict})
    out.sort(key=lambda x: -x["alerts"])
    return out


def coverage_gaps(pid: int, threshold: int = 5) -> list[dict]:
    """Endpoints where the analyst's own rules fire, judged tuple by tuple.

    For each such endpoint: the FP mass still scored by CRS, split into the
    tuples on the same endpoint that no custom rule's request ever touches.
    When a covered endpoint keeps scoring, the exclusion it carries is too
    narrow — or it is a monitor that silences nothing. Endpoints where a
    custom rule fires on a TP/suspicious request come first: that is the
    wrong-custom-rule case, a live blind spot."""
    covered_eps: dict[str, set] = collections.defaultdict(set)   # ep -> custom reqs
    for a in db.alerts_iter(pid):
        if is_custom_rule(a["rule_id"]):
            covered_eps[uri_pattern(a["uri"])].add(a["unique_id"])

    # tuple stats per endpoint (CRS only)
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
        if a["label"] in (TP, SUSP):
            s["tp_alerts"] += 1
        s["reqs"].add(a["unique_id"])
        if a["unique_id"] in covered_eps.get(ep, ()):
            s["covered_alerts"] += 1
            s["covered_mass"] += a["points"]

    # tuple-level coverage within each endpoint
    tuple_stats: dict[str, dict] = collections.defaultdict(
        lambda: {"mass": 0, "covered": False})
    for a in db.crs_alerts_iter(pid):
        ep = uri_pattern(a["uri"])
        key = f"{ep}\t{a['target']}"
        t = tuple_stats[key]
        t["mass"] += a["points"]
        if a["unique_id"] in covered_eps.get(ep, ()):
            t["covered"] = True
    for ep, s in ep_stats.items():
        for key, t in tuple_stats.items():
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
