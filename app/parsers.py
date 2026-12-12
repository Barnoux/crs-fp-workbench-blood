"""Log parsers for the CRS False-Positive Workbench.

Parses the netnea extended Apache access log (with ModSecurity anomaly scores)
and the Apache error log with ModSecurity alert lines.

Also parses Caddy JSON logs produced by a Coraza WAF (CRS 4.x): access
entries (logger "http.log.access") and alert entries (logger
"http.handlers.waf"). Coraza deduplicates multiple matches of one rule into
a single log line with [data_match_N] pairs — these are expanded back into
one alert per match (every match contributes to the anomaly score), and the
per-request 980170 correlation entries provide the independent score used
for verification, since the Caddy access log has no score column.

All extraction logic was validated byte-for-byte against the tutorial-8
example logs (10,000 requests / 28,313 alerts, CRS 3.3.0 at PL 4) and against
real Coraza/Caddy logs (CRS 4.18.0: every correlation-verified request
reconstructs exactly).
"""
from __future__ import annotations

import bisect
import json
import re
from dataclasses import dataclass, field
from typing import Optional

# ---------------------------------------------------------------- constants

# CRS anomaly scoring defaults (tx.critical_anomaly_score etc.). Uppercase =
# ModSecurity 2.9 (CRS 3.x); lowercase = Coraza severity names (CRS 4.x).
# Coraza 'emergency' (custom monitor rules, blocking/correlation evaluation)
# contributes 0 to the anomaly score — verified against the 980170 entries.
SEVERITY_POINTS = {"CRITICAL": 5, "ERROR": 4, "WARNING": 3, "NOTICE": 2,
                   "critical": 5, "error": 4, "warning": 3, "notice": 2}

# Coraza meta rules: evaluation artefacts, not attack rules — never stored
CORRELATION_RULE = 980170     # per-request anomaly score report
BLOCKING_RULE = 949110         # blocking evaluation event
# Custom/local rules live below the CRS id range (CRS: 900000-999999) — e.g.
# the analyst's own 900-series tuning conf ("User is modifying a element in
# the vault"). They are KEPT at ingest and flagged by is_custom_rule(): the
# workbench never mixes them into CRS clusters, but the coverage views show
# what the analyst's own rules already handle. 'emergency' severity
# contributes 0 score points, so they never affect blocking.
CUSTOM_RULE_MAX = 900000


def is_custom_rule(rule_id: int) -> bool:
    return rule_id < CUSTOM_RULE_MAX

MISSING = object()  # sentinel for "-" values

# ------------------------------------------------------------- access log

# netnea extended format; unique_id is the 11th "-delimited piece,
# incoming/outgoing scores are the last two whitespace tokens.
_ACCESS_TS = re.compile(r"\[([^\]]+)\]")


@dataclass
class AccessRecord:
    unique_id: str
    client_ip: Optional[str] = None
    ts: Optional[str] = None
    method: Optional[str] = None
    uri: Optional[str] = None          # path + query as logged
    protocol: Optional[str] = None
    status: Optional[int] = None
    referer: Optional[str] = None
    user_agent: Optional[str] = None
    content_type: Optional[str] = None
    score_in: Optional[int] = None    # None if "-" (missing)
    score_out: Optional[int] = None

    @property
    def path(self) -> str:
        return (self.uri or "").split("?", 1)[0]

    @property
    def raw(self) -> str:
        return f"{self.method} {self.uri} {self.protocol}"


def _int_or_none(tok: str) -> Optional[int]:
    if tok == "-" or tok == "":
        return None
    try:
        return int(tok)
    except ValueError:
        return None


def _quoted_fields(pieces: list[str]) -> tuple[Optional[str], Optional[str], Optional[str]]:
    """(referer, user_agent, content_type) from the quote-piece layout
    (5 quoted pairs = 10 quotes = 11 pieces):
    [1]=request [3]=referer [5]=user-agent [7]=content-type [9]=cookie [10]=uid+tail"""
    referer = pieces[3] if len(pieces) > 3 else None
    user_agent = pieces[5] if len(pieces) > 5 else None
    content_type = pieces[7] if len(pieces) > 7 else None
    return referer, user_agent, content_type


def parse_access_line(line: str) -> Optional[AccessRecord]:
    """Parse one access log line in netnea extended format.

    Returns None for lines that do not match the expected structure.
    """
    line = line.rstrip("\n")
    if not line.strip():
        return None
    pieces = line.split('"')
    if len(pieces) < 11:
        return None
    reqline = pieces[1]
    rp = reqline.split()
    if len(rp) < 3:
        return None
    method, uri, protocol = rp[0], rp[1], rp[-1]

    status_tail = pieces[2].split()
    status = _int_or_none(status_tail[0]) if status_tail else None

    tail = pieces[10].split()
    if not tail:
        return None
    unique_id = tail[0]

    head = pieces[0]
    client_ip = head.split()[0] if head.split() else None
    ts_m = _ACCESS_TS.search(head)
    ts = ts_m.group(1) if ts_m else None

    scores = line.rsplit(None, 2)
    if len(scores) < 3:
        return None
    score_in = _int_or_none(scores[-2])
    score_out = _int_or_none(scores[-1])

    referer, user_agent, content_type = _quoted_fields(pieces)
    return AccessRecord(
        unique_id=unique_id, client_ip=client_ip, ts=ts,
        method=method, uri=uri, protocol=protocol, status=status,
        referer=referer, user_agent=user_agent, content_type=content_type,
        score_in=score_in, score_out=score_out,
    )


# -------------------------------------------------------------- error log

# Alert line structure (ModSecurity 2.9 / CRS 3.x):
# ... ModSecurity: Warning. <message>. [file ".."] [line ".."] [id ".."]
#   [msg ".."] [data ".."] [severity ".."] [ver ".."] [tag ".."]... [hostname ".."]
#   [uri ".."] [unique_id ".."]

_ALERT_RE = re.compile(
    r'ModSecurity: Warning\. (.*) '
    r'\[file "[^"]*"\] \[line "[0-9]+"\] \[id "(\d+)"\] \[msg "((?:[^"\\]|\\.)*)"\]'
    r'(?: \[data "((?:[^"\\]|\\.)*)"\])? '
    r'\[severity "([A-Z]+)"\].*?'
    r'\[uri "([^"]*)"\] \[unique_id "([^"]*)"\]'
)
_TAG_RE = re.compile(r'\[tag "([^"]+)"\]')

# target extraction, in order of preference (all three formats verified
# against the tutorial logs):
_TARGET_AT_RE = re.compile(r' at ([A-Z_]+(?::[^.\s]+)?)\.(?: \[|$)')      # Pattern match ".." at ARGS:x.
_TARGET_IN_RE = re.compile(r' in ([A-Z_]+(?::[^.\s]+)?) outside range')   # Found N byte(s) in ARGS:x outside range
_TARGET_DATA_RE = re.compile(r'found within (.+?): ')                      # Matched Data: .. found within ARGS:keys: ..
# [data] payload formats:
_DATA_MATCHED_RE = re.compile(r'^(.*?) found within (.+?): (.*)$', re.S)   # "Matched Data: <m> found within <t>: <full>"
_DATA_KV_RE = re.compile(r'^([A-Z_]+(?::[^\s=]+)?)=(.*)$', re.S)            # "ARGS:op=Save and continue"


def _locate_in_query(frag: str, uri: str):
    """Find the parameter whose raw query value contains `frag`.

    Used when Coraza logs "Matched Data: <frag>" without the
    "found within <var>: <value>" clause: if the fragment is literally inside
    a query param's value, the match was on that param — recover
    ("ARGS:<name>", raw value). Returns None when it cannot be located."""
    if not frag or not uri or "?" not in uri:
        return None
    for pair in uri.split("?", 1)[1].split("&"):
        if "=" in pair:
            k, v = pair.split("=", 1)
            if frag in v:
                return f"ARGS:{k}", v
    return None


_VERBOSE_CLAUSE = " found within "


def _strip_truncated_clause(mv: str) -> str:
    """Coraza truncates [data] at a fixed byte limit (280 here), cutting the
    verbose "found within <var>: <value>" clause mid-sentence — observed
    tails: "... found withi", "... found wi", "... found ", even
    "... found within ARGS:acces". Detect such a partial clause at the tail
    and return the true matched fragment. A tail that doesn't look like a
    prefix of the clause (e.g. a payload that genuinely contains " found y")
    is left untouched."""
    cut = mv.find(" found")
    if cut <= 0:
        return mv
    tail = mv[cut:]
    if (len(tail) <= len(_VERBOSE_CLAUSE) and
            _VERBOSE_CLAUSE[:len(tail)] == tail) or tail.startswith(_VERBOSE_CLAUSE):
        return mv[:cut]
    return mv


@dataclass
class AlertRecord:
    unique_id: str
    rule_id: int
    msg: str
    severity: str
    uri: str
    target: str                    # e.g. "ARGS:keys", "REQUEST_COOKIES:SESS..", "ARGS:ids[]"
    matched_value: Optional[str]   # what the rule matched
    full_value: Optional[str]      # the full value of target
    data: str                      # raw [data] field
    tags: list[str] = field(default_factory=list)
    pl: Optional[int] = None       # paranoia level
    attack_class: Optional[str] = None  # e.g. attack-sqli

    @property
    def points(self) -> int:
        return SEVERITY_POINTS.get(self.severity, 0)

    @property
    def collection(self) -> str:
        """ARGS:keys -> ARGS ; ARGS_NAMES:x -> ARGS_NAMES"""
        return self.target.split(":", 1)[0] if self.target else ""

    @property
    def param_name(self) -> str:
        """ARGS:keys -> keys ; ARGS:account[pass][pass1] -> account[pass][pass1]"""
        if ":" in self.target:
            return self.target.split(":", 1)[1]
        return self.target


def _target_from_msg(msgtext: str, data: str) -> str:
    """Target from the alert message text, in order of preference."""
    tm = (_TARGET_AT_RE.search(msgtext) or _TARGET_IN_RE.search(msgtext)
          or _TARGET_DATA_RE.search(data))
    return tm.group(1) if tm else ""


def _tag_metadata(tags: list[str]) -> tuple[Optional[int], Optional[str]]:
    """[tag] values -> (paranoia level, attack class)."""
    pl = attack_class = None
    for t in tags:
        if t.startswith("paranoia-level/"):
            try:
                pl = int(t.split("/", 1)[1])
            except ValueError:
                pass
        elif t.startswith("attack-"):
            attack_class = t
    return pl, attack_class


def _recover_bare_match(matched_value: str, uri: str
                        ) -> tuple[str, Optional[str], Optional[str]]:
    """Bare "Matched Data: <frag>" without the "found within" clause.

    If the fragment sits inside a query parameter's value we can recover the
    target — the same join the engine itself makes in the verbose format.
    [data] may be truncated mid-clause, so the fragment itself can carry a
    partial "found within" tail that must be stripped first. Provenance stays
    in `data`: the raw field keeps the truncated original.

    Returns (target, full_value, matched_value); target empty when the
    fragment cannot be located."""
    loc = _locate_in_query(matched_value, uri)
    if not loc:
        stripped = _strip_truncated_clause(matched_value)
        if stripped != matched_value:
            loc = _locate_in_query(stripped, uri)
            if loc:
                matched_value = stripped
    if loc:
        return loc[0], loc[1], matched_value
    return "", None, matched_value


def _match_evidence(data: str, uri: str, target: str = ""
                    ) -> tuple[str, Optional[str], Optional[str]]:
    """A [data] field -> (target, matched_value, full_value).

    Three formats (all verified against the tutorial logs):
    - "Matched Data: <m> found within <t>: <full>"
    - bare "Matched Data: <frag>" without the clause: the target is recovered
      from the query string when the fragment sits inside a parameter value
    - "ARGS:x=<value>" key-value form
    A non-empty `target` (derived from the alert message text) wins over the
    data-derived one, except in the key-value form.
    """
    matched_value = full_value = None
    if data.startswith("Matched Data: "):
        dm = _DATA_MATCHED_RE.match(data[len("Matched Data: "):])
        if dm:
            matched_value, dtgt, full_value = dm.groups()
            if not target:
                target = dtgt
        else:
            matched_value = data[len("Matched Data: "):]
            if not target:
                target, full_value, matched_value = _recover_bare_match(
                    matched_value, uri)
    else:
        km = _DATA_KV_RE.match(data)
        if km:
            target, full_value = km.groups()
        elif data:
            # raw logdata (rule's %{MATCHED_VAR}) in no recognized format —
            # keep it as the match evidence; the raw field is in `data`.
            matched_value = data
    return target, matched_value, full_value


def parse_error_line(line: str) -> Optional[AlertRecord]:
    line = line.rstrip("\n")
    if "ModSecurity: Warning" not in line:
        return None
    m = _ALERT_RE.search(line)
    if not m:
        return None
    msgtext, rid, msg, data, sev, uri, uid = m.groups()
    data = data or ""

    target, matched_value, full_value = _match_evidence(
        data, uri, _target_from_msg(msgtext, data))
    tags = _TAG_RE.findall(line)
    pl, attack_class = _tag_metadata(tags)

    return AlertRecord(
        unique_id=uid, rule_id=int(rid), msg=msg, severity=sev, uri=uri,
        target=target, matched_value=matched_value, full_value=full_value,
        data=data, tags=tags, pl=pl, attack_class=attack_class,
    )


# ------------------------------------------------------- param reconstruction

def parse_urlencoded(body: str) -> list[tuple[str, str]]:
    """Parse an application/x-www-form-urlencoded body into (name, value) pairs.

    Uses urllib.parse but preserves order and repeated names.
    """
    from urllib.parse import parse_qsl
    try:
        return parse_qsl(body, keep_blank_values=True, errors="replace")
    except Exception:
        return []


def body_from_data(data: str) -> Optional[str]:
    """Extract the raw urlencoded body from a 920273 REQUEST_BODY data field."""
    if data.startswith("REQUEST_BODY="):
        return data[len("REQUEST_BODY="):]
    return None


# ------------------------------------------------------------ caddy / coraza

# Caddy JSON logs: one JSON object per line. Relevant loggers:
#   http.log.access[.name] -> "handled request" entries (the access log;
#                              per-site loggers append the site name)
#   http.handlers.waf       -> Coraza alerts: '[client ".."] Coraza: Warning. ..'
#                              and structured "WAF rule violation detected"
#                              entries (blocked transactions) carrying the
#                              hostname + unique_id — the only place a WAF
#                              transaction names its app
_CORAZA_PAIR_RE = re.compile(r'\[(\w+) "((?:[^"\\]|\\.)*)"\]')
_CORAZA_CLIENT_RE = re.compile(r'^\[client "([^"]*)"\] Coraza: ([A-Za-z ]+?)\. ')
_SCORES_RE = re.compile(
    r'Inbound Scores: blocking=(\d+), detection=(\d+).*?'
    r'Outbound Scores: blocking=(\d+), detection=(\d+)')


def _app_host(host: Optional[str]) -> Optional[str]:
    """App identity: the hostname without port — Caddy logs host:port."""
    if not host:
        return None
    h, sep, port = host.rpartition(":")
    return h if sep and port.isdigit() else host


@dataclass
class _CaddyAccess:
    ts: float                # completion time (caddy logs at the end)
    duration: float
    host: Optional[str]      # app identity (hostname, port stripped)
    rec: AccessRecord        # unique_id empty until the join assigns it


@dataclass
class _CaddyAlert:
    ts: float
    client: str
    fields: dict             # [key "value"] pairs; repeated keys keep the last
    tags: list[str]          # all [tag "x"] values (keys repeat, keep them all)
    level: str               # "Warning" / "Access denied"


def _hdr(hdrs: dict, name: str) -> Optional[str]:
    v = hdrs.get(name) or hdrs.get(name.lower())
    if isinstance(v, list) and v:
        return v[0]
    return v if isinstance(v, str) else None


def _caddy_ts(epoch) -> Optional[str]:
    if not epoch:
        return None
    import datetime
    return datetime.datetime.fromtimestamp(epoch, datetime.timezone.utc) \
        .strftime("%Y-%m-%d %H:%M:%S")


def _caddy_access_entry(d: dict) -> _CaddyAccess:
    # "handled request" normally; "NOP" for health-check style entries —
    # both carry the same request structure
    req = d.get("request") or {}
    hdrs = req.get("headers") or {}
    return _CaddyAccess(
        ts=float(d.get("ts") or 0.0), duration=float(d.get("duration") or 0.0),
        host=_app_host(req.get("host")),
        rec=AccessRecord(
            unique_id="", client_ip=req.get("client_ip"),
            ts=_caddy_ts(d.get("ts")),
            method=req.get("method"), uri=req.get("uri"),
            protocol=req.get("proto"), status=d.get("status"),
            referer=_hdr(hdrs, "Referer"), user_agent=_hdr(hdrs, "User-Agent"),
            content_type=_hdr(hdrs, "Content-Type"),
        ))


def _caddy_waf_entry(d: dict) -> Optional[_CaddyAlert]:
    text = d.get("msg") or ""
    cm = _CORAZA_CLIENT_RE.match(text)
    fields: dict = {}
    tags: list[str] = []
    for k, v in _CORAZA_PAIR_RE.findall(text):
        if k == "tag":
            tags.append(v)
        else:
            fields[k] = v
    if not fields.get("unique_id") or not fields.get("id"):
        return None
    return _CaddyAlert(ts=float(d.get("ts") or 0.0),
                       client=cm.group(1) if cm else "",
                       fields=fields, tags=tags,
                       level=cm.group(2) if cm else "")


def _parse_caddy_line(line: str):
    """One Caddy JSON log line.

    -> _CaddyAccess | _CaddyAlert | ("violation", (unique_id, app_host)) | None
    """
    if not line.startswith("{"):
        return None
    try:
        d = json.loads(line)
    except ValueError:
        return None
    lg = d.get("logger") or ""
    if lg == "http.log.access" or lg.startswith("http.log.access."):
        return _caddy_access_entry(d)
    if lg != "http.handlers.waf":
        return None
    if d.get("msg") == "WAF rule violation detected" and d.get("unique_id"):
        return ("violation", (d["unique_id"], _app_host(d.get("hostname"))))
    return _caddy_waf_entry(d)


def _expand_coraza_alert(ca: _CaddyAlert) -> list[AlertRecord]:
    """One Coraza log line -> one AlertRecord per match.

    Coraza deduplicates multiple matches of a rule into a single line with
    [data_match_N] pairs, and every match contributes to the anomaly score
    (verified: 932236 with 3 matches scores 3x5=15 per its 980170 report).
    Expanding keeps the reconstruction and the duplicates model honest."""
    f = ca.fields
    rid = int(f["id"])
    if rid in (CORRELATION_RULE, BLOCKING_RULE):
        return []                          # evaluation artefacts, not alerts
    datas = [f.get("data") or ""]
    i = 1
    while f"data_match_{i}" in f:
        datas.append(f[f"data_match_{i}"])
        i += 1

    pl, attack_class = _tag_metadata(ca.tags)
    uri = f.get("uri") or ""
    out = []
    for data in datas:
        target, matched_value, full_value = _match_evidence(data, uri)
        out.append(AlertRecord(
            unique_id=f["unique_id"], rule_id=rid,
            msg=f.get("msg") or "", severity=f.get("severity") or "",
            uri=uri, target=target,
            matched_value=matched_value, full_value=full_value, data=data,
            tags=ca.tags, pl=pl, attack_class=attack_class,
        ))
    return out


def is_caddy_log(text: str) -> bool:
    """True when the text looks like a Caddy JSON log.

    Every Caddy log line (any logger: http, tls, layer4, ...) is JSON with a
    "logger" field — netnea Apache logs and ModSecurity error logs are never
    JSON. Rotated files can start with long tls/system stretches, so the
    check keys on any logger, not just the access/WAF ones.
    """
    seen = 0
    for line in text.splitlines():
        if not line.startswith("{"):
            continue
        seen += 1
        if seen > 50:
            return False
        try:
            d = json.loads(line)
        except ValueError:
            continue
        return "logger" in d
    return False


def _caddy_entries(texts: list[str]) -> tuple[list[_CaddyAccess], list[_CaddyAlert],
                                              dict[str, Optional[str]], int]:
    """Parse all lines -> (access entries, WAF entries, uid -> app host of
    blocked transactions, skipped JSON lines)."""
    accesses: list[_CaddyAccess] = []
    waf: list[_CaddyAlert] = []
    violations: dict[str, Optional[str]] = {}
    skipped = 0
    for text in texts:
        for line in text.splitlines():
            if not line.strip():
                continue
            rec = _parse_caddy_line(line)
            if rec is None:
                if line.strip().startswith("{"):
                    skipped += 1      # other caddy loggers (tls, layer4, ...)
                continue
            if isinstance(rec, tuple):
                violations[rec[1][0]] = rec[1][1]
            elif isinstance(rec, _CaddyAccess):
                accesses.append(rec)
            else:
                waf.append(rec)
    return accesses, waf, violations, skipped


def caddy_apps(texts: list[str]) -> list[tuple[str, int]]:
    """Apps present in the logs: [(app host, requests)], busiest first."""
    counts: dict[str, int] = {}
    accesses, _, _, _ = _caddy_entries(texts)
    for a in accesses:
        if a.host:
            counts[a.host] = counts.get(a.host, 0) + 1
    return sorted(counts.items(), key=lambda kv: -kv[1])


def _window_candidates(windows, ends, t: float, client: str,
                       claimed: set[int]) -> list[int]:
    """Indices of unclaimed request windows (from this client) containing `t`."""
    i = bisect.bisect_left(ends, t)
    out = []
    for j in range(max(0, i - 4), min(len(windows), i + 5)):
        s0, s1, c, k, u = windows[j]
        if c == client and s0 <= t <= s1 and k not in claimed:
            out.append(j)
    return out


def _claim_window(windows, ends, t: float, client: str, claimed: set[int],
                  uris: set):
    """(window index, uri_matched) for the alert's request, or (None, False).

    HTTP/2 concurrent requests overlap, so several windows can contain one
    alert timestamp. The alert itself carries the [uri] it fired on: a
    window whose request URI matches is the alert's request — that
    disambiguates same-client overlaps the time fit alone cannot. Among
    URI-matching candidates prefer the tightest fit (soonest end); a
    pure time fit is only a fallback when the URI matches no window
    (e.g. truncated or rewritten URIs)."""
    best_uri = best_fit = None
    for j in _window_candidates(windows, ends, t, client, claimed):
        s1, u = windows[j][1], windows[j][4]
        if u in uris:
            if best_uri is None or s1 < windows[best_uri][1]:
                best_uri = j
        elif best_fit is None or s1 < windows[best_fit][1]:
            best_fit = j
    if best_uri is not None:
        return best_uri, True
    return best_fit, False


def _join_transactions(accesses, by_uid) -> tuple[dict[str, int], dict]:
    """Join each WAF transaction to a request: URI + time window + client IP.

    Each window is claimed at most once (greedy, transactions in time
    order). No fallback on a missed join: a mis-joined alert corrupts the
    score verification. Unjoined transactions (their access entry is
    missing from the log, e.g. a rotation gap) become synthesized requests.

    Returns (uid -> access index, join stats): how many transactions joined
    by URI match vs time-fit fallback vs not at all — the join is measured,
    not invisible."""
    windows = sorted((a.ts - a.duration, a.ts, a.rec.client_ip or "", i,
                      a.rec.uri or "")
                     for i, a in enumerate(accesses))
    ends = [w[1] for w in windows]
    claimed: set[int] = set()
    uid_to_idx: dict[str, int] = {}
    stats = {"joined_by_uri": 0, "joined_by_time": 0, "unjoined": 0}
    for uid, cas in sorted(by_uid.items(),
                           key=lambda kv: min(c.ts for c in kv[1])):
        t = min(ca.ts for ca in cas)
        uris = {ca.fields.get("uri") for ca in cas if ca.fields.get("uri")}
        best, uri_matched = _claim_window(windows, ends, t, cas[0].client,
                                          claimed, uris)
        if best is not None:
            uid_to_idx[uid] = windows[best][3]
            claimed.add(windows[best][3])
            stats["joined_by_uri" if uri_matched else "joined_by_time"] += 1
        else:
            stats["unjoined"] += 1
    return uid_to_idx, stats


def _caddy_alerts(by_uid) -> tuple[list[AlertRecord], dict[str, tuple[int, int]]]:
    """Expand WAF entries -> (alerts, uid -> (inbound, outbound) from 980170)."""
    alerts: list[AlertRecord] = []
    corr_by_uid: dict[str, tuple[int, int]] = {}
    for uid, cas in by_uid.items():
        for ca in cas:
            if int(ca.fields["id"]) == CORRELATION_RULE:
                m = _SCORES_RE.search(ca.fields.get("msg") or "")
                if m:
                    corr_by_uid[uid] = (int(m.group(2)), int(m.group(4)))
                continue
            alerts.extend(_expand_coraza_alert(ca))
    return alerts, corr_by_uid


def _group_transactions(uid_to_idx, corr_by_uid):
    """Transactions that joined the same request (a Coraza transaction per
    handling attempt) share one request uid — all their alerts belong to that
    one request, under one id.

    Returns (idx_to_uids, alert_uid -> request_uid, request_uid -> scores).
    A transaction may carry its own correlation entry; the request keeps the
    first reported score of its group."""
    idx_to_uids: dict[int, list[str]] = {}
    for uid, idx in uid_to_idx.items():
        idx_to_uids.setdefault(idx, []).append(uid)
    for idx in idx_to_uids:
        idx_to_uids[idx].sort()
    group_uid_of: dict[str, str] = {}      # alert uid -> request uid
    for idx, uids in idx_to_uids.items():
        head = uids[0]
        for u in uids:
            group_uid_of[u] = head
    corr_of_request: dict[str, tuple[int, int]] = {}
    for u, group_uid in group_uid_of.items():
        if u in corr_by_uid and group_uid not in corr_of_request:
            corr_of_request[group_uid] = corr_by_uid[u]
    for u, sc in corr_by_uid.items():
        corr_of_request.setdefault(u, sc)   # synthesized requests keep theirs
    return idx_to_uids, group_uid_of, corr_of_request


def _assign_scores(rec: AccessRecord, uid: str, points_by_uid, corr
                   ) -> tuple[bool, bool]:
    """Attach scores to a request record: the 980170 correlation report when
    present (the independent score), else the alert reconstruction.

    Returns (independently_scored, reconstruction_mismatch)."""
    reconstructed = points_by_uid.get(uid, 0)
    if uid in corr:
        rec.score_in, rec.score_out = corr[uid]
        return True, reconstructed != rec.score_in
    rec.score_in, rec.score_out = reconstructed, 0
    return False, False


def _joined_requests(accesses, idx_to_uids, corr_of_request, points_by_uid):
    """Requests from the access entries, under the uid of their joined group."""
    requests: list[AccessRecord] = []
    seen_uids: set[str] = set()
    verified = 0
    mismatch_uids: list[str] = []
    for i, a in enumerate(accesses):
        uids = idx_to_uids.get(i, [])
        uid = uids[0] if uids else f"cdy-{i:06d}"
        rec = a.rec
        rec.unique_id = uid
        scored, mismatch = _assign_scores(rec, uid, points_by_uid, corr_of_request)
        if scored:
            verified += 1
        if mismatch:
            mismatch_uids.append(uid)
        requests.append(rec)
        seen_uids.update(uids)     # every transaction of the group is covered
    return requests, seen_uids, verified, mismatch_uids


def _synthesized_requests(by_uid, seen_uids, corr_by_uid, points_by_uid,
                          mismatch_uids) -> tuple[list[AccessRecord], int]:
    """Transactions whose WAF entry fell outside every request window: keep
    them as synthesized requests so no alert is silently dropped."""
    requests: list[AccessRecord] = []
    verified = 0
    for uid, cas in sorted(by_uid.items()):
        if uid in seen_uids:
            continue
        ca = cas[0]
        rec = AccessRecord(
            unique_id=uid, client_ip=ca.client,
            ts=_caddy_ts(ca.ts),
            method=None, uri=ca.fields.get("uri"), protocol=None,
            status=None,
        )
        scored, mismatch = _assign_scores(rec, uid, points_by_uid, corr_by_uid)
        if scored:
            verified += 1
        if mismatch:
            mismatch_uids.append(uid)
        requests.append(rec)
    return requests, verified


def _other_app_uids(accesses, by_uid, violation_host,
                    host: str) -> set[str]:
    """WAF transactions that belong to another app than `host`.

    Attribution, strongest signal first: the "WAF rule violation detected"
    entry (unique_id -> hostname) for blocked transactions; then the
    time-window join over ALL apps' access entries — a transaction that
    joins to another app's request belongs to that app. Transactions with
    no attribution stay (unattributable does not mean other-app).
    """
    other: set[str] = set()
    for uid, h in violation_host.items():
        if h is not None and h != host and uid in by_uid:
            other.add(uid)
    if any(a.host != host for a in accesses):
        uid_to_idx, _ = _join_transactions(accesses, by_uid)
        for uid, idx in uid_to_idx.items():
            if accesses[idx].host != host:
                other.add(uid)
    return other


def ingest_caddy(texts: list[str], host: Optional[str] = None) -> "IngestResult":
    """Ingest one or more Caddy JSON logs (access + WAF entries interleaved).

    Caddy access entries carry no request id, so each WAF transaction
    (unique_id) is joined to its request by the alert's own URI plus the
    time window + client IP: the URI (from the WAF entry's [uri] field)
    disambiguates concurrent HTTP/2 windows the time fit alone cannot;
    a pure time fit is only a fallback when no window's URI matches. The
    980170 correlation entries provide the per-request anomaly score used
    for verification; requests without one get the score reconstructed
    from their alerts. The join method is measured (URI-joined / time /
    unjoined) and reported in the verification summary.

    host scopes the project to one app: access entries of other apps are
    excluded, and WAF transactions whose "WAF rule violation detected"
    entry names another app's hostname are dropped (counted in the join
    stats). Unattributable transactions (no violation entry, no join)
    stay as synthesized requests — the unjoined counter keeps them honest.
    """
    accesses, waf, violation_host, skipped = _caddy_entries(texts)
    by_uid: dict[str, list[_CaddyAlert]] = {}
    for ca in waf:
        by_uid.setdefault(ca.fields["unique_id"], []).append(ca)
    # custom-rule-only transactions are real activity too: they join (or
    # synthesize) like any other, so the coverage views can see what the
    # analyst's own rules catch

    join_stats: dict = {}
    if host is not None:
        kept = [a for a in accesses if a.host == host]
        join_stats["filtered_requests"] = len(accesses) - len(kept)
        other = _other_app_uids(accesses, by_uid, violation_host, host)
        join_stats["filtered_waf"] = len(other)
        by_uid = {u: cas for u, cas in by_uid.items() if u not in other}
        accesses = kept

    alerts, corr_by_uid = _caddy_alerts(by_uid)
    uid_to_idx, joined = _join_transactions(accesses, by_uid)
    joined.update(join_stats)          # host-scoping stats (if any) come first
    join_stats = joined
    idx_to_uids, group_uid_of, corr_of_request = _group_transactions(
        uid_to_idx, corr_by_uid)

    for a in alerts:
        if a.unique_id in group_uid_of:
            a.unique_id = group_uid_of[a.unique_id]

    points_by_uid = _alert_points_by_uid(alerts)

    requests, seen_uids, verified, mismatch_uids = _joined_requests(
        accesses, idx_to_uids, corr_of_request, points_by_uid)
    syn_requests, syn_verified = _synthesized_requests(
        by_uid, seen_uids, corr_by_uid, points_by_uid, mismatch_uids)
    requests.extend(syn_requests)
    verified += syn_verified

    res = IngestResult(requests=requests, alerts=alerts,
                       skipped_access=skipped, skipped_error=0,
                       mismatch_uids=mismatch_uids, join_stats=join_stats)
    res.verified_requests = verified
    return res


# ------------------------------------------------------------------ ingest

@dataclass
class IngestResult:
    requests: list[AccessRecord]
    alerts: list[AlertRecord]
    skipped_access: int = 0
    skipped_error: int = 0
    mismatch_uids: list[str] = field(default_factory=list)  # score != sum(alerts)
    verified_requests: int = 0   # caddy: requests with an independent 980170 score
    join_stats: dict = field(default_factory=dict)   # caddy: uri / time / unjoined

    @property
    def verification_summary(self) -> dict:
        alerts_by_uid: dict[str, int] = {}
        for a in self.alerts:
            alerts_by_uid[a.unique_id] = alerts_by_uid.get(a.unique_id, 0) + a.points
        checked = mismatches = 0
        for r in self.requests:
            if r.score_in is None:
                continue
            checked += 1
            if alerts_by_uid.get(r.unique_id, 0) != r.score_in:
                mismatches += 1
        mass_req = sum(r.score_in for r in self.requests if r.score_in is not None)
        mass_alert = sum(a.points for a in self.alerts)
        out = {
            "requests": len(self.requests), "alerts": len(self.alerts),
            "checked": checked, "mismatches": mismatches,
            "mass_requests": mass_req, "mass_alerts": mass_alert,
            "independent_checked": self.verified_requests,
        }
        out.update(self.join_stats)
        return out


def _alert_points_by_uid(alerts: list[AlertRecord]) -> dict[str, int]:
    by_uid: dict[str, int] = {}
    for a in alerts:
        by_uid[a.unique_id] = by_uid.get(a.unique_id, 0) + a.points
    return by_uid


def _parse_access_log(text: str) -> tuple[list[AccessRecord], int]:
    requests, skipped = [], 0
    for line in text.splitlines():
        rec = parse_access_line(line)
        if rec is None:
            if line.strip():
                skipped += 1
            continue
        requests.append(rec)
    return requests, skipped


def _parse_error_log(text: str) -> tuple[list[AlertRecord], int]:
    alerts, skipped = [], 0
    for line in text.splitlines():
        rec = parse_error_line(line)
        if rec is None:
            if "ModSecurity: Warning" in line:
                skipped += 1
            continue
        alerts.append(rec)
    return alerts, skipped


def ingest(access_text: str, error_text: str,
           host: Optional[str] = None) -> IngestResult:
    """Ingest a log pair. Dispatches on format:

    - netnea extended Apache access log + ModSecurity error log (tutorial-8)
    - Caddy JSON logs (Coraza WAF): one or both arguments may be Caddy logs
      (access + WAF entries are interleaved in the same file); they are
      merged. host scopes a Caddy ingest to one app (see ingest_caddy).
    """
    texts = [t for t in (access_text, error_text) if t and t.strip()]
    if any(is_caddy_log(t) for t in texts):
        return ingest_caddy(texts, host)

    requests, skipped_a = _parse_access_log(access_text)
    alerts, skipped_e = _parse_error_log(error_text)
    res = IngestResult(requests=requests, alerts=alerts,
                       skipped_access=skipped_a, skipped_error=skipped_e)

    # verify reconstruction: per-request score == sum of alert points
    by_uid = _alert_points_by_uid(alerts)
    for r in requests:
        if r.score_in is not None and by_uid.get(r.unique_id, 0) != r.score_in:
            res.mismatch_uids.append(r.unique_id)
    return res
